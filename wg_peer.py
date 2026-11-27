#!/usr/bin/env python3
"""Manage WireGuard peers on a hub ("server").

Usage:
  wg-peer add <name> [--pubkey KEY]   create peer at next free IP, print its conf + QR code
                                      --pubkey: provide pubkey of a client that client made its own key pair
                                      (no QR, fill it in on the peer)
  wg-peer show <name>                 print an existing peer's conf + QR code
  wg-peer remove <name>               delete a peer from the server conf and its client conf
  wg-peer list                        list managed peers and their IPs

Peers created with this script are wrapped in `# BEGIN PEER <name>` / `# END PEER <name>` markers in the server conf.
Hand-made peers keep working and their IPs count as used. Only become listed/removable after markers added manually.

All settings are read from a TOML file, in this priority:
  -c/--config <path>
  $WG_PEER_CONFIG
  /etc/wireguard/wg-peer.toml
See wg-peer.example.toml.

Needs:
  python >= 3.11
  wireguard-tools
  qrencode (optional, for QR codes).
Run as root.
"""

import argparse
import contextlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime
from pathlib import Path

# All settings come from a TOML file, no built-in defaults
DEFAULT_CONFIG = "/etc/wireguard/wg-peer.toml"

# key -> expected type(s); every key is required
SCHEMA = {
    "endpoint_host": str,
    "endpoint_port": int,
    "interface": str,
    "wg_dir": str,
    "vpn_subnet": str,
    "client_allowed_ips": list,
    "client_dns": list,
    "keepalive": int,
    "use_psk": bool,
}

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def load_config(path: Path) -> dict:
    if not path.is_file():
        die(f"config file {path} not found (copy wg-peer.example.toml there and edit it)")
    try:
        with path.open("rb") as f:
            cfg = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        die(f"{path}: invalid TOML: {e}")

    missing = sorted(SCHEMA.keys() - cfg.keys())  # pyrefly: ignore
    unknown = sorted(cfg.keys() - SCHEMA.keys())
    if missing:
        die(f"{path}: missing key(s): {', '.join(missing)}")
    if unknown:
        die(f"{path}: unknown key(s): {', '.join(unknown)}")
    for key, typ in SCHEMA.items():
        val = cfg[key]
        if not isinstance(val, typ) or (typ is int and isinstance(val, bool)):
            die(f"{path}: '{key}' must be of type {typ.__name__}")
        if typ is list and not all(isinstance(v, str) for v in val):
            die(f"{path}: '{key}' must be a list of strings")

    try:
        ipaddress.ip_network(cfg["vpn_subnet"])
        for net in cfg["client_allowed_ips"]:
            ipaddress.ip_network(net)
        for ip in cfg["client_dns"]:
            ipaddress.ip_address(ip)
    except ValueError as e:
        die(f"{path}: {e}")
    if not cfg["client_allowed_ips"]:
        die(f"{path}: 'client_allowed_ips' must not be empty")
    if not 1 <= cfg["endpoint_port"] <= 65535:
        die(f"{path}: 'endpoint_port' must be 1-65535")
    if not 0 <= cfg["keepalive"] <= 65535:
        die(f"{path}: 'keepalive' must be 0-65535")
    return cfg


def die(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def run(*cmd: str, stdin: str | None = None) -> str:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=True).stdout.strip()


class WG:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.dir = Path(cfg["wg_dir"])
        self.iface = cfg["interface"]
        self.conf = self.dir / f"{self.iface}.conf"
        self.clients = self.dir / "clients"
        self.subnet = ipaddress.ip_network(cfg["vpn_subnet"])

    # ---------- helpers ----------
    def check_env(self) -> None:
        if os.geteuid() != 0:
            die("run as root")
        for tool in ("wg", "wg-quick"):
            if not shutil.which(tool):
                die(f"'{tool}' not found (pacman -S wireguard-tools)")
        if not self.conf.is_file():
            die(f"server conf {self.conf} not found")
        self.clients.mkdir(mode=0o700, exist_ok=True)

    def text(self) -> str:
        return self.conf.read_text()

    def write_conf(self, content: str) -> None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        shutil.copy2(self.conf, self.conf.with_name(f"{self.conf.name}.bak.{stamp}"))
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".wg-peer.")
        with os.fdopen(fd, "w") as f:
            f.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.conf)

    @staticmethod
    def block_re(name: str) -> re.Pattern:
        n = re.escape(name)
        return re.compile(rf"\n*^# BEGIN peer {n}$.*?^# END peer {n}$\n?", re.M | re.S)

    def peers(self) -> dict[str, str]:
        out = {}
        for m in re.finditer(r"^# BEGIN peer (\S+)$(.*?)^# END peer \1$", self.text(), re.M | re.S):
            ips = re.search(r"^\s*AllowedIPs\s*=\s*(.+)$", m.group(2), re.M)
            out[m.group(1)] = ips.group(1).strip() if ips else "?"
        return out

    def server_pubkey(self) -> str:
        m = re.search(r"^\s*PrivateKey\s*=\s*(\S+)", self.text(), re.M)
        if not m:
            die(f"no PrivateKey in {self.conf}")
        return run("wg", "pubkey", stdin=m.group(1))  # pyrefly: ignore

    def used_ips(self) -> set:
        used = set()
        for line in re.findall(r"^\s*(?:Address|AllowedIPs)\s*=\s*(.+)$", self.text(), re.M):
            for item in line.split(","):
                with contextlib.suppress(ValueError):
                    used.add(ipaddress.ip_interface(item.strip()).ip)
        return used

    def next_free_ip(self):
        used = self.used_ips()
        for ip in self.subnet.hosts():
            if ip not in used:
                return ip
        die(f"no free address left in {self.subnet}")

    def apply(self) -> None:
        if subprocess.run(["wg", "show", self.iface], capture_output=True).returncode != 0:
            print(f"note: {self.iface} is not up; changes apply on next 'wg-quick up {self.iface}'")
            return
        stripped = run("wg-quick", "strip", self.iface)
        with tempfile.NamedTemporaryFile("w", dir=self.dir, prefix=".wg-strip.") as f:
            os.chmod(f.name, 0o600)
            f.write(stripped + "\n")
            f.flush()
            run("wg", "syncconf", self.iface, f.name)
        print(f"applied to running interface {self.iface}")

    @staticmethod
    def print_qr(conf_text: str) -> None:
        if shutil.which("qrencode"):
            print(run("qrencode", "-t", "ansiutf8", stdin=conf_text))
        else:
            print("(install 'qrencode' to get a QR code for the mobile app)")

    # ---------- commands ----------
    def add(self, name: str, pubkey: str | None) -> None:
        self.check_env()
        if name in self.peers():
            die(f"peer '{name}' already exists")

        c = self.cfg
        ip = self.next_free_ip()
        srv_pub = self.server_pubkey()
        if pubkey:
            priv, pub = None, pubkey
            try:  # validate the key format
                run("wg", "pubkey", stdin=pubkey)
            except subprocess.CalledProcessError:
                die("--pubkey is not a valid WireGuard key")
        else:
            priv = run("wg", "genkey")
            pub = run("wg", "pubkey", stdin=priv)
        psk = run("wg", "genpsk") if c["use_psk"] else None

        server_block = [f"# BEGIN peer {name}", "[Peer]", f"# Name = {name}", f"PublicKey = {pub}"]
        if psk:
            server_block.append(f"PresharedKey = {psk}")
        server_block += [f"AllowedIPs = {ip}/32", f"# END peer {name}"]
        self.write_conf(self.text().rstrip("\n") + "\n\n" + "\n".join(server_block) + "\n")

        client = ["[Interface]", f"# Name = {name}",
                  f"PrivateKey = {priv or '<PASTE PRIVATE KEY OF THIS DEVICE>'}",
                  f"Address = {ip}/32"]
        if c["client_dns"]:
            client.append(f"DNS = {', '.join(c['client_dns'])}")
        client += ["", "[Peer]", f"PublicKey = {srv_pub}"]
        if psk:
            client.append(f"PresharedKey = {psk}")
        client += [f"Endpoint = {c['endpoint_host']}:{c['endpoint_port']}",
                   f"AllowedIPs = {', '.join(c['client_allowed_ips'])}"]
        if c["keepalive"]:
            client.append(f"PersistentKeepalive = {c['keepalive']}")
        client_text = "\n".join(client) + "\n"

        path = self.clients / f"{name}.conf"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(client_text)

        print(f"added peer '{name}' with {ip}\nclient conf: {path}")
        self.apply()
        if priv:
            self.print_qr(client_text)
        else:
            print("\n" + client_text)
            print("Copy this to the device and replace the PrivateKey placeholder with its own key.")

    def show(self, name: str) -> None:
        self.check_env()
        path = self.clients / f"{name}.conf"
        if not path.is_file():
            die(f"no client conf {path}")
        text = path.read_text()
        print(text)
        if "<PASTE PRIVATE KEY" in text:
            print("(no QR: this peer's private key lives only on the device)")
        else:
            self.print_qr(text)

    def remove(self, name: str) -> None:
        self.check_env()
        text = self.text()
        new, n = self.block_re(name).subn("\n", text, count=1)
        if not n:
            die(f"peer '{name}' not found (only marker-managed peers can be removed)")
        self.write_conf(new.rstrip("\n") + "\n")
        (self.clients / f"{name}.conf").unlink(missing_ok=True)
        print(f"removed peer '{name}'")
        self.apply()

    def list(self) -> None:
        self.check_env()
        print(f"{'NAME':<24} ADDRESS")
        for name, ips in self.peers().items():
            print(f"{name:<24} {ips}")


def main() -> None:
    p = argparse.ArgumentParser(prog="wg-peer", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-c", "--config", type=Path,
                   default=Path(os.environ.get("WG_PEER_CONFIG", DEFAULT_CONFIG)),
                   help=f"TOML config file (default: $WG_PEER_CONFIG or {DEFAULT_CONFIG})")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", help="create a peer")
    a.add_argument("name")
    a.add_argument("--pubkey", help="use this public key (client generated its own key pair)")
    for cmd in ("show", "remove"):
        sub.add_parser(cmd).add_argument("name")
    sub.add_parser("list")
    args = p.parse_args()

    if getattr(args, "name", None) is not None and not NAME_RE.match(args.name):
        die("name must be 1-32 chars of A-Z a-z 0-9 _ -")

    wg = WG(load_config(args.config))
    if args.cmd == "add":
        wg.add(args.name, args.pubkey)
    elif args.cmd == "show":
        wg.show(args.name)
    elif args.cmd == "remove":
        wg.remove(args.name)
    else:
        wg.list()


if __name__ == "__main__":
    main()
