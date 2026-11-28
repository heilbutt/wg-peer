#!/usr/bin/env python3
"""Manage WireGuard peers on a hub ("server").

Peers created with this script are wrapped in `# BEGIN MANAGED PEER <name>` / `# END MANAGED PEER <name>` markers in the server conf.
Hand-made peers keep working and their addresses count as used. They only become listed/removable once you put the markers
around them by hand (the name must be 1-32 chars of A-Z a-z 0-9 _ -).

All settings are read from a TOML file, in this priority:
  -c/--config <path>   (goes before the command: wg-peer -c my.toml list)
  $WG_PEER_CONFIG
  /etc/wireguard/wg-peer.toml
See wg-peer.example.toml.

add, remove and sync must run as root and need wireguard-tools. List and show only need read access to the files.

The server conf must not use `SaveConfig = true`, wg-quick would rewrite it without the markers.

The last 10 versions of the server conf are kept next to it as <interface>.conf.bak.<timestamp>.

Needs:
  python >= 3.11
  wireguard-tools
  qrencode (optional, for QR codes)
"""

import argparse
import contextlib
import fcntl
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Generator, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import NoReturn

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# All settings come from a TOML file, no built-in defaults
DEFAULT_CONFIG = '/etc/wireguard/wg-peer.toml'
CONFIG_ENV = 'WG_PEER_CONFIG'  # environment variable that overrides DEFAULT_CONFIG

# key -> expected type(s); every key is required
SCHEMA = {
    'endpoint_host': str,
    'endpoint_port': int,
    'interface': str,
    'wg_dir': str,
    'vpn_subnet': str,
    'client_allowed_ips': list,
    'client_dns': list,
    'keepalive': int,
    'use_psk': bool,
}

# All patterns are used with fullmatch()
# client names
NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,32}')
# client name patterns in words for help and error messages
NAME_RULE = '1-32 chars of A-Z a-z 0-9 _ -'
# wg-quick accepts as interface names
IFACE_RE = re.compile(r'[A-Za-z0-9_=+.-]{1,15}')  # what wg-quick accepts as an interface name
# hostname
HOSTNAME_RE = re.compile(r'[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?')
# IPv6 without scope ids (those may contain anything, even newlines)
IP_CHARS_RE = re.compile(r'[0-9A-Fa-f:./]+')
# public key: base64 of exactly 32 bytes
PUBKEY_RE = re.compile(r'[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=')

# Markers wrapping a managed peer in the server conf, each followed by " <name>"
BEGIN_MARK = '# BEGIN MANAGED PEER'
END_MARK = '# END MANAGED PEER'
MARKER_RE = re.compile(rf'({re.escape(BEGIN_MARK)}|{re.escape(END_MARK)}) (\S+)[ \t]*')

PRIVKEY_PLACEHOLDER = '<PASTE PRIVATE KEY OF THIS DEVICE>'

# Files inside wg_dir, next to the server conf <interface>.conf
# clients directory: one <name>.conf per peer
CLIENTS_DIR = 'wg-peer-clients'
LOCK_FILE = '.wg-peer.lock'
# backups: <interface>.conf + infix + timestamp
BACKUP_INFIX = '.bak.'
BACKUP_STAMP = '%Y%m%d-%H%M%S-%f'
KEEP_BACKUPS = 10

# tools required by root commands
REQUIRED_TOOLS = ('wg', 'wg-quick')  # needed by ROOT_COMMANDS
# commands requiring root
ROOT_COMMANDS = ('add', 'remove', 'sync')  # the commands that change things


def die(msg: str) -> NoReturn:
    print(f'error: {msg}', file=sys.stderr)
    sys.exit(1)


def run(*cmd: str, stdin: str | None = None) -> str:
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=True)
    if r.stderr.strip():  # warnings of a successful command, e.g. wg-quick's "world accessible" one
        print(r.stderr.strip(), file=sys.stderr)
    return r.stdout.strip()


def cmd_error(e: subprocess.CalledProcessError) -> str:
    reason = (e.stderr or '').strip() or f'exit status {e.returncode}'
    return f"'{' '.join(e.cmd)}' failed: {reason}"


# ---------- settings file ----------
def parse_net(value: str) -> IPNetwork:
    if not IP_CHARS_RE.fullmatch(value):
        raise ValueError(f'{value!r} does not appear to be an IPv4 or IPv6 network')
    return ipaddress.ip_network(value)


def parse_addr(value: str) -> IPAddress:
    if not IP_CHARS_RE.fullmatch(value):
        raise ValueError(f'{value!r} does not appear to be an IPv4 or IPv6 address')
    return ipaddress.ip_address(value)


def load_config(path: Path) -> dict:
    try:
        with path.open('rb') as f:
            cfg = tomllib.load(f)
    except FileNotFoundError:
        die(f'config file {path} not found (copy wg-peer.example.toml there and edit it)')
    except tomllib.TOMLDecodeError as e:
        die(f'{path}: invalid TOML: {e}')

    missing = sorted(SCHEMA.keys() - cfg.keys())
    unknown = sorted(cfg.keys() - SCHEMA.keys())
    if missing:
        die(f'{path}: missing key(s): {", ".join(missing)}')
    if unknown:
        die(f'{path}: unknown key(s): {", ".join(unknown)}')
    for key, typ in SCHEMA.items():
        val = cfg[key]
        if not isinstance(val, typ) or (typ is int and isinstance(val, bool)):
            die(f"{path}: '{key}' must be of type {typ.__name__}")
        if isinstance(val, list) and not all(isinstance(v, str) for v in val):
            die(f"{path}: '{key}' must be a list of strings")

    # Everything below ends up verbatim in a conf file, so it is validated and written back in normalised form
    try:
        cfg['vpn_subnet'] = str(parse_net(cfg['vpn_subnet']))
        cfg['client_allowed_ips'] = [str(parse_net(net)) for net in cfg['client_allowed_ips']]
        cfg['client_dns'] = [str(parse_addr(ip)) for ip in cfg['client_dns']]
    except ValueError as e:
        die(f'{path}: {e}')
    if not cfg['client_allowed_ips']:
        die(f"{path}: 'client_allowed_ips' must not be empty")
    if not 1 <= cfg['endpoint_port'] <= 65535:
        die(f"{path}: 'endpoint_port' must be 1-65535")
    if not 0 <= cfg['keepalive'] <= 65535:
        die(f"{path}: 'keepalive' must be 0-65535")
    if not IFACE_RE.fullmatch(cfg['interface']):
        die(f"{path}: 'interface' must be 1-15 chars of A-Z a-z 0-9 _ = + . -")
    if not Path(cfg['wg_dir']).is_absolute():
        die(f"{path}: 'wg_dir' must be an absolute path")
    try:
        cfg['endpoint_host'] = str(parse_addr(cfg['endpoint_host']))
    except ValueError:
        if not HOSTNAME_RE.fullmatch(cfg['endpoint_host']):
            die(f"{path}: 'endpoint_host' must be a hostname or an IP address (no port, no brackets)")
    return cfg


# ---------- server conf text ----------
@dataclass(frozen=True)
class Block:
    """A managed peer: the lines from its BEGIN marker (index `start`) to its END marker (index `end`)."""

    name: str
    start: int
    end: int
    body: str

    def setting(self, key: str) -> str | None:
        return next((v for _, k, v in settings(self.body) if k == key), None)


def settings(text: str) -> Iterator[tuple[int, str, str]]:
    """Yield (line number, lower-cased key, value) of each `Key = value` line. Like wg, ignores key case and inline comments."""
    for no, line in enumerate(text.splitlines(), 1):
        key, sep, value = line.split('#', 1)[0].partition('=')
        if sep:
            yield no, key.strip().lower(), value.strip()


def managed_blocks(text: str) -> dict[str, Block]:
    """Managed peers by name. Dies on markers that are malformed, unbalanced or duplicated rather than guess what they enclose."""
    blocks: dict[str, Block] = {}
    lines = text.splitlines()
    current: tuple[str, int] | None = None  # name and line index of the block we are inside
    for i, line in enumerate(lines):
        if not line.startswith((BEGIN_MARK, END_MARK)):
            continue
        m = MARKER_RE.fullmatch(line)
        if not m or not NAME_RE.fullmatch(m.group(2)):
            die(f'server conf line {i + 1}: malformed marker {line!r}')
        kind, name = m.groups()
        if kind == BEGIN_MARK:
            if current:
                die(f"server conf line {i + 1}: peer '{name}' begins inside peer '{current[0]}' (line {current[1] + 1}), which has no END marker")
            if name in blocks:
                die(f"server conf line {i + 1}: peer '{name}' is defined twice")
            current = (name, i)
        else:
            if not current or current[0] != name:
                die(f"server conf line {i + 1}: '{END_MARK} {name}' without a matching BEGIN marker")
            blocks[name] = Block(name, current[1], i, '\n'.join(lines[current[1] + 1 : i]))
            current = None
    if current:
        die(f"server conf line {current[1] + 1}: peer '{current[0]}' has no END marker")
    return blocks


def append_block(text: str, block: str) -> str:
    return text.rstrip('\n') + '\n\n' + block + '\n'


def remove_block(text: str, block: Block) -> str:
    lines = text.splitlines()
    start = block.start
    while start > 0 and not lines[start - 1].strip():  # also drop the blank line(s) separating it from what precedes
        start -= 1
    del lines[start : block.end + 1]
    return '\n'.join(lines).rstrip('\n') + '\n'


def used_networks(text: str) -> list[IPNetwork]:
    """Everything the conf already claims: the hub's own Address(es) and the AllowedIPs of all peers, managed or not."""
    nets = []
    for no, key, value in settings(text):
        if key not in ('address', 'allowedips'):
            continue
        for item in filter(None, (i.strip() for i in value.split(','))):
            try:
                iface = ipaddress.ip_interface(item)
            except ValueError:
                die(f'server conf line {no}: cannot parse address {item!r}')
            # the hub's Address claims a single host, a peer's AllowedIPs the whole network
            nets.append(ipaddress.ip_network(iface.ip) if key == 'address' else iface.network)
    return nets


def next_free_ip(text: str, subnet: IPNetwork) -> IPAddress:
    # A network covering the whole subnet is a routing statement, not an allocation inside it
    used = [n for n in used_networks(text) if n.prefixlen > subnet.prefixlen and n.network_address in subnet]
    for ip in subnet.hosts():
        if not any(ip in n for n in used):
            return ip
    die(f'no free address left in {subnet}')


def render_server_block(name: str, pubkey: str, psk: str | None, ip: IPAddress) -> str:
    lines = [f'{BEGIN_MARK} {name}', '[Peer]', f'# Name = {name}', f'PublicKey = {pubkey}']
    if psk:
        lines.append(f'PresharedKey = {psk}')
    lines += [f'AllowedIPs = {ip}/{ip.max_prefixlen}', f'{END_MARK} {name}']
    return '\n'.join(lines)


def render_client_conf(cfg: dict, name: str, privkey: str | None, ip: IPAddress, server_pubkey: str, psk: str | None) -> str:
    host, port, dns, keepalive = cfg['endpoint_host'], cfg['endpoint_port'], cfg['client_dns'], cfg['keepalive']
    if ':' in host:  # IPv6 literal
        host = f'[{host}]'
    lines = ['[Interface]', f'# Name = {name}', f'PrivateKey = {privkey or PRIVKEY_PLACEHOLDER}', f'Address = {ip}/{ip.max_prefixlen}']
    if dns:
        lines.append(f'DNS = {", ".join(dns)}')
    lines += ['', '[Peer]', f'PublicKey = {server_pubkey}']
    if psk:
        lines.append(f'PresharedKey = {psk}')
    lines += [f'Endpoint = {host}:{port}', f'AllowedIPs = {", ".join(cfg["client_allowed_ips"])}']
    if keepalive:
        lines.append(f'PersistentKeepalive = {keepalive}')
    return '\n'.join(lines) + '\n'


# ---------- files and output ----------
def write_private(path: Path, content: str) -> None:
    """Create a new 0600 file. Refuses an existing file or symlink, whose mode and target we would not control."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(content)


def print_qr(conf_text: str) -> None:
    if not sys.stdout.isatty():  # keep `wg-peer show x > x.conf` a usable conf file
        return
    if shutil.which('qrencode'):
        print(run('qrencode', '-t', 'ansiutf8', stdin=conf_text))
    else:
        print("(install 'qrencode' to get a QR code for the mobile app)", file=sys.stderr)


def age(seconds: int) -> str:
    for unit, size in (('d', 86400), ('h', 3600), ('m', 60)):
        if seconds >= size:
            return f'{seconds // size}{unit} ago'
    return f'{max(seconds, 0)}s ago'


class WG:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.dir = Path(cfg['wg_dir'])
        self.iface = cfg['interface']
        self.conf = self.dir / f'{self.iface}.conf'
        self.clients = self.dir / CLIENTS_DIR
        self.subnet = ipaddress.ip_network(cfg['vpn_subnet'])

    # ---------- helpers ----------
    @contextlib.contextmanager
    def locked(self) -> Generator[None, None, None]:
        """For the commands that change things: check the tools, and keep parallel runs from picking the same IP or losing each other's edit."""
        for tool in REQUIRED_TOOLS:
            if not shutil.which(tool):
                die(f"'{tool}' not found (install wireguard-tools)")
        fd = os.open(self.dir / LOCK_FILE, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def read_conf(self) -> str:
        try:
            return self.conf.read_text()
        except FileNotFoundError:
            die(f'server conf {self.conf} not found')

    def read_conf_for_edit(self) -> str:
        text = self.read_conf()
        if any(k == 'saveconfig' and v.lower() == 'true' for _, k, v in settings(text)):
            die(f'{self.conf} has SaveConfig = true: wg-quick would rewrite the file without the peer markers. Set it to false first.')
        return text

    def write_conf(self, old: str, new: str) -> None:
        """Atomically replace the server conf, keeping its previous content as a backup."""
        stamp = datetime.now().strftime(BACKUP_STAMP)
        write_private(self.conf.with_name(f'{self.conf.name}{BACKUP_INFIX}{stamp}'), old)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix='.wg-peer.')  # created 0600
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(new)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.conf)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
        # every backup holds the hub's private key, so don't let them pile up
        for stale in sorted(self.dir.glob(f'{self.conf.name}{BACKUP_INFIX}*'))[:-KEEP_BACKUPS]:
            stale.unlink()

    def client_path(self, name: str) -> Path:
        return self.clients / f'{name}.conf'

    def apply(self) -> bool:
        """Make the running interface match the server conf. Returns False if the interface is down."""
        if self.iface not in run('wg', 'show', 'interfaces').split():
            print(f"note: {self.iface} is not up; changes apply on next 'wg-quick up {self.iface}'", file=sys.stderr)
            return False
        try:
            # the path, not the interface name: wg-quick would look that up in /etc/wireguard, whatever wg_dir is
            stripped = run('wg-quick', 'strip', str(self.conf))
            with tempfile.NamedTemporaryFile('w', dir=self.dir, prefix='.wg-strip.') as f:  # created 0600
                f.write(stripped + '\n')
                f.flush()
                run('wg', 'syncconf', self.iface, f.name)
        except subprocess.CalledProcessError as e:
            die(
                f'{self.conf} is written but was NOT applied, the running interface {self.iface} is unchanged.\n'
                f'  {cmd_error(e)}\n'
                "  Fix the cause, then run 'wg-peer sync'."
            )
        print(f'applied to running interface {self.iface}')
        return True

    def handshakes(self) -> dict[str, int] | None:
        """Public key -> time of last handshake (epoch seconds, 0 = never) on the running interface; None if that can't be queried."""
        if not shutil.which('wg'):
            return None
        r = subprocess.run(['wg', 'show', self.iface, 'dump'], capture_output=True, text=True, check=False)
        if r.returncode != 0:  # interface down, or we are not root
            return None
        out = {}
        for line in r.stdout.splitlines()[1:]:  # first line is the interface itself
            fields = line.split('\t')
            if len(fields) >= 5 and fields[4].isdigit():
                out[fields[0]] = int(fields[4])
        return out

    # ---------- commands ----------
    def add(self, name: str, pubkey: str | None) -> None:
        with self.locked():
            text = self.read_conf_for_edit()
            if name in managed_blocks(text):
                die(f"peer '{name}' already exists")
            path = self.client_path(name)
            if path.exists() or path.is_symlink():
                die(f'{path} already exists although there is no such peer; delete it first')

            server_priv = next((v for _, k, v in settings(text) if k == 'privatekey'), None)
            if not server_priv:
                die(f'no PrivateKey in {self.conf}')
            server_pub = run('wg', 'pubkey', stdin=server_priv)
            if pubkey is None:
                priv = run('wg', 'genkey')
                pub = run('wg', 'pubkey', stdin=priv)
            else:
                priv, pub = None, pubkey.strip()
                if not PUBKEY_RE.fullmatch(pub):
                    die('--pubkey is not a valid WireGuard key')
                if pub == server_pub:
                    die("--pubkey is the hub's own public key")
                if any(k == 'publickey' and v == pub for _, k, v in settings(text)):
                    die(f'--pubkey already belongs to a peer in {self.conf}')
            ip = next_free_ip(text, self.subnet)
            psk = run('wg', 'genpsk') if self.cfg['use_psk'] else None

            # Client conf first: a peer in the server conf whose private key was never stored would be useless
            client_text = render_client_conf(self.cfg, name, priv, ip, server_pub, psk)
            self.clients.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.clients, 0o700)
            write_private(path, client_text)
            try:
                self.write_conf(text, append_block(text, render_server_block(name, pub, psk, ip)))
            except BaseException:
                path.unlink(missing_ok=True)
                raise
            print(f"added peer '{name}' with {ip}\nclient conf: {path}")
            self.apply()

        if priv:
            print_qr(client_text)
        else:
            print('\n' + client_text)
            print('Copy this to the device and replace the PrivateKey placeholder with its own key.')

    def show(self, name: str) -> None:
        path = self.client_path(name)
        try:
            text = path.read_text()
        except FileNotFoundError:
            die(f'no client conf {path}')
        sys.stdout.write(text)
        if PRIVKEY_PLACEHOLDER in text:
            print("(no QR: this peer's private key lives only on the device)", file=sys.stderr)
        else:
            print_qr(text)

    def remove(self, name: str) -> None:
        with self.locked():
            text = self.read_conf_for_edit()
            block = managed_blocks(text).get(name)
            if not block:
                die(f"peer '{name}' not found (only marker-managed peers can be removed)")
            pub = block.setting('publickey')
            self.write_conf(text, remove_block(text, block))
            self.client_path(name).unlink(missing_ok=True)
            if self.apply() and pub in run('wg', 'show', self.iface, 'peers').split():
                die(f"peer '{name}' is gone from {self.conf} but its key is still active on {self.iface}: is it in another [Peer] section?")
            print(f"removed peer '{name}'")

    def sync(self) -> None:
        with self.locked():
            self.apply()

    def list_peers(self) -> None:
        text = self.read_conf()
        if any(k == 'saveconfig' and v.lower() == 'true' for _, k, v in settings(text)):
            print(f'warning: {self.conf} has SaveConfig = true; wg-quick will drop the peer markers when it saves', file=sys.stderr)
        handshakes = self.handshakes()
        now = int(time.time())
        rows = [('NAME', 'ADDRESS', 'LAST HANDSHAKE')]
        for name, block in managed_blocks(text).items():
            last = None if handshakes is None else handshakes.get(block.setting('publickey') or '')
            if handshakes is None:
                seen = '-'  # interface down or not queryable (needs root)
            elif last is None:
                seen = "not active (run 'wg-peer sync')"
            else:
                seen = age(now - last) if last else 'never'
            rows.append((name, block.setting('allowedips') or '?', seen))
        widths = [max(len(row[col]) for row in rows) for col in (0, 1)]
        for name, ips, seen in rows:
            print(f'{name:<{widths[0]}}  {ips:<{widths[1]}}  {seen}')


def main() -> None:
    summary, _, details = (__doc__ or '').partition('\n\n')
    p = argparse.ArgumentParser(prog='wg-peer', description=summary, epilog=details, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument(
        '-c',
        '--config',
        type=Path,
        metavar='FILE',
        default=Path(os.environ.get(CONFIG_ENV, DEFAULT_CONFIG)),
        help=f'TOML config file (default: ${CONFIG_ENV} or {DEFAULT_CONFIG})',
    )
    sub = p.add_subparsers(dest='cmd', required=True, metavar='COMMAND')
    name_help = f'peer name: {NAME_RULE}'
    a = sub.add_parser('add', help='create a peer at the next free IP, print its QR code')
    a.add_argument('name', help=name_help)
    a.add_argument(
        '--pubkey',
        metavar='KEY',
        help='public key of a device that made its own key pair; no private key or QR code is produced, the device fills in its own key',
    )
    sub.add_parser('show', help="print an existing peer's client conf and QR code").add_argument('name', help=name_help)
    sub.add_parser('remove', help='delete a peer from the server conf, and its client conf').add_argument('name', help=name_help)
    sub.add_parser('list', help='list managed peers with their IP and last handshake')
    sub.add_parser('sync', help='apply the server conf to the running interface, e.g. after an apply failed')
    args = p.parse_args()

    if getattr(args, 'name', None) is not None and not NAME_RE.fullmatch(args.name):
        die(f'name must be {NAME_RULE}')
    if args.cmd in ROOT_COMMANDS and os.geteuid() != 0:
        die(f"'{args.cmd}' must run as root")

    try:
        wg = WG(load_config(args.config))
        if args.cmd == 'add':
            wg.add(args.name, args.pubkey)
        elif args.cmd == 'show':
            wg.show(args.name)
        elif args.cmd == 'remove':
            wg.remove(args.name)
        elif args.cmd == 'sync':
            wg.sync()
        else:
            wg.list_peers()
    except subprocess.CalledProcessError as e:
        die(cmd_error(e))
    except OSError as e:
        die(f'{e} (run as root?)' if isinstance(e, PermissionError) and os.geteuid() != 0 else str(e))


if __name__ == '__main__':
    main()
