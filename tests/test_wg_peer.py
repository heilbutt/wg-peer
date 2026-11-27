"""Tests for wg_peer. The end-to-end ones run against fake `wg` / `wg-quick` scripts, so they need neither root nor WireGuard."""

import ipaddress
import os
import stat
import tomllib
from pathlib import Path

import pytest

import wg_peer
from wg_peer import BEGIN_MARK, END_MARK, WG

REPO = Path(__file__).parent.parent
SERVER_KEY = 'S' + 'A' * 42 + '='
CLIENT_PUBKEY = 'c' * 42 + 'A='

BASE_CONF = f"""[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = {SERVER_KEY}
"""

CONFIG = {
    'endpoint_host': 'vpn.example.org',
    'endpoint_port': 51820,
    'interface': 'wg0',
    'wg_dir': '/etc/wireguard',
    'vpn_subnet': '10.8.0.0/24',
    'client_allowed_ips': ['10.8.0.0/24'],
    'client_dns': ['10.8.0.1'],
    'keepalive': 25,
    'use_psk': True,
}


def block(name: str, ip: str, key: str = 'k') -> str:
    return f'{BEGIN_MARK} {name}\n[Peer]\nPublicKey = {key}\nAllowedIPs = {ip}\n{END_MARK} {name}\n'


def dies(capsys: pytest.CaptureFixture, fn, *args) -> str:
    """Run fn, expect it to die(), return the error message."""
    with pytest.raises(SystemExit) as e:
        fn(*args)
    assert e.value.code == 1
    return capsys.readouterr().err


# ---------- markers ----------
def test_managed_blocks_finds_marked_peers_only():
    text = BASE_CONF + '\n[Peer]\nPublicKey = hand\nAllowedIPs = 10.8.0.9/32\n\n' + block('alice', '10.8.0.2/32') + '\n' + block('bob', '10.8.0.3/32')
    blocks = wg_peer.managed_blocks(text)
    assert list(blocks) == ['alice', 'bob']
    assert blocks['bob'].setting('allowedips') == '10.8.0.3/32'


def test_marker_tolerates_trailing_whitespace():
    text = BASE_CONF + f'{BEGIN_MARK} alice  \n[Peer]\n{END_MARK} alice\t\n'
    assert list(wg_peer.managed_blocks(text)) == ['alice']


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'{BEGIN_MARK} a\n[Peer]\n' + block('b', '10.8.0.3/32') + block('a', '10.8.0.2/32'), 'has no END marker'),
        (f'{BEGIN_MARK} a\n[Peer]\n', 'has no END marker'),
        (f'[Peer]\n{END_MARK} a\n', 'without a matching BEGIN'),
        (f'{BEGIN_MARK} a\n[Peer]\n{END_MARK} b\n', 'without a matching BEGIN'),
        (block('a', '10.8.0.2/32') + block('a', '10.8.0.3/32'), 'defined twice'),
        (f'{BEGIN_MARK} bob.phone\n[Peer]\n{END_MARK} bob.phone\n', 'malformed marker'),
        (f'{BEGIN_MARK}\n[Peer]\n{END_MARK}\n', 'malformed marker'),
    ],
)
def test_broken_markers_are_refused(capsys, text, expected):
    assert expected in dies(capsys, wg_peer.managed_blocks, text)


@pytest.mark.parametrize('name', ['alice', 'a', 'ab'])
def test_remove_block_leaves_the_rest_untouched(name):
    peers = {'alice': '10.8.0.2/32', 'a': '10.8.0.3/32', 'ab': '10.8.0.4/32'}
    text = BASE_CONF
    for peer, ip in peers.items():
        text = wg_peer.append_block(text, block(peer, ip).rstrip('\n'))

    remaining = wg_peer.remove_block(text, wg_peer.managed_blocks(text)[name])

    expected = BASE_CONF
    for peer, ip in peers.items():
        if peer != name:
            expected = wg_peer.append_block(expected, block(peer, ip).rstrip('\n'))
    assert remaining == expected


@pytest.mark.parametrize('name', ['abc\n', '', 'a b', 'a/b', '..', 'x' * 33])
def test_name_pattern_rejects(name):
    assert not wg_peer.NAME_RE.fullmatch(name)


# ---------- IP allocation ----------
@pytest.mark.parametrize(
    ('peer_lines', 'subnet', 'expected'),
    [
        ('', '10.8.0.0/24', '10.8.0.2'),
        ('AllowedIPs = 10.8.0.2/32', '10.8.0.0/24', '10.8.0.3'),
        ('AllowedIPs = 10.8.0.2/32 # laptop', '10.8.0.0/24', '10.8.0.3'),  # inline comment
        ('allowedips = 10.8.0.2/32', '10.8.0.0/24', '10.8.0.3'),  # wg ignores key case
        ('AllowedIPs = 10.8.0.2', '10.8.0.0/24', '10.8.0.3'),  # no prefix length
        ('AllowedIPs = 10.8.0.2/31', '10.8.0.0/24', '10.8.0.4'),  # wider prefix claims all its addresses
        ('AllowedIPs = 10.8.0.2/32, 192.168.7.0/24, 10.8.0.3/32', '10.8.0.0/24', '10.8.0.4'),
        ('AllowedIPs = 10.8.0.2/32\nAllowedIPs = 10.8.0.4/32', '10.8.0.0/24', '10.8.0.3'),  # first gap is reused
        ('AllowedIPs = 10.8.0.0/24', '10.8.0.0/24', '10.8.0.2'),  # covers the subnet: routing, not an allocation
        ('AllowedIPs = 0.0.0.0/0, ::/0', '10.8.0.0/24', '10.8.0.2'),
        ('AllowedIPs = fd00:8::1/128, fd00:8::2/128', 'fd00:8::/64', 'fd00:8::3'),
        ('AllowedIPs =', '10.8.0.0/24', '10.8.0.2'),
    ],
)
def test_next_free_ip(peer_lines, subnet, expected):
    text = BASE_CONF + '\n[Peer]\n' + peer_lines + '\n'
    assert str(wg_peer.next_free_ip(text, ipaddress.ip_network(subnet))) == expected


def test_next_free_ip_dies_when_subnet_is_full(capsys):
    text = BASE_CONF.replace('10.8.0.1/24', '10.8.0.1/30') + '[Peer]\nAllowedIPs = 10.8.0.2/32\n'
    assert 'no free address' in dies(capsys, wg_peer.next_free_ip, text, ipaddress.ip_network('10.8.0.0/30'))


def test_unparseable_address_is_an_error_not_a_free_ip(capsys):
    text = BASE_CONF + '[Peer]\nAllowedIPs = 10.8.0.2/32; 10.8.0.3/32\n'
    assert 'line 6: cannot parse address' in dies(capsys, wg_peer.next_free_ip, text, ipaddress.ip_network('10.8.0.0/24'))


# ---------- rendering ----------
def test_render_with_generated_key_and_psk():
    ip = ipaddress.ip_address('10.8.0.2')
    assert wg_peer.render_server_block('alice', 'PUB', 'PSK', ip) == (
        f'{BEGIN_MARK} alice\n[Peer]\n# Name = alice\nPublicKey = PUB\nPresharedKey = PSK\nAllowedIPs = 10.8.0.2/32\n{END_MARK} alice'
    )
    assert wg_peer.render_client_conf(CONFIG, 'alice', 'PRIV', ip, 'SRV', 'PSK') == (
        '[Interface]\n# Name = alice\nPrivateKey = PRIV\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\n'
        '\n[Peer]\nPublicKey = SRV\nPresharedKey = PSK\nEndpoint = vpn.example.org:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 25\n'
    )


def test_render_ipv6_without_optional_lines():
    cfg = CONFIG | {'endpoint_host': '2001:db8::1', 'client_dns': [], 'keepalive': 0, 'client_allowed_ips': ['0.0.0.0/0', '::/0']}
    ip = ipaddress.ip_address('fd00:8::2')
    assert wg_peer.render_server_block('alice', 'PUB', None, ip) == (
        f'{BEGIN_MARK} alice\n[Peer]\n# Name = alice\nPublicKey = PUB\nAllowedIPs = fd00:8::2/128\n{END_MARK} alice'
    )
    assert wg_peer.render_client_conf(cfg, 'alice', None, ip, 'SRV', None) == (
        f'[Interface]\n# Name = alice\nPrivateKey = {wg_peer.PRIVKEY_PLACEHOLDER}\nAddress = fd00:8::2/128\n'
        '\n[Peer]\nPublicKey = SRV\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n'
    )


# ---------- settings file ----------
def write_toml(path: Path, cfg: dict) -> Path:
    def value(v):
        if isinstance(v, bool):
            return str(v).lower()
        if isinstance(v, list):
            return '[' + ', '.join(value(i) for i in v) + ']'
        if isinstance(v, int):
            return str(v)
        return '"' + v.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'  # a TOML basic string

    path.write_text(''.join(f'{k} = {value(v)}\n' for k, v in cfg.items()))
    return path


def test_example_config_is_valid():
    cfg = wg_peer.load_config(REPO / 'wg-peer.example.toml')
    assert cfg.keys() == wg_peer.SCHEMA.keys()


def test_config_is_normalised(tmp_path):
    cfg = CONFIG | {'client_allowed_ips': ['10.8.0.0/255.255.255.0'], 'endpoint_host': '2001:DB8::1'}
    loaded = wg_peer.load_config(write_toml(tmp_path / 'c.toml', cfg))
    assert loaded['client_allowed_ips'] == ['10.8.0.0/24']
    assert loaded['endpoint_host'] == '2001:db8::1'


@pytest.mark.parametrize(
    ('change', 'expected'),
    [
        ({'endpoint_host': ''}, "'endpoint_host' must be"),
        ({'endpoint_host': 'vpn.example.org:51820'}, "'endpoint_host' must be"),
        ({'endpoint_host': 'host\nPostUp = id'}, "'endpoint_host' must be"),
        ({'endpoint_port': 0}, "'endpoint_port' must be"),
        ({'endpoint_port': True}, 'must be of type int'),
        ({'interface': '../../tmp/x'}, "'interface' must be"),
        ({'interface': 'a-name-longer-than-15'}, "'interface' must be"),
        ({'wg_dir': 'etc/wireguard'}, "'wg_dir' must be an absolute path"),
        ({'vpn_subnet': '10.8.0.1/24'}, 'host bits set'),
        ({'client_allowed_ips': []}, "'client_allowed_ips' must not be empty"),
        ({'client_allowed_ips': ['::%0\nPostUp = id #/0']}, 'does not appear to be'),
        ({'client_dns': ['fe80::1%eth0\nPostUp = id']}, 'does not appear to be'),
        ({'client_dns': [1]}, 'must be a list of strings'),
        ({'keepalive': -1}, "'keepalive' must be"),
        ({'extra': 1}, 'unknown key(s): extra'),
    ],
)
def test_bad_config_is_refused(tmp_path, capsys, change, expected):
    path = write_toml(tmp_path / 'c.toml', CONFIG | change)
    tomllib.loads(path.read_text())  # the file itself must be valid TOML, or we would test the wrong error
    assert expected in dies(capsys, wg_peer.load_config, path)


def test_missing_key_and_missing_file(tmp_path, capsys):
    cfg = {k: v for k, v in CONFIG.items() if k != 'use_psk'}
    assert 'missing key(s): use_psk' in dies(capsys, wg_peer.load_config, write_toml(tmp_path / 'c.toml', cfg))
    assert 'not found' in dies(capsys, wg_peer.load_config, tmp_path / 'nope.toml')


# ---------- end to end, with fake wg / wg-quick ----------
FAKE_WG = r"""#!/bin/sh
state="$FAKE_WG_STATE"
case "$1" in
genkey | genpsk)
    n=$(($(cat "$state/n" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$state/n"
    printf 'K%042d=\n' "$n"
    ;;
pubkey)
    read -r key
    echo "P${key#?}"
    ;;
syncconf)
    if [ -e "$state/fail" ]; then
        echo 'fake wg: cannot sync' >&2
        exit 1
    fi
    cp "$3" "$state/synced"
    ;;
show)
    if [ "$2" = interfaces ]; then
        cat "$state/interfaces" 2>/dev/null
        exit 0
    fi
    [ -e "$state/interfaces" ] || exit 1
    keys=$(sed -n 's/^PublicKey *= *//p' "$state/synced" 2>/dev/null)
    case "$3" in
    peers) echo "$keys" ;;
    dump)
        printf 'priv\tpub\t51820\toff\n'
        for k in $keys; do printf '%s\t(none)\t(none)\t10.8.0.2/32\t0\t0\t0\toff\n' "$k"; done
        ;;
    esac
    ;;
esac
"""

FAKE_WG_QUICK = r"""#!/bin/sh
[ "$1" = strip ] || exit 1
echo "$2" >"$FAKE_WG_STATE/strip-arg"
grep -v '^#' "$2"
"""


class Hub:
    def __init__(self, tmp_path: Path):
        self.state = tmp_path / 'state'
        self.dir = tmp_path / 'wg'
        self.conf = self.dir / 'wg0.conf'
        self.wg = WG(CONFIG | {'wg_dir': str(self.dir)})
        self.up()

    def up(self) -> None:
        (self.state / 'interfaces').write_text('wg0\n')

    def down(self) -> None:
        (self.state / 'interfaces').unlink()

    def synced(self) -> str:
        """What the running interface was last synced with."""
        path = self.state / 'synced'
        return path.read_text() if path.exists() else ''

    def backups(self) -> list[Path]:
        return sorted(self.dir.glob('wg0.conf.bak.*'))


@pytest.fixture
def hub(tmp_path, monkeypatch) -> Hub:
    bindir = tmp_path / 'bin'
    for d in ('bin', 'state', 'wg'):
        (tmp_path / d).mkdir()
    for tool, script in (('wg', FAKE_WG), ('wg-quick', FAKE_WG_QUICK)):
        (bindir / tool).write_text(script)
        (bindir / tool).chmod(0o755)
    (tmp_path / 'wg' / 'wg0.conf').write_text(BASE_CONF)
    monkeypatch.setenv('PATH', f'{bindir}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('FAKE_WG_STATE', str(tmp_path / 'state'))
    return Hub(tmp_path)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_add_writes_both_confs_and_applies(hub, capsys):
    hub.wg.add('alice', None)

    block = wg_peer.managed_blocks(hub.conf.read_text())['alice']
    assert block.setting('allowedips') == '10.8.0.2/32'  # .1 is the hub itself
    pub = block.setting('publickey')
    client = hub.dir / 'clients' / 'alice.conf'
    assert 'Address = 10.8.0.2/32' in client.read_text()
    assert f'PublicKey = P{SERVER_KEY[1:]}' in client.read_text()
    assert block.setting('presharedkey') in client.read_text()
    assert mode(client) == 0o600
    assert mode(client.parent) == 0o700
    assert mode(hub.conf) == 0o600

    assert (hub.state / 'strip-arg').read_text().strip() == str(hub.conf)  # the path, so wg_dir is honoured
    assert f'PublicKey = {pub}' in hub.synced()
    [backup] = hub.backups()
    assert backup.read_text() == BASE_CONF
    assert mode(backup) == 0o600
    assert "added peer 'alice' with 10.8.0.2" in capsys.readouterr().out


def test_add_then_remove_restores_the_conf(hub, capsys):
    hub.wg.add('alice', None)
    hub.wg.add('bob', None)
    with_alice_and_bob = hub.conf.read_text()
    hub.wg.add('carol', None)
    hub.wg.remove('carol')
    assert hub.conf.read_text() == with_alice_and_bob
    hub.wg.remove('bob')
    hub.wg.remove('alice')
    assert hub.conf.read_text() == BASE_CONF
    assert 'PublicKey' not in hub.synced()
    assert not list((hub.dir / 'clients').iterdir())
    assert "removed peer 'alice'" in capsys.readouterr().out


def test_freed_ip_is_reused_and_names_are_unique(hub, capsys):
    hub.wg.add('alice', None)
    hub.wg.add('bob', None)
    hub.wg.remove('alice')
    hub.wg.add('carol', None)
    peers = wg_peer.managed_blocks(hub.conf.read_text())
    assert {n: b.setting('allowedips') for n, b in peers.items()} == {'bob': '10.8.0.3/32', 'carol': '10.8.0.2/32'}
    assert 'already exists' in dies(capsys, hub.wg.add, 'bob', None)


def test_add_with_pubkey(hub, capsys):
    hub.wg.add('phone', f'  {CLIENT_PUBKEY}\n')
    out = capsys.readouterr().out
    assert wg_peer.managed_blocks(hub.conf.read_text())['phone'].setting('publickey') == CLIENT_PUBKEY
    assert wg_peer.PRIVKEY_PLACEHOLDER in (hub.dir / 'clients' / 'phone.conf').read_text()
    assert wg_peer.PRIVKEY_PLACEHOLDER in out

    before = hub.conf.read_text()
    assert 'already belongs to a peer' in dies(capsys, hub.wg.add, 'tablet', CLIENT_PUBKEY)
    assert "hub's own public key" in dies(capsys, hub.wg.add, 'tablet', 'P' + SERVER_KEY[1:])
    for bad in ('', 'short', CLIENT_PUBKEY + 'x', 'B' * 43 + '='):  # the last one is base64, but of 32 bytes plus stray bits
        assert 'not a valid WireGuard key' in dies(capsys, hub.wg.add, 'tablet', bad)
    assert hub.conf.read_text() == before


def test_failed_apply_is_reported_and_sync_recovers(hub, capsys):
    hub.wg.add('alice', None)
    pub = wg_peer.managed_blocks(hub.conf.read_text())['alice'].setting('publickey')
    (hub.state / 'fail').touch()

    err = dies(capsys, hub.wg.remove, 'alice')
    assert 'NOT applied' in err
    assert 'fake wg: cannot sync' in err  # the tool's own message is shown
    assert "run 'wg-peer sync'" in err
    assert 'alice' not in hub.conf.read_text()
    assert pub in hub.synced()  # still live: this is what the error is about

    (hub.state / 'fail').unlink()
    hub.wg.sync()
    assert pub not in hub.synced()


def test_interface_down_only_edits_files(hub, capsys):
    hub.down()
    hub.wg.add('alice', None)
    assert 'alice' in wg_peer.managed_blocks(hub.conf.read_text())
    assert hub.synced() == ''
    assert 'wg0 is not up' in capsys.readouterr().err


def test_failed_client_write_leaves_server_conf_alone(hub):
    (hub.dir / 'clients').write_text('in the way')
    with pytest.raises(FileExistsError):
        hub.wg.add('alice', None)
    assert hub.conf.read_text() == BASE_CONF
    assert hub.backups() == []


def test_stale_client_conf_is_not_overwritten(hub, capsys):
    (hub.dir / 'clients').mkdir()
    (hub.dir / 'clients' / 'alice.conf').write_text('old')
    assert 'already exists' in dies(capsys, hub.wg.add, 'alice', None)
    assert (hub.dir / 'clients' / 'alice.conf').read_text() == 'old'
    assert hub.conf.read_text() == BASE_CONF


def test_saveconfig_is_refused(hub, capsys):
    hub.conf.write_text(BASE_CONF + 'saveconfig = TRUE # oops\n')
    assert 'SaveConfig = true' in dies(capsys, hub.wg.add, 'alice', None)
    assert 'SaveConfig = true' in dies(capsys, hub.wg.remove, 'alice')


def test_old_backups_are_pruned(hub):
    for i in range(wg_peer.KEEP_BACKUPS + 3):
        hub.wg.write_conf(f'# version {i}\n', f'# version {i + 1}\n')
    backups = hub.backups()
    assert len(backups) == wg_peer.KEEP_BACKUPS
    assert backups[-1].read_text() == f'# version {wg_peer.KEEP_BACKUPS + 2}\n'  # the newest ones are kept


def test_list_shows_handshake_state(hub, capsys):
    hub.wg.add('alice', None)
    hub.down()
    hub.wg.add('a-much-longer-name', None)  # written, but not applied: the interface is down
    hub.up()
    capsys.readouterr()

    hub.wg.list_peers()
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ['NAME', 'ADDRESS', 'LAST', 'HANDSHAKE']
    assert lines[1].split() == ['alice', '10.8.0.2/32', 'never']
    assert lines[2].startswith('a-much-longer-name  10.8.0.3/32  not active')

    hub.down()
    hub.wg.list_peers()
    assert capsys.readouterr().out.splitlines()[1].split() == ['alice', '10.8.0.2/32', '-']


def test_show_prints_exactly_the_client_conf_when_not_a_terminal(hub, capsys):
    hub.wg.add('alice', None)
    capsys.readouterr()
    hub.wg.show('alice')
    assert capsys.readouterr().out == (hub.dir / 'clients' / 'alice.conf').read_text()
    assert 'no client conf' in dies(capsys, hub.wg.show, 'nobody')


def test_age():
    assert [wg_peer.age(s) for s in (5, 60, 3599, 3600, 200000)] == ['5s ago', '1m ago', '59m ago', '1h ago', '2d ago']
