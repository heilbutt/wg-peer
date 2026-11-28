"""Tests for wg_peer. The end-to-end ones run against fake `wg` / `wg-quick` scripts, so they need neither root nor WireGuard."""

import fcntl
import ipaddress
import os
import stat
import sys
import time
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


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        # removing these would leave an empty [Peer] behind, or nothing to remove at all
        (f'[Peer]\n{BEGIN_MARK} a\nPublicKey = k\nAllowedIPs = 10.8.0.2/32\n{END_MARK} a\n', 'must enclose exactly one section'),
        (f'{BEGIN_MARK} a\n# nothing here\n{END_MARK} a\n', 'must enclose exactly one section'),
        (f'{BEGIN_MARK} a\n[Interface]\n{END_MARK} a\n', 'must enclose exactly one section'),
        # removing this would take a second peer along
        (f'{BEGIN_MARK} a\n[Peer]\nPublicKey = k\n[Peer]\nPublicKey = l\n{END_MARK} a\n', 'must enclose exactly one section'),
        # removing a would hand this range to whatever section precedes it
        (block('a', '10.8.0.2/32') + 'AllowedIPs = 192.168.0.0/16\n', "line 6: this setting still belongs to peer 'a'"),
        (block('a', '10.8.0.2/32') + '\n# note\n' + block('b', '10.8.0.3/32').replace(BEGIN_MARK, f'PresharedKey = x\n{BEGIN_MARK}'), 'line 8: this setting'),
    ],
)
def test_misplaced_markers_are_refused(capsys, text, expected):
    assert expected in dies(capsys, wg_peer.managed_blocks, text)


def test_comments_and_blank_lines_around_markers_are_fine():
    text = BASE_CONF + block('a', '10.8.0.2/32') + '\n# a comment\n\n' + block('b', '10.8.0.3/32') + '# the end\n'
    assert list(wg_peer.managed_blocks(text)) == ['a', 'b']


def test_crlf_conf_is_understood():
    text = (BASE_CONF + block('alice', '10.8.0.2/32')).replace('\n', '\r\n')
    assert wg_peer.managed_blocks(text)['alice'].setting('allowedips') == '10.8.0.2/32'


def test_lines_are_split_like_wg_does():
    # U+2028 is a line break for str.splitlines(), not for wg: what follows it is still part of the comment
    hand_made = '[Peer]\nPublicKey = hand\nAllowedIPs = 10.8.0.9/32 # was:\u2028AllowedIPs = 0.0.0.0/0\n'
    text = BASE_CONF + '\n' + hand_made + '\n' + block('alice', '10.8.0.2/32')
    assert [v for _, k, v in wg_peer.settings(text) if k == 'allowedips'] == ['10.8.0.9/32', '10.8.0.2/32']
    assert wg_peer.remove_block(text, wg_peer.managed_blocks(text)['alice']) == BASE_CONF + '\n' + hand_made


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
        ('AllowedIPs = fd00:8::/65', 'fd00:8::/64', 'fd00:8:0:0:8000::'),  # must not walk 2^63 addresses to get there
        ('AllowedIPs = 10.8.0.0/25, 10.8.0.128/26', '10.8.0.0/24', '10.8.0.192'),
        # which addresses of a subnet are hosts
        ('', '10.9.0.0/30', '10.9.0.1'),
        ('', '10.9.0.0/31', '10.9.0.0'),
        ('AllowedIPs = 10.9.0.0/32', '10.9.0.0/31', '10.9.0.1'),
        ('', '10.9.0.7/32', '10.9.0.7'),
        ('AllowedIPs = 255.255.255.253/32', '255.255.255.252/30', '255.255.255.254'),  # the end of the address space
        ('', 'fd00:9::/127', 'fd00:9::'),
        ('AllowedIPs = fd00:9::1/128', 'fd00:9::/126', 'fd00:9::2'),  # no broadcast address in IPv6 ...
        ('AllowedIPs = fd00:9::1/128, fd00:9::2/128', 'fd00:9::/126', 'fd00:9::3'),  # ... so the last one is a host
    ],
)
def test_next_free_ip(peer_lines, subnet, expected):
    text = BASE_CONF + '\n[Peer]\n' + peer_lines + '\n'
    assert str(wg_peer.next_free_ip(text, ipaddress.ip_network(subnet))) == expected


def test_next_free_ip_dies_when_subnet_is_full(capsys):
    text = BASE_CONF.replace('10.8.0.1/24', '10.8.0.1/30') + '[Peer]\nAllowedIPs = 10.8.0.2/32\n'
    assert 'no free address' in dies(capsys, wg_peer.next_free_ip, text, ipaddress.ip_network('10.8.0.0/30'))
    for peer_lines, subnet in (
        ('AllowedIPs = 255.255.255.253/32, 255.255.255.254/32', '255.255.255.252/30'),
        ('AllowedIPs = 10.9.0.0/32, 10.9.0.1/32', '10.9.0.0/31'),
        ('AllowedIPs = fd00:9::1/128, fd00:9::2/127', 'fd00:9::/126'),
    ):
        text = BASE_CONF + '[Peer]\n' + peer_lines + '\n'
        assert 'no free address' in dies(capsys, wg_peer.next_free_ip, text, ipaddress.ip_network(subnet))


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
    # a typo shows up under both names
    assert 'missing key(s): use_psk; unknown key(s): use_pks' in dies(capsys, wg_peer.load_config, write_toml(tmp_path / 'c.toml', cfg | {'use_pks': True}))


@pytest.mark.parametrize(
    ('change', 'expected'),
    [
        ({'endpoint_port': 65536}, "'endpoint_port' must be"),
        ({'keepalive': 65536}, "'keepalive' must be"),
        ({'keepalive': False}, 'must be of type int'),
        ({'interface': 1}, 'must be of type str'),
        ({'use_psk': 1}, 'must be of type bool'),
        ({'client_dns': '10.8.0.1'}, 'must be of type list'),
    ],
)
def test_config_bounds_and_types(tmp_path, capsys, change, expected):
    assert expected in dies(capsys, wg_peer.load_config, write_toml(tmp_path / 'c.toml', CONFIG | change))


def test_unreadable_config_text_is_an_error_not_a_traceback(tmp_path, capsys):
    (tmp_path / 'c.toml').write_bytes(b'interface = "\xff"\n')
    assert 'invalid TOML' in dies(capsys, wg_peer.load_config, tmp_path / 'c.toml')
    (tmp_path / 'c.toml').write_text('interface = \n')
    assert 'invalid TOML' in dies(capsys, wg_peer.load_config, tmp_path / 'c.toml')


def fake_stat(uid: int, file_mode: int) -> os.stat_result:
    return os.stat_result((file_mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))


def test_root_only_trusts_what_root_alone_can_write(capsys):
    wg_peer.refuse_unless_root_only(fake_stat(0, 0o100644), 'x')
    wg_peer.refuse_unless_root_only(fake_stat(0, 0o040700), 'x')
    for uid, file_mode in ((1000, 0o100600), (0, 0o100664), (0, 0o100646), (0, 0o041777)):
        assert 'x must be owned by root and not writable' in dies(capsys, wg_peer.refuse_unless_root_only, fake_stat(uid, file_mode), 'x')


@pytest.mark.skipif(os.geteuid() == 0, reason='needs files that root does not own')
def test_root_refuses_a_config_or_wg_dir_of_somebody_else(tmp_path, capsys, monkeypatch):
    path = write_toml(tmp_path / 'c.toml', CONFIG | {'wg_dir': str(tmp_path)})
    wg_peer.load_config(path)  # fine for an ordinary user, who can do no more than the files allow anyway
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    assert f'config file {path} must be owned by root' in dies(capsys, wg_peer.load_config, path)

    checked = []
    monkeypatch.setattr(wg_peer, 'refuse_unless_root_only', lambda st, what: checked.append(what))
    wg_peer.load_config(path)
    assert checked == [f'config file {path}', f'{path}: wg_dir {tmp_path}']
    missing = write_toml(tmp_path / 'd.toml', CONFIG | {'wg_dir': str(tmp_path / 'nope')})
    assert 'does not exist' in dies(capsys, wg_peer.load_config, missing)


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
    # like the real one: only an interface that exists, and nothing of what wg-quick strip has to take out
    if [ "$2" != wg0 ] || grep -Eq '^(#|Address|DNS)' "$3"; then
        echo 'fake wg: Configuration parsing error' >&2
        exit 1
    fi
    cp "$3" "$state/synced"
    ;;
show)
    if [ "$2" = interfaces ]; then
        if [ -e "$state/fail-show" ]; then
            echo 'fake wg: netlink error' >&2
            exit 1
        fi
        cat "$state/interfaces" 2>/dev/null
        exit 0
    fi
    [ "$2" = wg0 ] && [ "$3" = dump ] && [ -e "$state/interfaces" ] || exit 1
    # peer fields: public key, preshared key, endpoint, allowed ips, latest handshake, rx, tx, keepalive
    printf 'priv\tpub\t51820\toff\n'
    for k in $(sed -n 's/^PublicKey *= *//p' "$state/synced" 2>/dev/null); do
        printf '%s\t(none)\t(none)\t10.8.0.2/32\t%s\t111\t222\toff\n' "$k" "$(cat "$state/handshake" 2>/dev/null || echo 0)"
    done
    ;;
esac
"""

FAKE_WG_QUICK = r"""#!/bin/sh
[ "$1" = strip ] || exit 1
echo "$2" >"$FAKE_WG_STATE/strip-arg"
grep -Ev '^(#|Address|DNS)' "$2"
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
    client = hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf'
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
    assert not list((hub.dir / wg_peer.CLIENTS_DIR).iterdir())
    assert "removed peer 'alice'" in capsys.readouterr().out


def test_freed_ip_is_reused_and_names_are_unique(hub, capsys):
    hub.wg.add('alice', None)
    hub.wg.add('bob', None)
    hub.wg.remove('alice')
    hub.wg.add('carol', None)
    peers = wg_peer.managed_blocks(hub.conf.read_text())
    assert {n: b.setting('allowedips') for n, b in peers.items()} == {'bob': '10.8.0.3/32', 'carol': '10.8.0.2/32'}
    assert 'already exists' in dies(capsys, hub.wg.add, 'bob', None)


def test_add_with_pubkey(hub, capsys, monkeypatch):
    hub.wg.add('phone', f'  {CLIENT_PUBKEY}\n')
    out = capsys.readouterr().out
    assert wg_peer.managed_blocks(hub.conf.read_text())['phone'].setting('publickey') == CLIENT_PUBKEY
    client = hub.dir / wg_peer.CLIENTS_DIR / 'phone.conf'
    assert wg_peer.PRIVKEY_PLACEHOLDER in client.read_text()
    # stdout is not a terminal here: the conf, and with it the preshared key, must not end up in a log
    assert 'PresharedKey' not in out
    assert f'Copy {client} to the device' in out

    monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
    hub.wg.add('watch', 'd' * 42 + 'A=')
    assert (hub.dir / wg_peer.CLIENTS_DIR / 'watch.conf').read_text() in capsys.readouterr().out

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
    (hub.dir / wg_peer.CLIENTS_DIR).write_text('in the way')
    with pytest.raises(FileExistsError):
        hub.wg.add('alice', None)
    assert hub.conf.read_text() == BASE_CONF
    assert hub.backups() == []


def test_write_private_leaves_no_partial_file(tmp_path):
    path = tmp_path / 'x.conf'
    with pytest.raises(UnicodeEncodeError):
        wg_peer.write_private(path, 'half a file, then \ud800')  # a lone surrogate cannot be written
    assert not path.exists()  # or it would be in the way of the next attempt

    path.write_text('somebody else made this')
    with pytest.raises(FileExistsError):
        wg_peer.write_private(path, 'new')
    assert path.read_text() == 'somebody else made this'


def test_failed_server_write_takes_the_client_conf_back(hub, monkeypatch):
    def fail(old, new):
        raise OSError('disk full')

    monkeypatch.setattr(hub.wg, 'write_conf', fail)
    with pytest.raises(OSError, match='disk full'):
        hub.wg.add('alice', None)
    assert hub.conf.read_text() == BASE_CONF
    assert not list((hub.dir / wg_peer.CLIENTS_DIR).iterdir())
    assert hub.synced() == ''


def test_failed_pruning_does_not_undo_an_add(hub, capsys):
    # an old backup that cannot be deleted, and enough newer ones for it to be due
    (hub.dir / 'wg0.conf.bak.20000101-000000-000000').mkdir()
    for i in range(wg_peer.KEEP_BACKUPS):
        (hub.dir / f'wg0.conf.bak.20000102-000000-{i:06}').touch()

    hub.wg.add('alice', None)

    assert 'warning: could not delete old backup' in capsys.readouterr().err
    assert 'alice' in wg_peer.managed_blocks(hub.conf.read_text())
    assert 'PrivateKey = K' in (hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf').read_text()  # the only copy of her key
    assert 'PublicKey' in hub.synced()
    assert len(hub.backups()) == wg_peer.KEEP_BACKUPS + 1  # the others were pruned all the same


def test_symlinked_clients_dir_is_refused(hub, tmp_path, capsys):
    target = tmp_path / 'elsewhere'
    target.mkdir(mode=0o755)
    (hub.dir / wg_peer.CLIENTS_DIR).symlink_to(target)
    assert 'is a symlink' in dies(capsys, hub.wg.add, 'alice', None)
    assert mode(target) == 0o755
    assert not list(target.iterdir())


def test_stale_client_conf_is_not_overwritten(hub, capsys):
    (hub.dir / wg_peer.CLIENTS_DIR).mkdir()
    (hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf').write_text('old')
    assert 'already exists' in dies(capsys, hub.wg.add, 'alice', None)
    assert (hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf').read_text() == 'old'
    assert hub.conf.read_text() == BASE_CONF


def test_saveconfig_is_refused(hub, capsys):
    hub.conf.write_text(BASE_CONF + 'saveconfig = TRUE # oops\n')
    assert 'SaveConfig = true' in dies(capsys, hub.wg.add, 'alice', None)
    assert 'SaveConfig = true' in dies(capsys, hub.wg.remove, 'alice')


def test_old_backups_are_pruned(hub):
    by_hand = [hub.dir / 'wg0.conf.bak.0-before-migration', hub.dir / 'wg0.conf.bak.manual']
    for path in by_hand:
        path.write_text('mine')
    for i in range(wg_peer.KEEP_BACKUPS + 3):
        hub.wg.write_conf(f'# version {i}\n', f'# version {i + 1}\n')
        hub.wg.prune_backups()
    backups = [b for b in hub.backups() if b not in by_hand]
    assert len(backups) == wg_peer.KEEP_BACKUPS
    assert backups[-1].read_text() == f'# version {wg_peer.KEEP_BACKUPS + 2}\n'  # the newest ones are kept
    assert all(path.read_text() == 'mine' for path in by_hand)  # neither pruned nor counted


def test_list_shows_handshake_state(hub, capsys):
    hub.wg.add('alice', None)
    hub.down()
    hub.wg.add('a-much-longer-name', None)  # written, but not applied: the interface is down
    hub.up()
    capsys.readouterr()

    hub.wg.list_peers()
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert lines[0].split() == ['NAME', 'ADDRESS', 'LAST', 'HANDSHAKE']
    assert lines[1].split() == ['alice', '10.8.0.2/32', 'never']
    assert lines[2].startswith('a-much-longer-name  10.8.0.3/32  not active')
    assert err == ''

    (hub.state / 'handshake').write_text(str(int(time.time()) - 300))
    hub.wg.list_peers()
    assert capsys.readouterr().out.splitlines()[1].split() == ['alice', '10.8.0.2/32', '5m', 'ago']

    hub.down()
    hub.wg.list_peers()
    assert capsys.readouterr().out.splitlines()[1].split() == ['alice', '10.8.0.2/32', '-']

    hub.conf.write_text(hub.conf.read_text().replace('[Interface]\n', '[Interface]\nSaveConfig = true\n'))
    hub.wg.list_peers()
    assert 'warning' in capsys.readouterr().err


def test_list_points_out_a_removal_that_was_never_applied(hub, capsys):
    hub.wg.add('alice', None)
    hub.wg.add('bob', None)
    pub = wg_peer.managed_blocks(hub.conf.read_text())['alice'].setting('publickey')
    (hub.state / 'fail').touch()
    dies(capsys, hub.wg.remove, 'alice')

    hub.wg.list_peers()
    out, err = capsys.readouterr()
    assert 'alice' not in out
    assert f"active on wg0 but not in {hub.conf} (run 'wg-peer sync' to drop): {pub}" in err


@pytest.mark.parametrize('command', ['add', 'remove'])
def test_any_failure_after_the_write_says_how_to_recover(hub, capsys, command):
    hub.wg.add('alice', None)
    (hub.state / 'fail-show').touch()
    err = dies(capsys, *((hub.wg.add, 'bob', None) if command == 'add' else (hub.wg.remove, 'alice')))
    assert 'fake wg: netlink error' in err
    assert 'NOT applied' in err
    assert "run 'wg-peer sync'" in err


def test_remove_notices_a_key_that_stays_active(hub, capsys):
    hub.wg.add('alice', None)
    pub = wg_peer.managed_blocks(hub.conf.read_text())['alice'].setting('publickey')
    hub.conf.write_text(hub.conf.read_text() + f'\n[Peer]\nPublicKey = {pub}\nAllowedIPs = 10.8.0.77/32\n')
    assert 'its key is still active on wg0' in dies(capsys, hub.wg.remove, 'alice')


def test_remove_applies_even_if_the_client_conf_cannot_be_deleted(hub, capsys):
    hub.wg.add('alice', None)
    client = hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf'
    client.unlink()
    client.mkdir()  # unlink() fails on a directory
    hub.wg.remove('alice')
    out, err = capsys.readouterr()
    assert 'warning: could not delete the client conf' in err
    assert "removed peer 'alice'" in out
    assert 'PublicKey' not in hub.synced()


def test_without_psk(hub):
    WG(hub.wg.cfg | {'use_psk': False}).add('alice', None)
    assert 'PresharedKey' not in hub.conf.read_text()
    assert 'PresharedKey' not in (hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf').read_text()


def test_address_outside_the_hubs_range_gets_a_note(hub, capsys):
    hub.wg.add('alice', None)
    assert 'no route' not in capsys.readouterr().err
    hub.conf.write_text(hub.conf.read_text().replace('10.8.0.1/24', '10.8.0.1/32'))
    hub.wg.add('bob', None)
    assert "10.8.0.3 is outside the hub's Address range" in capsys.readouterr().err


def test_things_that_cannot_work_are_refused_before_anything_is_written(hub, capsys, monkeypatch):
    assert "peer 'nobody' not found" in dies(capsys, hub.wg.remove, 'nobody')
    hub.conf.write_text('[Interface]\nAddress = 10.8.0.1/24\n')
    assert 'no PrivateKey' in dies(capsys, hub.wg.add, 'alice', None)
    hub.conf.write_bytes(b'[Interface]\n# \xff\n')
    assert 'not valid UTF-8' in dies(capsys, hub.wg.add, 'alice', None)
    hub.conf.unlink()
    assert 'not found' in dies(capsys, hub.wg.add, 'alice', None)
    assert hub.backups() == []
    assert not (hub.dir / wg_peer.CLIENTS_DIR).exists()

    assert 'does not exist' in dies(capsys, WG(hub.wg.cfg | {'wg_dir': str(hub.dir / 'nope')}).sync)
    monkeypatch.setattr(wg_peer.shutil, 'which', lambda tool: None)
    assert "'wg' not found" in dies(capsys, hub.wg.sync)


def test_lock_makes_a_second_run_wait(hub, capsys, monkeypatch):
    real_flock = fcntl.flock
    requests = []
    with (hub.dir / wg_peer.LOCK_FILE).open('w') as other_run:
        real_flock(other_run, fcntl.LOCK_EX)

        def flock(f, operation):
            requests.append(operation)
            if not operation & fcntl.LOCK_NB:  # about to block: nothing may have happened yet, then let it through
                assert hub.conf.read_text() == BASE_CONF
                real_flock(other_run, fcntl.LOCK_UN)
            real_flock(f, operation)

        monkeypatch.setattr(fcntl, 'flock', flock)
        hub.wg.add('alice', None)

    assert requests == [fcntl.LOCK_EX | fcntl.LOCK_NB, fcntl.LOCK_EX]
    assert 'waiting for another wg-peer run' in capsys.readouterr().err
    assert 'alice' in wg_peer.managed_blocks(hub.conf.read_text())


def test_show_prints_exactly_the_client_conf_when_not_a_terminal(hub, capsys):
    hub.wg.add('alice', None)
    capsys.readouterr()
    hub.wg.show('alice')
    assert capsys.readouterr().out == (hub.dir / wg_peer.CLIENTS_DIR / 'alice.conf').read_text()
    assert 'no client conf' in dies(capsys, hub.wg.show, 'nobody')


def test_show_tells_when_there_is_no_private_key_to_show(hub, capsys):
    hub.wg.add('phone', CLIENT_PUBKEY)
    capsys.readouterr()
    hub.wg.show('phone')
    assert 'private key lives only on the device' in capsys.readouterr().err


def test_qr_code_is_a_convenience(hub, capsys, monkeypatch, tmp_path):
    hub.wg.add('alice', None)
    monkeypatch.setattr(sys.stdout, 'isatty', lambda: True)
    qrencode = tmp_path / 'bin' / 'qrencode'

    qrencode.write_text('#!/bin/sh\ngrep -c PrivateKey\n')
    qrencode.chmod(0o755)
    capsys.readouterr()
    hub.wg.show('alice')
    assert capsys.readouterr().out.endswith('PersistentKeepalive = 25\n1\n')  # the conf, then what qrencode made of it

    qrencode.write_text('#!/bin/sh\necho "fake qrencode: too much data" >&2\nexit 1\n')
    hub.wg.show('alice')  # does not fail
    assert 'no QR code' in capsys.readouterr().err
    hub.wg.add('bob', None)  # nor does add, which is done by then
    assert 'fake qrencode: too much data' in capsys.readouterr().err


def test_age():
    assert [wg_peer.age(s) for s in (5, 60, 3599, 3600, 200000)] == ['5s ago', '1m ago', '59m ago', '1h ago', '2d ago']


# ---------- command line ----------
def cli(monkeypatch: pytest.MonkeyPatch, *argv: str) -> None:
    monkeypatch.setattr(sys, 'argv', ['wg-peer', *argv])
    wg_peer.main()


@pytest.fixture
def two_hubs(hub, tmp_path) -> tuple[Path, Path]:
    """Config files of the hub of the `hub` fixture, and of a second one with a peer named other."""
    other = tmp_path / 'other'
    other.mkdir()
    (other / 'wg0.conf').write_text(BASE_CONF + '\n' + block('other', '10.8.0.9/32'))
    hub.conf.write_text(BASE_CONF + '\n' + block('mine', '10.8.0.2/32'))
    return write_toml(tmp_path / 'hub.toml', hub.wg.cfg), write_toml(tmp_path / 'other.toml', hub.wg.cfg | {'wg_dir': str(other)})


def test_cli_help_states_the_real_number_of_backups(capsys, monkeypatch):
    monkeypatch.setattr(wg_peer, 'KEEP_BACKUPS', 7)
    with pytest.raises(SystemExit) as e:
        cli(monkeypatch, '--help')
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert 'The last 7 versions of the server conf are kept' in out
    assert '{' not in out


def test_cli_config_priority(two_hubs, capsys, monkeypatch):
    mine, other = two_hubs
    monkeypatch.setattr(wg_peer, 'DEFAULT_CONFIG', str(mine))
    for env, args, expected in (
        (None, [], 'mine'),
        ('', [], 'mine'),  # an empty variable is no variable
        (str(other), [], 'other'),
        (str(other), ['-c', str(mine)], 'mine'),
    ):
        if env is None:
            monkeypatch.delenv(wg_peer.CONFIG_ENV, raising=False)
        else:
            monkeypatch.setenv(wg_peer.CONFIG_ENV, env)
        cli(monkeypatch, *args, 'list')
        assert capsys.readouterr().out.splitlines()[1].split()[0] == expected


@pytest.mark.parametrize('command', ['add', 'show', 'remove'])
def test_cli_refuses_bad_names(two_hubs, capsys, monkeypatch, command):
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    assert 'name must be' in dies(capsys, cli, monkeypatch, '-c', str(two_hubs[0]), command, '../wg0')


@pytest.mark.parametrize('args', [['add', 'x'], ['remove', 'mine'], ['sync']])
def test_cli_changes_need_root(two_hubs, hub, capsys, monkeypatch, args):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    before = hub.conf.read_text()
    assert 'must run as root' in dies(capsys, cli, monkeypatch, '-c', str(two_hubs[0]), *args)
    assert hub.conf.read_text() == before


def test_cli_turns_failures_into_an_error_message(two_hubs, hub, capsys, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    hub.conf.chmod(0)
    assert 'Permission denied' in (err := dies(capsys, cli, monkeypatch, '-c', str(two_hubs[0]), 'list'))
    assert '(run as root?)' in err
    hub.conf.chmod(0o600)

    def fail(*args):
        raise wg_peer.subprocess.CalledProcessError(1, ['wg', 'show'], stderr='boom\n')

    monkeypatch.setattr(wg_peer.WG, 'list_peers', fail)
    assert "error: 'wg show' failed: boom" in dies(capsys, cli, monkeypatch, '-c', str(two_hubs[0]), 'list')
