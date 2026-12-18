import base64

import pytest

from wg_audit.model import InputError, decode_key, parse_allowed, parse_endpoint
from wg_audit.parse import load_config, parse_dump, parse_netdev, parse_wg_conf
from wg_audit.x25519 import public_key

from .conftest import conf, dump_iface, dump_peer, key, peer, pub


def parse(text):
    return parse_wg_conf(text, "wg0.conf", "wg0", "h")


def codes(iface):
    return [f.code for f in iface.problems]


@pytest.mark.parametrize(
    "private, public",
    [
        (  # RFC 7748 section 6.1, Bob
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ),
        (  # computed with `wg pubkey`
            "77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a",
            "f8a9535a2d2ff605e8e144d54f4ef5c62313a2055dbb21fddd3fd9c299eb015d",
        ),
    ],
)
def test_x25519_vectors(private, public):
    assert public_key(bytes.fromhex(private)).hex() == public


def test_decode_key_is_as_strict_as_wg():
    good = key("a")
    assert decode_key(good)
    assert decode_key(good[:-1]) is None
    assert decode_key(base64.b64encode(b"x" * 31).decode()) is None
    assert decode_key("!" + good[1:]) is None
    # Same 32 bytes, non-canonical last character.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert decode_key(good[:42] + alphabet[alphabet.index(good[42]) + 1] + "=") is None


def test_allowed_ips_forms():
    assert str(parse_allowed("10.0.0.5").net) == "10.0.0.5/32"
    assert str(parse_allowed("2001:db8::1").net) == "2001:db8::1/128"
    a = parse_allowed("10.0.0.5/24")
    assert str(a.net) == "10.0.0.0/24" and a.host_bits
    assert str(parse_allowed("::/0").net) == "::/0"
    for bad in ("10.0.0.0/255.0.0.0", "10.0.0.0/33", "10.0.0/8", "fe80::1%eth0/64", "10.0.0.0/", "x"):
        with pytest.raises(ValueError):
            parse_allowed(bad)


def test_endpoints():
    assert parse_endpoint("vpn.example.net:51820") == ("vpn.example.net", 51820)
    assert parse_endpoint("[2001:db8::1]:1") == ("2001:db8::1", 1)
    for bad in ("2001:db8::1:51820", "host", "host:0", "host:99999", "[2001:db8::1]", ":51820"):
        with pytest.raises(ValueError):
            parse_endpoint(bad)


def test_wg_quick_syntax():
    i = parse(
        f"""[interface]
privatekey={key("self")}   # comment
Address = 10.0.0.1/24, fd00::1/64
Address = 10.1.0.1/24
PostUp = iptables -A FORWARD -i %i -j ACCEPT
Table = off
[Peer]
PublicKey = {pub("a")}
AllowedIPs = 10.0.0.2/32, 10.0.0.3/32
AllowedIPs = fd00::2/128
PersistentKeepalive = off
"""
    )
    assert not i.problems
    assert i.public == pub("self")
    assert len(i.addresses) == 3 and not i.auto_routes
    assert [str(n) for n in i.peers[0].nets()] == ["10.0.0.2/32", "10.0.0.3/32", "fd00::2/128"]
    assert not i.peers[0].routed


def test_syntax_errors_never_echo_values():
    i = parse(f"[Interface]\nPrivatKey = {key('self')}\n[Peer]\nPublicKey = {pub('a')}\nMTU = 3\njunk {key('b')}\n")
    text = " ".join(f.message for f in i.problems)
    assert codes(i).count("config-syntax") == 3
    assert key("self") not in text and key("b") not in text


def test_bad_private_key_is_not_echoed():
    bad = key("self")[:-2] + "="
    i = parse(conf().replace(key("self"), bad))
    assert "key-invalid" in codes(i) and bad not in repr(i)


def test_secrets_are_not_in_repr():
    i = parse(conf(peer("a", "10.0.0.2/32", f"PresharedKey = {key('psk')}")))
    raw = base64.b64decode(key("self"))
    assert i.private == raw and repr(raw) not in repr(i)
    assert i.peers[0].psk and "psk" not in repr(i)


def test_peer_names_from_comments():
    a, b, c, d, e = (f"PublicKey = {pub(x)}\nAllowedIPs = 10.0.0.{n}/32\n" for n, x in enumerate("abcde", 2))
    i = parse(
        f"[Interface]\nPrivateKey = {key('self')}\nListenPort = 1\n\n# site-lyon\n[Peer]\n{a}\n"
        f"[Peer] # laptop\n{b}\n[Peer]\n# friendly_name = phone\n{c}\n"
        f"# PrivateKey = {key('d')}\n[Peer]\n{d}\n# {key('e')}\n[Peer]\n{e}"
    )
    assert [p.name for p in i.peers] == ["site-lyon", "laptop", "phone", "", ""]
    assert "secret-in-comment" in codes(i)
    assert key("d") not in " ".join(f.message for f in i.problems)


def test_peer_without_key_and_not_wireguard():
    assert "key-invalid" in codes(parse(conf("AllowedIPs = 10.0.0.2/32")))
    with pytest.raises(InputError):
        parse("hello = world\n")


def test_netdev(write):
    secret = write("self.key", key("self") + "\n")
    path = write(
        "90-wg.netdev",
        f"""[NetDev]
Name=wg7
Kind=wireguard
[WireGuard]
PrivateKeyFile={secret}
ListenPort=51820
RouteTable=main
[WireGuardPeer]
PublicKey={pub("a")}
AllowedIPs=10.9.0.0/24
AllowedIPs=
AllowedIPs=10.0.0.2/32,\\
10.0.0.3/32
[WireGuardPeer]
PublicKey={pub("b")}
RouteTable=off
AllowedIPs=10.0.0.4/32
""",
    )
    write("90-wg.netdev.d/extra.conf", f"[WireGuardPeer]\nPublicKey={pub('c')}\nAllowedIPs=10.0.0.5/32\n")
    write("90-wg.network", "[Match]\nName=wg7\n[Network]\nAddress=10.0.0.1/24\n[Link]\nMTUBytes=1420\n")
    i = load_config(path)
    assert i.name == "wg7" and i.public == pub("self") and not i.problems
    assert [[str(n) for n in p.nets()] for p in i.peers] == [
        ["10.0.0.2/32", "10.0.0.3/32"],
        ["10.0.0.4/32"],
        ["10.0.0.5/32"],
    ]
    assert [p.routed for p in i.peers] == [True, False, True]
    assert str(i.addresses[0]) == "10.0.0.1/24" and i.mtu == 1420


def test_netdev_other_kind_and_credentials():
    assert parse_netdev("[NetDev]\nName=br0\nKind=bridge\n", "x", "h", False) is None
    i = parse_netdev(
        "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuard]\nPrivateKey=@network.wireguard.private.wg0\n", "x", "h", False
    )
    assert not i.problems and i.public is None


def test_missing_key_file(write):
    path = write("a.netdev", "[NetDev]\nName=wg0\nKind=wireguard\n[WireGuard]\nPrivateKeyFile=/nonexistent/k\n")
    assert codes(load_config(path)) == ["key-file-unreadable"]


def test_dump():
    text = dump_iface() + dump_peer(
        "a", "10.0.0.2/32,fd00::2/128", endpoint="[2001:db8::1]:5", handshake=100, rx=1, tx=2, keepalive="25"
    )
    (i,) = parse_dump(text + dump_iface("wg1", "other", 0), "dump")[:1]
    p = i.peers[0]
    assert i.public == pub("self") and i.listen_port == 51820
    assert p.endpoint == ("2001:db8::1", 5) and (p.handshake, p.rx, p.tx, p.keepalive) == (100, 1, 2, 25)


def test_dump_of_one_interface_and_redacted():
    text = "\n".join(line.partition("\t")[2] for line in (dump_iface() + dump_peer("a", "(none)")).splitlines())
    (i,) = parse_dump(text.replace(key("self"), "(hidden)"), "wg5.txt", "wg5")
    assert i.name == "wg5" and i.private is None and i.public == pub("self")
    assert i.peers[0].allowed == []


@pytest.mark.parametrize(
    "text", ["interface: wg0\n", "a\tb\tc\n", dump_peer("a", "10.0.0.2/32"), "wg0\tk\tk\tx\toff\n"]
)
def test_bad_dump(text):
    with pytest.raises(InputError):
        parse_dump(text, "d")
