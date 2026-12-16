"""Every planted secret contains the marker S3CR: none may survive."""

import re

import pytest

from cfg_vault.redact import Redactor

R = "<redacted>"


def clean(text, family="cisco", **kw):
    return Redactor().redact(text, family, **kw)[0]


CISCO = [
    ("enable secret 9 $9$S3CR$S3CR", f"enable secret 9 {R}"),
    ("enable secret level 15 5 $1$S3CR$S3CR", f"enable secret level 15 5 {R}"),
    ("enable password level 10 7 0822S3CR", f"enable password level 10 7 {R}"),
    ("enable password S3CR with S3CR blanks", f"enable password {R}"),
    ("username bob privilege 15 secret 8 $8$S3CR$S3CR", f"username bob privilege 15 secret 8 {R}"),
    (
        "username admin password 5 $5$S3CR$S3CR  role network-admin",
        f"username admin password 5 {R}  role network-admin",
    ),
    ("username admin secret sha512 $6$S3CR$S3CR", f"username admin secret sha512 {R}"),
    ("username x password S3CR encrypted privilege 15", f"username x password {R} encrypted privilege 15"),
    (" secret 10 $6$S3CR$S3CR", f" secret 10 {R}"),
    (" password 7 0822S3CR", f" password 7 {R}"),
    (" password encrypted 0822S3CR", f" password encrypted {R}"),
    ("passwd S3CR encrypted", f"passwd {R}"),
    ("tacacs-server host 192.0.2.1 key 7 0822S3CR", f"tacacs-server host 192.0.2.1 key 7 {R}"),
    ("tacacs-server key S3CR", f"tacacs-server key {R}"),
    ('tacacs-server host 192.0.2.1 key 7 "S3CR x"', f"tacacs-server host 192.0.2.1 key 7 {R}"),
    (
        "radius-server host 192.0.2.1 auth-port 1812 key S3CR",
        f"radius-server host 192.0.2.1 auth-port 1812 key {R}",
    ),
    ("radius server ISE\n key 7 0822S3CR", f"radius server ISE\n key 7 {R}"),
    ("radius server ISE\n key 123456", f"radius server ISE\n key {R}"),
    (" server-private 192.0.2.1 key 7 S3CR", f" server-private 192.0.2.1 key 7 {R}"),
    (" pac key 7 S3CR", f" pac key 7 {R}"),
    ("  key-string 7 0822S3CR", f"  key-string 7 {R}"),
    ("  key-string S3CR and S3CR", f"  key-string {R}"),
    ("key config-key password-encrypt S3CR", f"key config-key password-encrypt {R}"),
    ("crypto isakmp key S3CR address 192.0.2.1", f"crypto isakmp key {R} address 192.0.2.1"),
    ("crypto isakmp key 6 S3CR address 192.0.2.1", f"crypto isakmp key 6 {R} address 192.0.2.1"),
    (
        "  pre-shared-key address 0.0.0.0 0.0.0.0 key S3CR",
        f"  pre-shared-key address 0.0.0.0 0.0.0.0 key {R}",
    ),
    ("  pre-shared-key local 6 S3CR", f"  pre-shared-key local 6 {R}"),
    (" ikev1 pre-shared-key S3CR", f" ikev1 pre-shared-key {R}"),
    (" neighbor 192.0.2.1 password 7 S3CR", f" neighbor 192.0.2.1 password 7 {R}"),
    (" ip ospf message-digest-key 1 md5 7 S3CR", f" ip ospf message-digest-key 1 md5 7 {R}"),
    (" ip ospf authentication-key S3CR", f" ip ospf authentication-key {R}"),
    (" isis password S3CR level-2", f" isis password {R} level-2"),
    (" area-password S3CR", f" area-password {R}"),
    (" lsp-password hmac-md5 encrypted S3CR", f" lsp-password hmac-md5 encrypted {R}"),
    (" standby 1 authentication md5 key-string 7 S3CR", f" standby 1 authentication md5 key-string 7 {R}"),
    (" standby 1 authentication S3CR", f" standby 1 authentication {R}"),
    (" vrrp 1 authentication text S3CR", f" vrrp 1 authentication text {R}"),
    ("ntp authentication-key 1 md5 S3CR 7", f"ntp authentication-key 1 md5 {R} 7"),
    ("ntp authentication-key 1 sha1 7 S3CR", f"ntp authentication-key 1 sha1 7 {R}"),
    (" ip nhrp authentication S3CR", f" ip nhrp authentication {R}"),
    (" ppp chap password 7 S3CR", f" ppp chap password 7 {R}"),
    (" ppp pap sent-username u password 0 S3CR", f" ppp pap sent-username u password 0 {R}"),
    (" wpa-psk ascii 0 S3CR", f" wpa-psk ascii 0 {R}"),
    ("failover key S3CR", f"failover key {R}"),
    (" ldap-login-password S3CR", f" ldap-login-password {R}"),
    ("snmp-server community S3CR RO 10", f"snmp-server community {R} RO 10"),
    ("snmp-server host 192.0.2.1 S3CR", f"snmp-server host 192.0.2.1 {R}"),
    ("snmp-server host 192.0.2.1 version 2c S3CR bgp", f"snmp-server host 192.0.2.1 version 2c {R} bgp"),
    (
        "snmp-server host 192.0.2.1 vrf MGMT version 2c S3CR",
        f"snmp-server host 192.0.2.1 vrf MGMT version 2c {R}",
    ),
    (
        "snmp-server host 192.0.2.1 traps version 2c S3CR udp-port 163",
        f"snmp-server host 192.0.2.1 traps version 2c {R} udp-port 163",
    ),
    (
        "snmp-server host inside 192.0.2.1 community S3CR version 2c",
        None,  # ASA: the address is redacted as well, which is harmless
    ),
    (
        "snmp-server user u g v3 auth sha S3CR priv aes 128 S3CR",
        f"snmp-server user u g v3 auth sha {R} priv aes 128 {R}",
    ),
    (
        "snmp-server user admin network-admin auth md5 0xS3CR priv aes-128 0xS3CR localizedkey",
        f"snmp-server user admin network-admin auth md5 {R} priv aes-128 {R} localizedkey",
    ),
    (" client 192.0.2.1 server-key 7 S3CR", f" client 192.0.2.1 server-key 7 {R}"),
    (" server-key S3CR", f" server-key {R}"),
    (" security wpa psk set-key ascii 0 S3CR", f" security wpa psk set-key ascii 0 {R}"),
    (
        "  key-octet-string 7 S3CR cryptographic-algorithm AES_256_CMAC",
        f"  key-octet-string 7 {R} cryptographic-algorithm AES_256_CMAC",
    ),
    (" authentication mode hmac-sha-256 7 S3CR", f" authentication mode hmac-sha-256 7 {R}"),
    (" sap pmk S3CR mode-list gcm-encrypt", f" sap pmk {R} mode-list gcm-encrypt"),
    ("snmp mib community-map S3CR engineid 1", f"snmp mib community-map {R} engineid 1"),
    ("archive path ftp://bob:S3CR/x@192.0.2.1/cfg", f"archive path ftp://bob:{R}@192.0.2.1/cfg"),
]


@pytest.mark.parametrize("line, expected", CISCO, ids=[c[0].split("\n")[-1][:50] for c in CISCO])
def test_cisco_secrets(line, expected):
    out = clean(line)
    assert "S3CR" not in out
    if expected is not None:
        assert out == expected


PUBLIC = """\
service password-encryption
password strength-check
password encryption aes
hostname secret-lab
aaa authentication login default group tacacs+ local
username guest privilege 1 nopassword
key chain OSPF
 key 1
crypto key generate rsa
crypto ipsec transform-set T esp-aes 256 esp-md5-hmac
 ip ospf authentication message-digest
 ip ospf authentication key-chain OSPF
 standby 1 authentication md5 key-chain HSRP
ntp server 192.0.2.1 key 7
ntp trusted-key 1
ntp authenticate
 set community 65000:1 additive
ip community-list standard CUST permit 65000:1
snmp-server host 192.0.2.1 use-vrf management
snmp-server location DC1
 tunnel key 42
ip ssh pubkey-chain
 key-hash ssh-rsa 0123456789ABCDEF
 neighbor 192.0.2.1 send-community both"""


def test_cisco_public_lines_are_untouched():
    assert clean(PUBLIC).split("\n") == PUBLIC.split("\n")


def test_ios_username_password_with_blanks():
    line = "username bob password 0 S3CR and S3CR"
    assert clean(line, ios_username=True) == f"username bob password 0 {R}"


JUNOS = """\
system {
    root-authentication {
        encrypted-password "$6$S3CR$S3CR"; ## SECRET-DATA
        ssh-ed25519 "ssh-ed25519 AAAAPUBLIC ops"; ## SECRET-DATA
    }
    radius-server {
        192.0.2.1 secret "$9$S3CR"; ## SECRET-DATA
    }
}
security {
    ike {
        policy P {
            pre-shared-key ascii-text "$9$S3CR"; ## SECRET-DATA
        }
    }
}
snmp {
    community S3CRcomm {
        authorization read-only;
    }
    community "S3CR two";
}
protocols {
    bgp {
        group X {
            authentication-key "$9$S3CR"; ## SECRET-DATA
        }
    }
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0 {
                authentication {
                    md5 1 key "$9$S3CR"; ## SECRET-DATA
                }
            }
        }
    }
}
policy-options {
    community CUST members 65000:1;
}
"""


def test_junos_braces():
    out = clean(JUNOS, "junos")
    assert "S3CR" not in out
    assert "    community CUST members 65000:1;" in out
    assert f"    community {R} {{" in out
    assert f"    community {R};" in out
    assert f"            pre-shared-key ascii-text {R}; ## SECRET-DATA" in out
    assert out.count("{") == JUNOS.count("{") and out.count("\n") == JUNOS.count("\n")


def test_junos_set_format():
    out = clean(
        "set snmp community S3CR authorization read-only\n"
        'set system login user a authentication encrypted-password "$6$S3CR"\n'
        "set protocols ospf area 0 interface x authentication md5 1 key S3CR\n"
        "set policy-options community CUST members 65000:1",
        "junos",
    )
    assert "S3CR" not in out
    assert out.startswith(f"set snmp community {R} authorization read-only\n")
    assert out.endswith("set policy-options community CUST members 65000:1")


FORTI = """\
config system admin
    edit "admin"
        set password ENC S3CR==
        set ssh-public-key1 "ssh-ed25519 AAAAPUBLIC"
    next
end
config system snmp community
    edit 1
        set name "S3CR"
        config hosts
            edit 1
                set name "keep"
            next
        end
    next
end
config vpn ipsec phase1-interface
    edit "hq"
        set psksecret ENC S3CR
        set keylife 28800
    next
end
config vpn certificate local
    edit "x"
        set password ENC S3CR
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
S3CRS3CR
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "-----BEGIN CERTIFICATE-----
PUBLIC
-----END CERTIFICATE-----"
    next
end
config router key-chain
    edit "k"
        config key
            edit 1
                set key-string S3CR with blanks
            next
        end
    next
end
"""


@pytest.mark.parametrize("mode", ["remove", "fingerprint"])
def test_fortios(mode):
    out, count = Redactor(mode, b"k" * 16).redact(FORTI, "fortios")
    assert "S3CR" not in out
    assert count == 6
    for keep in ('set name "keep"', "set keylife 28800", "AAAAPUBLIC", "\nPUBLIC\n"):
        assert keep in out
    # Salted again at every "show": a fingerprint would differ every night.
    assert f"set password {R}" in out and f'set private-key "{R}"' in out


def test_mikrotik():
    out = clean(
        '/interface wireguard add name=wg0 private-key="S3CR="\n'
        '/interface wireguard peers add public-key="PUB=" preshared-key="S3CR="\n'
        "/ppp secret add name=bob password=S3CR service=l2tp\n"
        "/ip ipsec identity add peer=p secret=S3CR\n"
        "/interface wireless security-profiles set default wpa2-pre-shared-key=S3CR\n"
        "/snmp community set [ find default=yes ] addresses=0.0.0.0/0 name=S3CR\n"
        "/user add name=ops group=read",
        "mikrotik",
    )
    assert "S3CR" not in out
    for keep in ('public-key="PUB="', "name=bob", "service=l2tp", "name=wg0", "/user add name=ops"):
        assert keep in out


def test_vyos():
    out = clean(
        "set system login user vyos authentication encrypted-password '$6$S3CR$x'\n"
        "set service snmp community S3CR authorization 'ro'\n"
        "set vpn ipsec authentication psk hq secret 'S3CR'\n"
        "set interfaces wireguard wg0 private-key 'S3CR'\n"
        "set interfaces wireguard wg0 peer a public-key 'PUB'\n"
        "set system login radius server 192.0.2.1 key 'S3CR'",
        "vyos",
    )
    assert "S3CR" not in out
    assert "public-key 'PUB'" in out


def test_private_key_block_without_end_is_removed_to_the_end():
    out = clean("a\n-----BEGIN RSA PRIVATE KEY-----\nS3CR\nS3CR", "generic")
    assert out == f"a\n{R}"


def test_login_credentials_are_redacted_wherever_they_appear():
    assert clean("banner motd #Use S3CRet123 here#", literals=["S3CRet123"]) == f"banner motd #Use {R} here#"
    assert clean("hostname cisco", literals=["cisco"]) == "hostname cisco"  # too short to be safe to replace


def test_fingerprint_shows_rotation_only():
    line = "snmp-server community {} RO"
    key = Redactor("fingerprint", b"0123456789abcdef")
    a, b, a2 = (key.redact(line.format(v), "cisco")[0] for v in ("one", "two", "one"))
    assert a == a2 != b
    assert re.fullmatch(r"snmp-server community <redacted:[0-9a-f]{8}> RO", a)
    other = Redactor("fingerprint", b"fedcba9876543210").redact(line.format("one"), "cisco")[0]
    assert other != a
    with pytest.raises(ValueError):
        Redactor("fingerprint")


@pytest.mark.parametrize("text, family", [(c[0], "cisco") for c in CISCO] + [(JUNOS, "junos"), (FORTI, "fortios")])
def test_idempotent(text, family):
    red = Redactor("fingerprint", b"0123456789abcdef")
    once, _ = red.redact(text, family)
    assert red.redact(once, family) == (once, 0)


def test_none_mode_and_extra_patterns():
    assert Redactor("none").redact("enable secret x", "cisco") == ("enable secret x", 0)
    extra = Redactor(extra=[re.compile(r"^license serial (?P<s>\S+)")])
    assert extra.redact("license serial ABC", "cisco") == (f"license serial {R}", 1)


def test_long_hostile_lines_are_linear():
    import time

    start = time.monotonic()
    for s in (
        "password " * 8000,
        "a-" * 40000,
        "0 " * 40000,
        "snmp-server host x " + "vrf a " * 5000,
        '"' * 40000,
    ):
        clean(s)
    assert time.monotonic() - start < 10
