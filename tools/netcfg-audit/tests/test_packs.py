"""Every built-in rule fires on a non-compliant configuration and passes on a compliant one."""

import pytest

from netcfg_audit.devices import load_device
from netcfg_audit.engine import FAIL, PASS, audit
from netcfg_audit.rules import load_policy, pack_text

from .conftest import fixture

GOLDEN = "vars: {ntp_servers: [192.0.2.123, 192.0.2.124], syslog_servers: [192.0.2.10], aaa_servers: [192.0.2.49]}"


def evaluate(pack: str, config: str):
    policy = load_policy([(pack, pack_text(pack)), ("site.yaml", GOLDEN)])
    device = load_device(fixture(config), config)
    assert not device.error
    audit([device], policy)
    return policy, {r.rule.id: r for r in device.results}


@pytest.mark.parametrize(
    "pack, good, bad",
    [
        ("cisco-ios", "ios_good.cfg", "ios_bad.cfg"),
        ("junos", "junos_good.conf", "junos_bad.set"),
        ("fortios", "fortios_good.conf", "fortios_bad.conf"),
    ],
)
def test_pack_rules_discriminate(pack, good, bad):
    policy, ok = evaluate(pack, good)
    ids = {r.id for r in policy.rules}
    assert set(ok) == ids
    assert {i: r.status for i, r in ok.items() if r.status != PASS} == {}
    _, ko = evaluate(pack, bad)
    assert {i: r.status for i, r in ko.items() if r.status != FAIL} == {}


def test_ios_findings_point_at_the_statement():
    _, ko = evaluate("cisco-ios", "ios_bad.cfg")
    assert [f.path for f in ko["ios-vty-ssh-only"].findings] == [("line vty 0 4",), ("line vty 5 15",)]
    assert [f.path for f in ko["ios-access-bpduguard"].findings] == [("interface FastEthernet0/1",)]
    assert [f.path for f in ko["ios-line-exec-timeout"].findings] == [("line con 0", "exec-timeout 0 0")]


def test_secrets_never_reach_findings():
    _, ko = evaluate("cisco-ios", "ios_bad.cfg")
    text = repr([f.path for r in ko.values() for f in r.findings])
    for secret in ("cisco123", "0822455D0A16", "public", "private"):
        assert secret not in text


def test_junos_final_term_ignores_deactivated_term():
    _, ko = evaluate("junos", "junos_bad.set")
    paths = [f.path for f in ko["junos-filter-final-term"].findings]
    assert paths == [
        ("firewall", "family", "inet", "filter", "EDGE-IN", "term", "allow-bgp"),
        ("firewall", "filter", "LEGACY", "term", "a"),
    ]


def test_fortios_disabled_any_any_policy_is_ignored():
    _, ok = evaluate("fortios", "fortios_good.conf")
    assert ok["fgt-no-any-any-accept"].status == PASS
    _, ko = evaluate("fortios", "fortios_bad.conf")
    assert [f.path[-1] for f in ko["fgt-no-any-any-accept"].findings] == ["edit 3"]
