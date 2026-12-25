import datetime as dt

from netcfg_audit.engine import FAIL, PASS, SKIPPED, WAIVED, _value_key

from .conftest import by_rule

IOS = """\
hostname r1
interface Gi0/1
 switchport mode access
 spanning-tree bpduguard enable
interface Gi0/2
 switchport mode access
interface Gi0/3
 switchport mode access
 shutdown
ntp server 192.0.2.1
ntp server 2001:DB8::1
ip access-list extended MGMT
 permit tcp 192.0.2.0 0.0.0.255 any eq 22
 deny ip any any log
ip access-list extended OPEN
 permit ip any any
"""

JUNOS = """\
set system host-name j1
set system services ssh root-login deny
set system services telnet
deactivate system services telnet
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24
set interfaces ge-0/0/1 unit 0 family inet filter input F
"""


def test_where_has_and_lacks_select_active_access_ports(run):
    d = run(
        IOS,
        """
rules:
  - id: bpdu
    title: t
    select: "^interface "
    where: {has: ["^switchport mode access$"], lacks: ["^shutdown$"]}
    require: ["^spanning-tree bpduguard enable$"]
""",
    )
    r = by_rule(d)["bpdu"]
    assert r.status == FAIL
    assert [f.path for f in r.findings] == [("interface Gi0/2",)]


def test_where_text_filters_on_the_statement_itself(run):
    d = run(
        IOS,
        """
rules:
  - id: no-open
    title: t
    select: "^ip access-list "
    where: {not_text: "MGMT$"}
    forbid: ["^permit ip any any$"]
""",
    )
    r = by_rule(d)["no-open"]
    assert [f.path for f in r.findings] == [("ip access-list extended OPEN", "permit ip any any")]


def test_expect_present_and_count(run):
    d = run(
        IOS,
        """
rules:
  - {id: has-ssh, title: t, select: "^ip ssh version 2$", expect: present}
  - {id: two-ntp, title: t, select: "^ntp server ", count: 2}
  - {id: max-one-acl, title: t, select: "^ip access-list ", count: {max: 1}}
""",
    )
    rs = by_rule(d)
    assert rs["has-ssh"].status == FAIL and rs["has-ssh"].findings[0].path == ()
    assert rs["two-ntp"].status == PASS
    assert "2 statement(s) match" in rs["max-one-acl"].findings[0].detail


def test_last_entry_of_every_acl(run):
    d = run(
        IOS,
        """
rules:
  - id: acl-ends-with-deny-log
    title: t
    select: "^ip access-list extended "
    last: {select: ".", text: "^deny ip any any log$"}
""",
    )
    r = by_rule(d)["acl-ends-with-deny-log"]
    assert [f.path[0] for f in r.findings] == ["ip access-list extended OPEN"]
    assert "does not match" in r.findings[0].detail


def test_values_normalise_ip_addresses(run):
    policy = """
vars: {ntp: ["192.0.2.1", "2001:db8:0::1"]}
rules:
  - id: ntp
    title: t
    select: "^ntp server "
    values: {pattern: "^ntp server (\\\\S+)", equal: $ntp}
"""
    assert by_rule(run(IOS, policy))["ntp"].status == PASS
    assert _value_key('"2001:DB8::0001"') == "2001:db8::1"
    assert _value_key("10.0.0.0/255.255.255.0") == "10.0.0.0/24"
    assert _value_key("NTP.Example.NET") == "ntp.example.net"


def test_values_operators(run):
    d = run(
        IOS,
        """
rules:
  - {id: inc, title: t, select: "^ntp server ", values: {pattern: "^ntp server (\\\\S+)", include: [192.0.2.1]}}
  - {id: only, title: t, select: "^ntp server ", values: {pattern: "^ntp server (\\\\S+)", only: [192.0.2.1]}}
  - {id: exc, title: t, select: "^ntp server ", values: {pattern: "^ntp server (?P<value>\\\\S+)",
    exclude: [192.0.2.1]}}
  - {id: eq, title: t, select: "^ntp server ", values: {pattern: "^ntp server (\\\\S+)", equal: [192.0.2.9]}}
""",
    )
    rs = by_rule(d)
    assert rs["inc"].status == PASS
    assert [f.detail for f in rs["only"].findings] == ["unexpected value 2001:DB8::1"]
    assert [f.detail for f in rs["exc"].findings] == ["forbidden value 192.0.2.1"]
    assert sorted(f.detail for f in rs["eq"].findings) == [
        "missing value 192.0.2.9",
        "unexpected value 192.0.2.1",
        "unexpected value 2001:DB8::1",
    ]


def test_missing_variable_skips_the_rule(run):
    d = run(IOS, "rules:\n  - {id: ntp, title: t, select: '^ntp server ', values: {equal: $ntp_servers}}")
    r = by_rule(d)["ntp"]
    assert r.status == SKIPPED and "$ntp_servers" in r.reason


def test_cli_variable_fills_the_gap(run):
    d = run(
        IOS,
        "rules:\n  - {id: ntp, title: t, select: '^ntp server ', values: {pattern: '^ntp server (\\S+)', include: $n}}",
        cli_vars={"n": ["192.0.2.1"]},
    )
    assert by_rule(d)["ntp"].status == PASS


def test_skip_if(run):
    d = run(
        IOS + "spanning-tree portfast bpduguard default\n",
        """
rules:
  - id: bpdu
    title: t
    select: "^interface "
    skip_if: ["^spanning-tree portfast (?:edge )?bpduguard default$"]
    require: ["^spanning-tree bpduguard enable$"]
""",
    )
    r = by_rule(d)["bpdu"]
    assert r.status == SKIPPED and "spanning-tree portfast bpduguard default" in r.reason


def test_vendor_filter(run):
    d = run(IOS, "rules:\n  - {id: j, title: t, vendors: [junos], expect: absent}\n  - {id: c, title: t, count: 1}")
    assert list(by_rule(d)) == ["c"]


def test_junos_inactive_statements_are_ignored_by_default(run):
    policy = "rules:\n  - {id: telnet, title: t, select: 'system services telnet', expect: absent}"
    assert by_rule(run(JUNOS, policy))["telnet"].status == PASS
    assert by_rule(run(JUNOS, policy, inactive=True))["telnet"].status == FAIL


def test_junos_deep_selection(run):
    d = run(
        JUNOS,
        """
rules:
  - id: filtered-units
    title: every unit with an address has an input filter
    select: "interfaces \\\\S+ unit \\\\d+"
    where: {has: ["** address \\\\S+"]}
    require: ["family inet filter input \\\\S+"]
""",
    )
    r = by_rule(d)["filtered-units"]
    assert [f.path for f in r.findings] == [("interfaces", "ge-0/0/0", "unit", "0")]


def test_deep_matches_zero_levels(run):
    d = run(JUNOS, "rules:\n  - {id: d, title: t, select: '** system services ssh root-login deny', count: 1}")
    assert by_rule(d)["d"].status == PASS


def test_alternative_selectors_are_deduplicated(run):
    d = run(
        IOS,
        "rules:\n  - {id: a, title: t, select: {any: ['^ntp server ', '^ntp server 192']}, count: 2}",
    )
    assert by_rule(d)["a"].status == PASS


def _waived(run, waiver, today=dt.date(2027, 1, 1)):
    policy = (
        "rules:\n  - {id: http, title: t, select: '^ip http server$', expect: absent}\n"
        "  - {id: v, title: t, select: '^line vty ', require: ['^transport input ssh$']}\n"
        f"waivers:\n  - {waiver}\n"
    )
    return run(
        "hostname lab-r1\nip http server\nline vty 0 4\n transport input telnet\nline vty 5 15\n",
        policy,
        today=today,
    )


def test_waiver_matches_rule_and_device_globs(run):
    d = _waived(run, "{rule: 'h*', device: 'lab-*', reason: lab}")
    rs = by_rule(d)
    assert rs["http"].status == WAIVED and rs["http"].findings[0].waiver.reason == "lab"
    assert rs["v"].status == FAIL


def test_waiver_restricted_to_a_path_leaves_other_findings_open(run):
    d = _waived(run, "{rule: v, path: 'vty 0 4', reason: console only}")
    r = by_rule(d)["v"]
    assert r.status == FAIL
    assert [f.waiver is not None for f in r.findings] == [True, False]


def test_waiver_for_another_device_does_not_apply(run):
    d = _waived(run, "{rule: http, device: 'core-*', reason: x}")
    assert by_rule(d)["http"].status == FAIL


def test_expired_waiver_is_ignored_and_reported(run):
    d = _waived(run, "{rule: http, reason: temporary, expires: 2026-12-31}")
    r = by_rule(d)["http"]
    assert r.status == FAIL and r.expired_waivers and r.findings[0].waiver is None
    d = _waived(run, "{rule: http, reason: temporary, expires: 2026-12-31}", today=dt.date(2026, 12, 31))
    assert by_rule(d)["http"].status == WAIVED


def test_require_on_no_target_passes(run):
    d = run(IOS, "rules:\n  - {id: r, title: t, select: '^line vty ', require: ['^transport input ssh$']}")
    assert by_rule(d)["r"].status == PASS


def test_rule_without_vendors_that_only_compiles_for_junos_errors_on_cisco(run):
    d = run(IOS, "rules:\n  - {id: j, title: t, select: '** system (?:telnet|ftp)', expect: absent}")
    r = by_rule(d)["j"]
    assert r.status == "error" and "restrict the rule with 'vendors'" in r.reason
    assert d.status("low") == "error"
