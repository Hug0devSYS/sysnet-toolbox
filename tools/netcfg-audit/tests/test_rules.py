import datetime as dt

import pytest

from netcfg_audit.rules import PathSpec, PolicyError, list_packs, load_policy, pack_text


def load(text, cli_vars=None):
    return load_policy([("p.yaml", text)], cli_vars)


MINIMAL = """
rules:
  - id: r1
    title: t
    select: "^x$"
    expect: absent
"""


def test_minimal_policy_defaults():
    p = load(MINIMAL)
    (r,) = p.rules
    assert r.severity == "medium" and r.vendors is None and r.source == "p.yaml"


def test_empty_document_is_an_empty_policy():
    assert load("").rules == []


@pytest.mark.parametrize(
    "body, message",
    [
        ("rules:\n  - {id: r1, title: t, select: x, expect: absent, sevrity: high}", "unknown key(s) sevrity"),
        ("rules:\n  - {id: r1, select: x, expect: absent}", "missing 'title'"),
        ("rules:\n  - {title: t, select: x, expect: absent}", "missing or invalid 'id'"),
        ("rules:\n  - {id: 'bad id', title: t, expect: absent}", "invalid 'id'"),
        ("rules:\n  - {id: r1, title: t, select: x}", "needs at least one of"),
        ("rules:\n  - {id: r1, title: t, select: x, expect: maybe}", "'present' or 'absent'"),
        ("rules:\n  - {id: r1, title: t, select: '(', expect: absent}", "rule r1: invalid pattern '('"),
        ("rules:\n  - {id: r1, title: t, severity: urgent, expect: absent}", "severity must be one of"),
        ("rules:\n  - {id: r1, title: t, vendors: [cisco-ios], expect: absent}", "unknown vendor 'cisco-ios'"),
        ("rules:\n  - {id: r1, title: t, select: [], expect: absent}", "expected a pattern"),
        ("rules:\n  - {id: r1, title: t, count: {min: 3, max: 1}}", "min is greater than max"),
        ("rules:\n  - {id: r1, title: t, count: -1}", "non-negative"),
        ("rules:\n  - {id: r1, title: t, values: {pattern: 'x', equal: [a]}}", "capturing group"),
        ("rules:\n  - {id: r1, title: t, values: {pattern: '(x)'}}", "needs one of"),
        ("rules:\n  - {id: r1, title: t, values: {equal: 'ntp'}}", "variable reference"),
        ("rules:\n  - {id: r1, title: t, last: {select: x}}", "needs text, require or forbid"),
        ("rules:\n  - {id: r1, title: t, where: {has: [a], sometimes: [b]}, expect: absent}", "where"),
        ("rules:\n  - {id: r1, title: t, select: {all: [a]}, expect: absent}", "only 'any'"),
        ("rules:\n  - {id: r1, title: t, expect: absent}\n  - {id: r1, title: u, expect: absent}", "already defined"),
        ("waivers:\n  - {rule: r1, device: x}", "missing 'reason'"),
        ("waivers:\n  - {rule: r1, reason: ok, expires: soon}", "expected a date"),
        ("waivers:\n  - {reason: ok}", "missing 'rule'"),
        ("version: 2", "unsupported policy version"),
        ("rule: []", "unknown top-level key(s) rule"),
        ("- a\n- b", "expected a mapping"),
        ("vars: {ntp: {a: 1}}", "vars.ntp"),
        ("vars: {'bad-name': [a]}", "invalid variable name"),
        ("defaults: {vendors: [nope]}", "unknown vendor"),
    ],
)
def test_invalid_policies_are_rejected(body, message):
    with pytest.raises(PolicyError) as exc:
        load(body)
    assert message in str(exc.value)
    assert str(exc.value).startswith("p.yaml")


def test_yaml_syntax_error_reports_the_line():
    with pytest.raises(PolicyError, match=r"p.yaml: line 3 invalid YAML"):
        load("rules:\n  - id: r1\n  title: [unclosed\n")


def test_junos_paths_are_split_and_compiled_per_family():
    spec = PathSpec(("system services telnet",))
    assert [lv.pattern for lv in spec.compile("junos")] == ["system", "services", "telnet"]
    assert [lv.pattern for lv in spec.compile("cisco")] == ["system services telnet"]
    deep = PathSpec(("** filter ** **", "x"))
    assert deep.compile("junos")[0] == "**" and len(deep.compile("junos")) == 4  # repeated ** collapse


def test_regex_broken_only_by_junos_splitting_is_reported_with_a_hint():
    with pytest.raises(PolicyError, match="split on whitespace"):
        load("rules:\n  - {id: r1, title: t, vendors: [junos], select: '(a b)', expect: absent}")
    # the same pattern is fine for a Cisco-only rule
    load("rules:\n  - {id: r1, title: t, vendors: [ios], select: '(a b)', expect: absent}")


def test_vendor_families_expand():
    p = load("rules:\n  - {id: r1, title: t, vendors: [cisco], expect: absent}")
    assert p.rules[0].vendors == {"ios", "nxos", "iosxr", "eos"}
    p = load("defaults: {vendors: junos, severity: high}\nrules:\n  - {id: r1, title: t, expect: absent}")
    assert p.rules[0].vendors == {"junos"} and p.rules[0].severity == "high"


def test_variables_merge_and_cli_wins():
    p = load_policy(
        [("a.yaml", "vars: {ntp: [1.1.1.1], log: 10.0.0.1}"), ("b.yaml", "vars: {ntp: [2.2.2.2]}")],
        {"log": ["10.0.0.2"]},
    )
    assert p.vars == {"ntp": ["2.2.2.2"], "log": ["10.0.0.2"]}


def test_waiver_fields():
    p = load("waivers:\n  - {rule: 'ios-*', device: 'lab-*', path: 'vty', reason: ' lab ', expires: 2027-01-31}")
    (w,) = p.waivers
    assert w.reason == "lab" and w.expires == dt.date(2027, 1, 31)
    assert w.expired(dt.date(2027, 2, 1)) and not w.expired(dt.date(2027, 1, 31))


def test_variables_used_by_a_rule():
    p = load("rules:\n  - {id: r1, title: t, values: {equal: $ntp, exclude: [x]}}")
    assert p.rules[0].variables() == ["ntp"]


@pytest.mark.parametrize("name", ["cisco-ios", "junos", "fortios"])
def test_builtin_packs_load(name):
    assert name in list_packs()
    p = load_policy([(name, pack_text(name))])
    assert len(p.rules) >= 8
    assert all(r.vendors for r in p.rules), "every pack rule is vendor-specific"
    assert all(r.title and r.severity for r in p.rules)


def test_unknown_pack():
    with pytest.raises(PolicyError, match="unknown pack"):
        pack_text("nope")
