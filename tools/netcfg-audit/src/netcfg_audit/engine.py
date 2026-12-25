"""Evaluation of a policy against parsed configurations.

Selection walks the configuration tree built by netcfg-diff's parsers (one
node per statement, children in their context). Inactive Junos statements
are not in effect on the device and are ignored unless asked otherwise.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple

from netcfg_diff.model import FAMILIES, Config, Node

from .rules import DEEP, SEVERITY_RANK, Level, MissingVar, PathSpec, Policy, PolicyError, Rule, Waiver

Path = Tuple[str, ...]
Hit = Tuple[Node, Path]

PASS, FAIL, WAIVED, SKIPPED, ERROR = "pass", "fail", "waived", "skipped", "error"


@lru_cache(maxsize=4096)
def compiled(spec: PathSpec, family: str) -> Tuple[Level, ...]:
    return spec.compile(family)


def _matches(level, text: str, family: str) -> bool:
    if family == "junos":
        return level.fullmatch(text) is not None
    return level.search(text) is not None


def select(start: Node, start_path: Path, levels: Sequence[Level], family: str, inactive: bool) -> List[Hit]:
    """Nodes reached from ``start`` through ``levels``, in document order, without duplicates."""
    current: List[Hit] = [(start, start_path)]
    for level in levels:
        seen = set()
        nxt: List[Hit] = []
        if level is DEEP:
            for node, path in current:
                stack: List[Hit] = [(node, path)]
                while stack:
                    n, p = stack.pop()
                    if id(n) in seen:
                        continue
                    seen.add(id(n))
                    nxt.append((n, p))
                    kids = [c for c in n.children if inactive or not c.inactive]
                    stack.extend((c, p + (c.text,)) for c in reversed(kids))
        else:
            for node, path in current:
                for child in node.children:
                    if child.inactive and not inactive:
                        continue
                    if id(child) not in seen and _matches(level, child.text, family):
                        seen.add(id(child))
                        nxt.append((child, path + (child.text,)))
        current = nxt
        if not current:
            break
    return current


@dataclass
class Finding:
    path: Path
    detail: str
    waiver: Optional[Waiver] = None


@dataclass
class RuleResult:
    rule: Rule
    status: str
    findings: List[Finding] = field(default_factory=list)
    reason: str = ""
    expired_waivers: List[Waiver] = field(default_factory=list)

    @property
    def open_findings(self) -> List[Finding]:
        return [f for f in self.findings if f.waiver is None]


@dataclass
class Device:
    name: str
    source: str
    vendor: str = ""
    config: Optional[Config] = None
    error: str = ""
    results: List[RuleResult] = field(default_factory=list)

    def failing(self, fail_on: str) -> List[RuleResult]:
        rank = SEVERITY_RANK[fail_on]
        return [r for r in self.results if r.status == FAIL and SEVERITY_RANK[r.rule.severity] >= rank]

    def status(self, fail_on: str) -> str:
        if self.error:
            return "error"
        if any(r.status == ERROR for r in self.results):
            return "error"
        return "non-compliant" if self.failing(fail_on) else "compliant"


def display_path(path: Path, family: str) -> str:
    if not path:
        return "(configuration)"
    return " ".join(path) if family == "junos" else " > ".join(path)


def _value_key(value: str) -> str:
    """Comparison key: canonical IP address when it is one, case-folded text otherwise."""
    v = value.strip().strip('"').strip("'")
    try:
        return str(ipaddress.ip_address(v.split("%", 1)[0]))
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        return v.casefold()


class _Evaluator:
    def __init__(self, rule: Rule, device: Device, policy: Policy, inactive: bool):
        assert device.config is not None
        self.rule = rule
        self.family = FAMILIES[device.config.vendor]
        self.root = device.config.root
        self.policy = policy
        self.inactive = inactive
        self.findings: List[Finding] = []

    def sel(self, start: Hit, spec: PathSpec) -> List[Hit]:
        return select(start[0], start[1], compiled(spec, self.family), self.family, self.inactive)

    def has(self, start: Hit, spec: PathSpec) -> bool:
        return bool(self.sel(start, spec))

    def add(self, path: Path, detail: str) -> None:
        self.findings.append(Finding(path=path, detail=detail))

    def show(self, path: Path) -> str:
        return display_path(path, self.family)

    def targets(self) -> List[Hit]:
        root: Hit = (self.root, ())
        if not self.rule.select:
            hits = [root]
        else:
            hits, seen = [], set()
            for spec in self.rule.select:
                for hit in self.sel(root, spec):
                    if id(hit[0]) not in seen:
                        seen.add(id(hit[0]))
                        hits.append(hit)
        w = self.rule.where
        if w is None:
            return hits
        out = []
        for hit in hits:
            text = hit[0].text
            if w.text is not None and not w.text.search(text):
                continue
            if w.not_text is not None and w.not_text.search(text):
                continue
            if not all(self.has(hit, s) for s in w.has):
                continue
            if any(self.has(hit, s) for s in w.lacks):
                continue
            out.append(hit)
        return out

    def run(self) -> Tuple[str, str]:
        """Return (status, reason) before waivers; findings are collected on self."""
        rule = self.rule
        try:
            resolved = {op: self.policy.resolve(ref) for op, ref in rule.values.ops.items()} if rule.values else {}
        except MissingVar as exc:
            return SKIPPED, f"variable ${exc.name} is not set (define it under 'vars' or with --var)"
        root: Hit = (self.root, ())
        for spec in rule.skip_if:
            hits = self.sel(root, spec)
            if hits:
                return SKIPPED, f"not applicable: {self.show(hits[0][1])}"
        targets = self.targets()
        what = " or ".join(str(s) for s in rule.select) or "the configuration"
        if rule.expect == "present" and not targets:
            self.add((), f"no statement matches {what}")
        elif rule.expect == "absent":
            for _, path in targets:
                self.add(path, "statement present")
        if rule.count is not None:
            lo, hi = rule.count
            n = len(targets)
            if (lo is not None and n < lo) or (hi is not None and n > hi):
                bounds = f"{lo}" if lo == hi else f"{'' if lo is None else lo}..{'' if hi is None else hi}"
                self.add((), f"{n} statement(s) match {what}, expected {bounds}")
        for hit in targets:
            for spec in rule.require:
                if not self.has(hit, spec):
                    self.add(hit[1], f"missing: {spec}")
            for spec in rule.forbid:
                for _, path in self.sel(hit, spec):
                    self.add(path, "forbidden statement")
        if rule.values is not None:
            self._values(targets, resolved)
        if rule.last is not None:
            self._last(targets)
        return (FAIL if self.findings else PASS), ""

    def _values(self, targets: List[Hit], resolved: Dict[str, List[str]]) -> None:
        assert self.rule.values is not None
        pattern = self.rule.values.pattern
        found: Dict[str, Tuple[str, Path]] = {}
        for node, path in targets:
            if pattern is None:
                value = node.text
            else:
                m = pattern.search(node.text)
                if not m:
                    continue
                value = m.group("value") if "value" in pattern.groupindex else m.group(1)
                if value is None:
                    continue
            found.setdefault(_value_key(value), (value.strip().strip('"'), path))
        expected = {op: {_value_key(v): v for v in vals} for op, vals in resolved.items()}
        for op in ("equal", "include"):
            for key, original in expected.get(op, {}).items():
                if key not in found:
                    self.add((), f"missing value {original}")
        allowed = expected.get("equal") if "equal" in expected else expected.get("only")
        if allowed is not None:
            for key, (value, path) in found.items():
                if key not in allowed:
                    self.add(path, f"unexpected value {value}")
        for key, (value, path) in found.items():
            if key in expected.get("exclude", {}):
                self.add(path, f"forbidden value {value}")

    def _last(self, targets: List[Hit]) -> None:
        last = self.rule.last
        assert last is not None
        for hit in targets:
            candidates = self.sel(hit, last.select)
            if not candidates:
                self.add(hit[1], f"no statement matches {last.select}")
                continue
            final = candidates[-1]
            problems = []
            if last.text is not None and not last.text.search(final[0].text):
                problems.append(f"does not match {last.text.pattern!r}")
            problems.extend(f"missing: {s}" for s in last.require if not self.has(final, s))
            problems.extend(f"has forbidden: {s}" for s in last.forbid if self.has(final, s))
            if problems:
                self.add(final[1], "last statement " + "; ".join(problems))


def evaluate_rule(rule: Rule, device: Device, policy: Policy, inactive: bool = False) -> RuleResult:
    ev = _Evaluator(rule, device, policy, inactive)
    try:
        status, reason = ev.run()
    except PolicyError as exc:  # a path that only fails to compile for this family
        hint = f" for {ev.family} configurations; restrict the rule with 'vendors'" if rule.vendors is None else ""
        return RuleResult(rule, ERROR, reason=f"{exc}{hint}")
    except RecursionError:  # pragma: no cover - parsers bound the depth
        return RuleResult(rule, ERROR, reason="configuration nested too deeply")
    return RuleResult(rule, status, findings=ev.findings, reason=reason)


def apply_waivers(result: RuleResult, device: Device, waivers: Sequence[Waiver], today: _dt.date) -> None:
    family = FAMILIES.get(device.vendor, "cisco")
    for finding in result.findings:
        shown = display_path(finding.path, family)
        for w in waivers:
            if not (fnmatchcase(result.rule.id, w.rule) and fnmatchcase(device.name, w.device)):
                continue
            if w.path is not None and not w.path.search(shown):
                continue
            if w.expired(today):
                if w not in result.expired_waivers:
                    result.expired_waivers.append(w)
                continue
            finding.waiver = w
            w.used += 1
            break
    if result.status == FAIL and not result.open_findings:
        result.status = WAIVED


def rule_selected(rule: Rule, only: Sequence[str], skip: Sequence[str]) -> bool:
    if only and not any(fnmatchcase(rule.id, g) for g in only):
        return False
    return not any(fnmatchcase(rule.id, g) for g in skip)


def audit(
    devices: Sequence[Device],
    policy: Policy,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    inactive: bool = False,
    today: Optional[_dt.date] = None,
) -> None:
    """Evaluate every applicable rule on every parsed device (results stored on the device)."""
    today = today or _dt.date.today()
    rules = [r for r in policy.rules if rule_selected(r, only, skip)]
    for device in devices:
        if device.config is None:
            continue
        for rule in rules:
            if not rule.applies_to(device.config.vendor):
                continue
            result = evaluate_rule(rule, device, policy, inactive)
            apply_waivers(result, device, policy.waivers, today)
            device.results.append(result)
