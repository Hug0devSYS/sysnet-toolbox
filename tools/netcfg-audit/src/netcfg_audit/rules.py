"""Policy files: rules, variables and waivers, loaded and validated up front.

A policy file is YAML (JSON is accepted too)::

    version: 1
    defaults: {vendors: [ios], severity: medium}
    vars: {ntp_servers: [192.0.2.1, 192.0.2.2]}
    rules:
      - id: ios-vty-ssh-only
        title: VTY lines accept SSH only
        select: "^line vty "
        require: ["^transport input ssh$"]
    waivers:
      - rule: ios-vty-ssh-only
        device: lab-*
        reason: lab routers are reached over the console server
        expires: 2027-03-31

Every error is reported with the file and the rule it belongs to, before any
configuration is read: a typo in a policy must never look like compliance.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:  # importlib.resources.files() is Python >= 3.9
    from importlib.resources import files as _resource_files
except ImportError:  # pragma: no cover
    _resource_files = None  # type: ignore[assignment]

import yaml
from netcfg_diff.model import FAMILIES, VENDORS

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_POLICY_BYTES = 4 * 1024 * 1024
DEEP = "**"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
VAR_RE = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")

RULE_KEYS = {
    "id",
    "title",
    "severity",
    "vendors",
    "select",
    "where",
    "skip_if",
    "expect",
    "count",
    "require",
    "forbid",
    "values",
    "last",
    "message",
    "remediation",
    "references",
}
ASSERTIONS = ("expect", "count", "require", "forbid", "values", "last")
WHERE_KEYS = {"has", "lacks", "text", "not_text"}
VALUE_OPS = ("equal", "include", "only", "exclude")
LAST_KEYS = {"select", "text", "require", "forbid"}
WAIVER_KEYS = {"rule", "device", "path", "reason", "expires"}


class PolicyError(Exception):
    """A policy file is invalid; nothing is evaluated."""


class MissingVar(Exception):
    """A rule refers to a variable that no policy file or --var defines."""

    def __init__(self, name: str):
        self.name = name
        super().__init__(name)


# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------

Level = Union[str, "re.Pattern[str]"]  # DEEP or a compiled pattern


@dataclass(frozen=True)
class PathSpec:
    """A path through the configuration tree, compiled per vendor family.

    Indentation-based families (Cisco-like, FortiOS): every string is one
    level, matched with ``re.search`` against the statement line.

    Junos: the tree holds one token per level ("system", "services",
    "telnet"), so every string is split on whitespace into consecutive levels
    and each part must match a whole token (``re.fullmatch``).

    ``**`` stands for any number of levels (zero included).
    """

    parts: Tuple[str, ...]

    def compile(self, family: str) -> Tuple[Level, ...]:
        levels: List[Level] = []
        for part in self.parts:
            pieces = part.split() if family == "junos" else [part]
            for piece in pieces:
                if piece == DEEP:
                    if not levels or levels[-1] is not DEEP:
                        levels.append(DEEP)
                    continue
                try:
                    levels.append(re.compile(piece))
                except re.error as exc:
                    hint = " (Junos paths are split on whitespace: use \\s inside a token)" if family == "junos" else ""
                    raise PolicyError(f"invalid pattern {piece!r}: {exc}{hint}") from exc
        return tuple(levels)

    def __str__(self) -> str:
        return " > ".join(self.parts)


def _path(value: Any, where: str) -> PathSpec:
    if isinstance(value, str):
        parts: Tuple[str, ...] = (value,)
    elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        parts = tuple(value)
    else:
        raise PolicyError(f"{where}: expected a pattern or a list of patterns, got {value!r}")
    if any(not p.strip() for p in parts):
        raise PolicyError(f"{where}: empty pattern")
    return PathSpec(parts)


def _paths(value: Any, where: str) -> List[PathSpec]:
    """A list of paths. A plain string is one path of one level."""
    if isinstance(value, str):
        return [_path(value, where)]
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where}: expected a non-empty list of paths")
    return [_path(v, f"{where}[{i}]") for i, v in enumerate(value)]


def _selector(value: Any, where: str) -> List[PathSpec]:
    """``select``: one path, or ``{any: [path, ...]}`` for alternatives."""
    if isinstance(value, dict):
        if set(value) != {"any"}:
            raise PolicyError(f"{where}: a mapping selector takes only 'any'")
        return _paths(value["any"], f"{where}.any")
    return [_path(value, where)]


def _regex(value: Any, where: str) -> re.Pattern[str]:
    if not isinstance(value, str) or not value:
        raise PolicyError(f"{where}: expected a regular expression")
    try:
        return re.compile(value)
    except re.error as exc:
        raise PolicyError(f"{where}: invalid pattern {value!r}: {exc}") from exc


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------


@dataclass
class Where:
    has: List[PathSpec] = field(default_factory=list)
    lacks: List[PathSpec] = field(default_factory=list)
    text: Optional[re.Pattern[str]] = None
    not_text: Optional[re.Pattern[str]] = None


@dataclass
class Values:
    pattern: Optional[re.Pattern[str]]
    ops: Dict[str, Union[List[str], str]]  # list, or the name of a variable


@dataclass
class Last:
    select: PathSpec
    text: Optional[re.Pattern[str]] = None
    require: List[PathSpec] = field(default_factory=list)
    forbid: List[PathSpec] = field(default_factory=list)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    source: str
    vendors: Optional[frozenset] = None  # None: every vendor
    select: List[PathSpec] = field(default_factory=list)  # empty: the configuration root
    where: Optional[Where] = None
    skip_if: List[PathSpec] = field(default_factory=list)
    expect: Optional[str] = None
    count: Optional[Tuple[Optional[int], Optional[int]]] = None
    require: List[PathSpec] = field(default_factory=list)
    forbid: List[PathSpec] = field(default_factory=list)
    values: Optional[Values] = None
    last: Optional[Last] = None
    message: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)

    def applies_to(self, vendor: str) -> bool:
        return self.vendors is None or vendor in self.vendors

    def variables(self) -> List[str]:
        if not self.values:
            return []
        return [v for v in self.values.ops.values() if isinstance(v, str)]


@dataclass
class Waiver:
    rule: str
    device: str
    reason: str
    source: str
    path: Optional[re.Pattern[str]] = None
    expires: Optional[_dt.date] = None
    used: int = 0

    def expired(self, today: _dt.date) -> bool:
        return self.expires is not None and self.expires < today


@dataclass
class Policy:
    rules: List[Rule] = field(default_factory=list)
    waivers: List[Waiver] = field(default_factory=list)
    vars: Dict[str, List[str]] = field(default_factory=dict)
    sources: List[str] = field(default_factory=list)

    def resolve(self, ref: Union[List[str], str]) -> List[str]:
        if isinstance(ref, list):
            return ref
        if ref not in self.vars:
            raise MissingVar(ref)
        return self.vars[ref]


def _vendors(value: Any, where: str) -> frozenset:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items:
        raise PolicyError(f"{where}: expected a vendor or a list of vendors")
    out = set()
    families = set(FAMILIES.values())
    for v in items:
        if not isinstance(v, str):
            raise PolicyError(f"{where}: invalid vendor {v!r}")
        name = v.strip().lower()
        if name in FAMILIES:
            out.add(name)
        elif name in families:
            out.update(k for k, f in FAMILIES.items() if f == name)
        else:
            known = ", ".join(sorted(set(VENDORS) | families))
            raise PolicyError(f"{where}: unknown vendor {v!r} (known: {known})")
    return frozenset(out)


def _str_list(value: Any, where: str) -> Union[List[str], str]:
    """A list of strings, or a reference to a variable ("$name")."""
    if isinstance(value, str):
        m = VAR_RE.match(value.strip())
        if not m:
            raise PolicyError(f"{where}: expected a list or a variable reference such as '$ntp_servers'")
        return m.group(1)
    if not isinstance(value, list):
        raise PolicyError(f"{where}: expected a list")
    out = []
    for v in value:
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            raise PolicyError(f"{where}: invalid value {v!r}")
        out.append(str(v))
    return out


def _count(value: Any, where: str) -> Tuple[Optional[int], Optional[int]]:
    if isinstance(value, bool):
        raise PolicyError(f"{where}: expected an integer or {{min, max}}")
    if isinstance(value, int):
        lo, hi = value, value
    elif isinstance(value, dict) and value and set(value) <= {"min", "max"}:
        lo, hi = value.get("min"), value.get("max")
    else:
        raise PolicyError(f"{where}: expected an integer or {{min, max}}")
    for n in (lo, hi):
        if n is not None and (isinstance(n, bool) or not isinstance(n, int) or n < 0):
            raise PolicyError(f"{where}: bounds must be non-negative integers")
    if lo is not None and hi is not None and lo > hi:
        raise PolicyError(f"{where}: min is greater than max")
    return lo, hi


def _rule(raw: Any, index: int, source: str, defaults: Dict[str, Any]) -> Rule:
    where = f"{source}: rules[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: expected a mapping")
    rid = raw.get("id")
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise PolicyError(f"{where}: missing or invalid 'id' (letters, digits, '_.:-')")
    where = f"{source}: rule {rid}"
    unknown = sorted(set(raw) - RULE_KEYS)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")
    title = raw.get("title")
    if not isinstance(title, str) or not title.strip():
        raise PolicyError(f"{where}: missing 'title'")
    severity = str(raw.get("severity", defaults.get("severity", "medium"))).lower()
    if severity not in SEVERITY_RANK:
        raise PolicyError(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
    rule = Rule(id=rid, title=title.strip(), severity=severity, source=source)
    vendors = raw.get("vendors", defaults.get("vendors"))
    if vendors is not None:
        rule.vendors = _vendors(vendors, f"{where}.vendors")
    if "select" in raw:
        rule.select = _selector(raw["select"], f"{where}.select")
    if "where" in raw:
        w = raw["where"]
        if not isinstance(w, dict) or not w or set(w) - WHERE_KEYS:
            raise PolicyError(f"{where}.where: expected a mapping of {', '.join(sorted(WHERE_KEYS))}")
        rule.where = Where(
            has=_paths(w["has"], f"{where}.where.has") if "has" in w else [],
            lacks=_paths(w["lacks"], f"{where}.where.lacks") if "lacks" in w else [],
            text=_regex(w["text"], f"{where}.where.text") if "text" in w else None,
            not_text=_regex(w["not_text"], f"{where}.where.not_text") if "not_text" in w else None,
        )
    if "skip_if" in raw:
        rule.skip_if = _paths(raw["skip_if"], f"{where}.skip_if")
    present = [k for k in ASSERTIONS if k in raw]
    if not present:
        raise PolicyError(f"{where}: needs at least one of {', '.join(ASSERTIONS)}")
    if "expect" in raw:
        if raw["expect"] not in ("present", "absent"):
            raise PolicyError(f"{where}.expect: must be 'present' or 'absent'")
        rule.expect = raw["expect"]
    if "count" in raw:
        rule.count = _count(raw["count"], f"{where}.count")
    if "require" in raw:
        rule.require = _paths(raw["require"], f"{where}.require")
    if "forbid" in raw:
        rule.forbid = _paths(raw["forbid"], f"{where}.forbid")
    if "values" in raw:
        v = raw["values"]
        if not isinstance(v, dict) or set(v) - {"pattern", *VALUE_OPS}:
            raise PolicyError(f"{where}.values: expected pattern and one of {', '.join(VALUE_OPS)}")
        ops = {op: _str_list(v[op], f"{where}.values.{op}") for op in VALUE_OPS if op in v}
        if not ops:
            raise PolicyError(f"{where}.values: needs one of {', '.join(VALUE_OPS)}")
        pattern = _regex(v["pattern"], f"{where}.values.pattern") if "pattern" in v else None
        if pattern is not None and pattern.groups == 0:
            raise PolicyError(f"{where}.values.pattern: needs a capturing group (the value)")
        rule.values = Values(pattern=pattern, ops=ops)
    if "last" in raw:
        lst = raw["last"]
        if not isinstance(lst, dict) or "select" not in lst or set(lst) - LAST_KEYS:
            raise PolicyError(f"{where}.last: expected select and text / require / forbid")
        if not set(lst) & {"text", "require", "forbid"}:
            raise PolicyError(f"{where}.last: needs text, require or forbid")
        rule.last = Last(
            select=_path(lst["select"], f"{where}.last.select"),
            text=_regex(lst["text"], f"{where}.last.text") if "text" in lst else None,
            require=_paths(lst["require"], f"{where}.last.require") if "require" in lst else [],
            forbid=_paths(lst["forbid"], f"{where}.last.forbid") if "forbid" in lst else [],
        )
    for key in ("message", "remediation"):
        if key in raw:
            if not isinstance(raw[key], str):
                raise PolicyError(f"{where}.{key}: expected text")
            setattr(rule, key, raw[key].strip())
    if "references" in raw:
        refs = raw["references"]
        if isinstance(refs, str):
            refs = [refs]
        if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
            raise PolicyError(f"{where}.references: expected a list of strings")
        rule.references = refs
    _precompile(rule, where)
    return rule


def _rule_paths(rule: Rule) -> Iterable[PathSpec]:
    yield from rule.select
    yield from rule.skip_if
    yield from rule.require
    yield from rule.forbid
    if rule.where:
        yield from rule.where.has
        yield from rule.where.lacks
    if rule.last:
        yield rule.last.select
        yield from rule.last.require
        yield from rule.last.forbid


def _precompile(rule: Rule, where: str) -> None:
    """Compile every path for every family the rule applies to.

    A rule restricted to vendors must compile for each of their families. A
    rule without 'vendors' must compile for at least one family; on the
    others it is reported as an error when evaluated (set 'vendors').
    """
    vendors = rule.vendors if rule.vendors is not None else frozenset(FAMILIES)
    errors = []
    families = sorted({FAMILIES[v] for v in vendors})
    for family in families:
        try:
            for spec in _rule_paths(rule):
                spec.compile(family)
        except PolicyError as exc:
            if rule.vendors is not None:
                raise PolicyError(f"{where}: {exc}") from None
            errors.append(exc)
    if errors and len(errors) == len(families):
        raise PolicyError(f"{where}: {errors[0]}") from None


def _date(value: Any, where: str) -> _dt.date:
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    try:
        return _dt.date.fromisoformat(str(value))
    except ValueError:
        raise PolicyError(f"{where}: expected a date YYYY-MM-DD, got {value!r}") from None


def _waiver(raw: Any, index: int, source: str) -> Waiver:
    where = f"{source}: waivers[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: expected a mapping")
    unknown = sorted(set(raw) - WAIVER_KEYS)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")
    rule = raw.get("rule")
    if not isinstance(rule, str) or not rule:
        raise PolicyError(f"{where}: missing 'rule' (a rule id or a glob)")
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise PolicyError(f"{where}: missing 'reason': every exception must be justified")
    device = raw.get("device", "*")
    if not isinstance(device, str) or not device:
        raise PolicyError(f"{where}: 'device' must be a name or a glob")
    return Waiver(
        rule=rule,
        device=device,
        reason=reason.strip(),
        source=source,
        path=_regex(raw["path"], f"{where}.path") if "path" in raw else None,
        expires=_date(raw["expires"], f"{where}.expires") if "expires" in raw else None,
    )


def parse_document(text: str, source: str) -> Dict[str, Any]:
    if len(text.encode("utf-8", "replace")) > MAX_POLICY_BYTES:
        raise PolicyError(f"{source}: larger than {MAX_POLICY_BYTES // (1024 * 1024)} MiB")
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    try:
        doc = yaml.load(text, Loader=loader)  # noqa: S506 - safe loader
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        pos = f" line {mark.line + 1}" if mark is not None else ""
        problem = getattr(exc, "problem", None) or exc
        raise PolicyError(f"{source}:{pos} invalid YAML: {problem}") from None
    if doc is None:
        doc = {}
    if not isinstance(doc, dict):
        raise PolicyError(f"{source}: expected a mapping with 'rules'")
    unknown = sorted(set(doc) - {"version", "defaults", "vars", "rules", "waivers", "description"})
    if unknown:
        raise PolicyError(f"{source}: unknown top-level key(s) {', '.join(unknown)}")
    if doc.get("version", 1) != 1:
        raise PolicyError(f"{source}: unsupported policy version {doc.get('version')!r} (expected 1)")
    return doc


def load_policy(
    documents: Sequence[Tuple[str, str]],
    cli_vars: Optional[Dict[str, List[str]]] = None,
) -> Policy:
    """Build one policy from (source name, text) pairs; later --var values win."""
    policy = Policy()
    seen: Dict[str, str] = {}
    for source, text in documents:
        doc = parse_document(text, source)
        policy.sources.append(source)
        defaults = doc.get("defaults") or {}
        if not isinstance(defaults, dict) or set(defaults) - {"vendors", "severity"}:
            raise PolicyError(f"{source}: 'defaults' takes vendors and severity only")
        if "vendors" in defaults:
            _vendors(defaults["vendors"], f"{source}: defaults.vendors")
        variables = doc.get("vars") or {}
        if not isinstance(variables, dict):
            raise PolicyError(f"{source}: 'vars' must be a mapping of name to list")
        for name, value in variables.items():
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise PolicyError(f"{source}: invalid variable name {name!r}")
            values = [value] if isinstance(value, (str, int)) and not isinstance(value, bool) else value
            resolved = _str_list(values, f"{source}: vars.{name}")
            if isinstance(resolved, str):
                raise PolicyError(f"{source}: vars.{name}: variables cannot refer to other variables")
            policy.vars[name] = resolved
        rules = doc.get("rules") or []
        if not isinstance(rules, list):
            raise PolicyError(f"{source}: 'rules' must be a list")
        for i, raw in enumerate(rules):
            rule = _rule(raw, i, source, defaults)
            if rule.id in seen:
                raise PolicyError(f"{source}: rule {rule.id} already defined in {seen[rule.id]}")
            seen[rule.id] = source
            policy.rules.append(rule)
        waivers = doc.get("waivers") or []
        if not isinstance(waivers, list):
            raise PolicyError(f"{source}: 'waivers' must be a list")
        policy.waivers.extend(_waiver(w, i, source) for i, w in enumerate(waivers))
    if cli_vars:
        policy.vars.update(cli_vars)
    return policy


# --------------------------------------------------------------------------
# Built-in packs
# --------------------------------------------------------------------------


def _packs_dir():
    if _resource_files is None:  # pragma: no cover
        raise PolicyError("built-in packs need Python >= 3.9")
    return _resource_files("netcfg_audit") / "packs"


def list_packs() -> List[str]:
    return sorted(p.name[:-5] for p in _packs_dir().iterdir() if p.name.endswith(".yaml"))


def pack_text(name: str) -> str:
    if name not in list_packs():
        raise PolicyError(f"unknown pack {name!r} (available: {', '.join(list_packs())})")
    return (_packs_dir() / f"{name}.yaml").read_text(encoding="utf-8")
