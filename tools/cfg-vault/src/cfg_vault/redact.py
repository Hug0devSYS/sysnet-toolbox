"""Secret redaction on raw configuration text.

The output keeps the layout of the configuration; only secret values are
replaced, with ``<redacted>`` or, in fingerprint mode, ``<redacted:1a2b3c4d>``
(HMAC-SHA256 with a key kept outside the repository, so that a rotated secret
is visible as a change without the value being recoverable).

Rules prefer a false positive (a harmless word redacted) to a leak: what is
committed to git, and possibly pushed, cannot be taken back.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Iterable, List, Optional, Pattern, Sequence, Tuple

MODES = ("remove", "fingerprint", "none")

TOKEN_RE = re.compile(r"<redacted(?::[0-9a-f]{8})?>")
PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
# Self-identifying hashes and encodings: crypt(3), Cisco type 5/8/9, Junos $8$/$9$.
CRYPT_RE = re.compile(r"\$(?:1|5|6|7|8|9|14|y|2[aby]?|sha1|argon2\w*)\$[^\s\";']+")
URL_RE = re.compile(r"://[^\s/:@\"']*:(?P<s>[^\s\"']+)@")

# Words between the keyword and the value: encoding type, privilege level...
_Q = (
    r"(?:(?:level\s+\d+|encrypted|clear|text|plaintext|ascii-text|ascii|hexadecimal|hex|hmac-\S+|sha512|ENC"
    r"|0|4|5|6|7|8a?|9|10)\s+)*"
)
_QUOTED = r"\"(?:[^\"\\]|\\.)*\"|'[^']*'"
_V = rf"(?P<s>{_QUOTED}|\S+)"
_VJ = rf"(?P<s>{_QUOTED}|[^\s;]+)"  # Junos statements end with ';'
_EOL = r"(?P<s>\S.*?)\s*$"

_WORD = (
    r"(?<![\w-])(?!nopassword\b)[\w-]*(?:pass(?:word|wd|phrase|code)\d*|secret)(?:-encrypt)?\s+" + _Q
)  # password, encrypted-password, area-password, shared-secret...
_KEYWORD = (
    r"(?<!ntp )(?<![\w-])[\w-]*(?:(?<!message-digest-)(?<!public-)"
    r"(?:authentication|auth|privacy|private|preshared|md5|api|encryption)-key"
    r"|server-key|set-key|key-string|key-octet-string|keystring|wpa-psk|psk(?!\s+set-key)|api-token|auth-pwd|priv-pwd)\s+"
    + _Q
)
_PSK = (
    r"\bpre-shared-key\s+(?:(?:local|remote)\s+)?(?:(?:address(?:\s+ipv6)?|hostname)\s+\S+(?:\s+\d[\d.]+)?\s+)?"
    r"(?:key\s+)?" + _Q
)
_SNMP_OPT = (
    r"(?:\s+(?:vrf\s+\S+|informs?|traps?|version\s+(?:1|2c|3\s+(?:no)?auth|3\s+priv|3)"
    r"|source-interface\s+\S+|udp-port\s+\d+))*"
)

_COMMON = (_WORD + "{v}", _KEYWORD + "{v}", _PSK + "{v}")
_CISCO = (
    # Passwords with spaces: the value is the rest of the line.
    r"^\s*(?:enable\s+)?(?:password|secret|passwd)\s+" + _Q + _EOL,
    r"^\s*key-string\s+" + _Q + _EOL,
    r"^\s*key\s+(?!chain\b|config-key\b|\d+\s*$)" + _Q + _EOL,
    r"\bkey\s+config-key\s+(?:\S+\s+)?" + _V,
    r"^\s*(?:tacacs|radius)-server\b.*?\skey\s+" + _Q + _V,
    r"^\s*(?:server-private|failover|ldap|aaa)\b.*?\skey\s+" + _Q + _V,
    r"^(?!\s*ntp\s).*\bkey\s+(?:0|5|6|7|8a?|9)\s+" + _V,
    r"\bcrypto\s+(?:isakmp|ikev2)\s+key\s+" + _Q + _V,
    r"\bmd5\s+(?!key-string\b|key-chain\b|keychain\b)" + _Q + _V,
    r"\bntp\s+authentication-key\s+\d+\s+\S+\s+" + _Q + _V,
    r"\b(?:standby|vrrp|glbp)\b.*\bauthentication\s+(?:text\s+)?(?!md5\b|mode\b)" + _V,
    r"\bnhrp\s+authentication\s+" + _V,
    r"\bauthentication\s+mode\s+hmac-\S+\s+" + _Q + _V,
    r"\bsap\s+pmk\s+" + _V,
    r"\bsnmp\s+mib\s+community-map\s+" + _V,
    r"\bsnmp-server\s+community\s+" + _Q + _V,
    r"\bsnmp-server\s+host\s.*\scommunity\s+" + _Q + _V,
    r"\bsnmp-server\s+host\s+\S+"
    + _SNMP_OPT
    + r"\s+(?!(?:vrf|use-vrf|filter-vrf|version|traps?|informs?|source-interface|udp-port)\b)"
    + _V,
    r"\bsnmp-server\s+user\s.*\sauth\s+\S+\s+" + _Q + _V,
    r"\bsnmp-server\s+user\s.*\spriv\s+(?:des\S*|3des|aes\S*)(?:\s+(?:128|192|256))?\s+" + _Q + _V,
)
_JUNOS = (
    r"^\s*set\s.*\bsnmp\s+community\s+" + _VJ,
    r"\b(?:key|secret|simple-password|ascii-text|hexadecimal)\s+" + _VJ + r"\s*;?\s*##\s*SECRET-DATA",
    r"^\s*set\s.*\bmd5\s+\d+\s+key\s+" + _VJ,
    r"(?P<s>\"(?:[^\"\\]|\\.)*\"|\S+?)\s*;?\s*##\s*SECRET-DATA",
)
_VYOS = (
    r"\bsnmp\s+community\s+" + _V,
    r"\bmd5-key\s+" + _V,
    r"^\s*set\s.*\s(?:key|secret|plaintext-key|shared-key)\s+(?P<s>'[^']*'|\S+)\s*$",
)
_KV = (
    # key=value syntaxes (RouterOS). public-key= is not a secret.
    r"(?<![\w-])(?!public-key=)[\w.-]*(?:pass(?:word|wd|phrase)?|secret|(?:^|-)key(?:-\d)?|-key(?:-\d)?|token)="
    rf"(?P<s>{_QUOTED}|\S+)",
)

_FORTI_SECRET = re.compile(
    r"(?:^|-)(?:pass(?:wd|word|phrase|code)?\d*|secret\d*|psksecret\S*|key|keystring|key-string|pwd|token"
    r"|community|access-key|secret-key)$"
)
_FORTI_PUBLIC = re.compile(r"public-key|^(?:ssh-)?host-key-algo")
_FORTI_SET = re.compile(rf"^\s*set\s+(?P<attr>\S+)\s+(?P<s>{_QUOTED}|.+?)\s*$")
_FORTI_ENC = re.compile(r"\bENC\s+\S+")

# Column-0 statements about password *policy*, not values.
_POLICY = re.compile(
    r"^(?:no\s+)?(?:service password|password\s+(?:strength-check|encryption|policy|history|minimum-length)\b)"
)
_IOS_USER = re.compile(r"^\s*username\s.*?\s(?:password|secret)\s+" + _Q + _EOL)


def _compile(patterns: Iterable[str], value: str) -> Tuple[Pattern[str], ...]:
    return tuple(re.compile(p.replace("{v}", value)) for p in patterns)


_RULES = {
    "cisco": _compile(_COMMON + _CISCO, _V),
    "junos": _compile(_COMMON + _JUNOS, _VJ),
    "fortios": _compile(_COMMON, _V),
    "mikrotik": _compile(_COMMON + _KV, _V),
    "vyos": _compile(_COMMON + _VYOS, _V),
    "generic": _compile(_COMMON + _CISCO + _KV, _V),
}


class Redactor:
    def __init__(self, mode: str = "remove", key: Optional[bytes] = None, extra: Sequence[Pattern[str]] = ()):
        if mode not in MODES:
            raise ValueError(f"unknown redaction mode {mode!r}")
        if mode == "fingerprint" and not key:
            raise ValueError("fingerprint mode needs a key")
        self.mode = mode
        self.key = key or b""
        self.extra = tuple(extra)

    def token(self, secret: str, stable: bool = True) -> str:
        if TOKEN_RE.fullmatch(secret.strip("\"'")):
            return secret  # already redacted: redaction is idempotent
        if self.mode == "remove" or not stable:
            return "<redacted>"
        digest = hmac.new(self.key, secret.strip("\"'").encode("utf-8", "replace"), hashlib.sha256)
        return f"<redacted:{digest.hexdigest()[:8]}>"

    def redact(
        self, text: str, family: str, literals: Sequence[str] = (), ios_username: bool = False
    ) -> Tuple[str, int]:
        """Return (text without secrets, number of values replaced).

        ``literals`` are values known to be secret (the credentials used to
        log in): they are replaced wherever they appear.
        """
        if self.mode == "none":
            return text, 0
        count = 0

        def pem(m: re.Match[str]) -> str:
            nonlocal count
            count += 1
            # FortiOS encrypts exported private keys again at every "show".
            return self.token(m.group(0), family != "fortios")

        text = PEM_RE.sub(pem, text)
        rules = _RULES[family] + self.extra
        out: List[str] = []
        ctx = _Context(family)
        for line in text.split("\n"):
            ctx.feed(line)
            spans = ctx.spans(line)
            if not _POLICY.match(line):
                for rule in rules:
                    for m in rule.finditer(line):
                        spans.append((m.start("s"), m.end("s"), True))
            if ios_username:
                m = _IOS_USER.match(line)
                if m:
                    spans.append((m.start("s"), m.end("s"), True))
            spans.extend((m.start(), m.end(), True) for m in CRYPT_RE.finditer(line))
            spans.extend((m.start("s"), m.end("s"), True) for m in URL_RE.finditer(line))
            if spans:
                line, n = self._apply(line, spans)
                count += n
            out.append(line)
        text = "\n".join(out)
        for lit in sorted({x for x in literals if len(x) >= 6}, key=len, reverse=True):
            n = text.count(lit)
            if n:
                count += n
                text = text.replace(lit, self.token(lit))
        return text, count

    def _apply(self, line: str, spans: List[Tuple[int, int, bool]]) -> Tuple[str, int]:
        merged: List[Tuple[int, int, bool]] = []
        for start, end, stable in sorted(spans):
            if start == end:
                continue
            if merged and start < merged[-1][1]:
                s0, e0, st0 = merged[-1]
                merged[-1] = (s0, max(end, e0), stable and st0)
            else:
                merged.append((start, end, stable))
        count = 0
        for start, end, stable in reversed(merged):
            value = line[start:end]
            token = self.token(value, stable)
            if token != value:
                line = line[:start] + token + line[end:]
                count += 1
        return line, count


class _Context:
    """Secrets that only their position in the hierarchy reveals."""

    def __init__(self, family: str):
        self.family = family
        self.parent = ""  # last column-0 statement
        self.stack: List[str] = []  # FortiOS "config" nesting

    def feed(self, line: str) -> None:
        if self.family == "fortios":
            s = line.strip()
            if s.startswith("config "):
                self.stack.append(s[7:])
            elif s == "end" and self.stack:
                self.stack.pop()
        elif self.family == "mikrotik":
            if line.startswith("/"):
                self.parent = line
        elif line and not line[0].isspace():
            self.parent = line

    def spans(self, line: str) -> List[Tuple[int, int, bool]]:
        if self.family == "fortios":
            m = _FORTI_SET.match(line)
            if m:
                attr = m.group("attr")
                secret = _FORTI_SECRET.search(attr) and not _FORTI_PUBLIC.search(attr)
                # The community string is the *name* of the community object.
                if attr == "name" and self.stack and self.stack[-1] == "system snmp community":
                    secret = True
                if secret:
                    # ENC values are salted again at every "show": never fingerprint them.
                    return [(m.start("s"), m.end("s"), not m.group("s").startswith("ENC "))]
            return [(m.start(), m.end(), False) for m in _FORTI_ENC.finditer(line)]
        if self.family == "junos" and re.match(r"snmp\s*\{", self.parent):
            m = re.match(rf"\s+community\s+{_VJ}", line)
            return [(m.start("s"), m.end("s"), True)] if m else []
        if self.family == "mikrotik" and self.parent.startswith("/snmp community"):
            return [(m.start("s"), m.end("s"), True) for m in re.finditer(rf"\bname=(?P<s>{_QUOTED}|\S+)", line)]
        if self.family in ("cisco", "generic") and re.match(
            r"(?:aaa group server|(?:radius|tacacs)(?:-| )server)\b", self.parent
        ):
            # " key 12345" is a secret here, not a key number.
            m = re.match(r"\s+key\s+(?P<s>\d+)\s*$", line)
            return [(m.start("s"), m.end("s"), True)] if m else []
        return []
