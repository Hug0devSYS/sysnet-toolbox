"""Is the listen port really open? Answered by nftlint's exposure engine."""

from __future__ import annotations

import contextlib
from typing import List, Sequence, Tuple

from .model import CRITICAL, INFO, LIVE, UNKNOWN, WARNING, Finding, InputError, Interface, endpoint_ip

INSTALL_HINT = (
    "the firewall check needs nftlint: pip install "
    '"git+https://github.com/Hug0devSYS/sysnet-toolbox.git#subdirectory=tools/nftlint"'
)


def available() -> bool:
    with contextlib.suppress(ImportError):
        import nftlint.exposure  # noqa: F401

        return True
    return False


def load(texts: Sequence[Tuple[str, str]]):
    """Build one nftlint ruleset from (source, text) pairs."""
    try:
        from nftlint import cli, model, nftjson
    except ImportError:
        raise InputError(INSTALL_HINT) from None
    rs = model.Ruleset()
    for source, text in texts:
        try:
            rs.merge(cli.load_ruleset(text, source, "auto"))
        except (cli.InputError, nftjson.ParseError) as exc:
            raise InputError(f"{source}: {exc}") from exc
    return rs


def check(ruleset, interfaces: Sequence[Interface]) -> List[Finding]:
    from nftlint.exposure import analyse_exposure
    from nftlint.model import IPV4, IPV6
    from nftlint.ss import Listener

    out: List[Finding] = []
    lives = {i.name for i in interfaces if i.kind == LIVE}
    # The file tells which peers have a fixed endpoint, the live state does not.
    files = {i.name: i for i in interfaces if i.kind != LIVE}
    for i in interfaces:
        if not i.listen_port or (i.kind != LIVE and i.name in lives):
            continue
        # The kernel socket listens on every address, IPv4 and IPv6.
        sock = Listener("udp", None, [IPV4, IPV6], i.listen_port, "wireguard", raw_address="*")
        results = analyse_exposure(ruleset, [sock])[0].results
        out += _verdict(i, files.get(i.name, i), results, IPV6)
    return out


def _verdict(i: Interface, peers_of: Interface, results, ipv6) -> List[Finding]:
    port = f"UDP port {i.listen_port}"
    names = {r.family: "IPv6" if r.family == ipv6 else "IPv4" for r in results}
    state = {names[r.family]: r for r in results}
    # Peers without an Endpoint can only be reached if they call first. With a
    # live dump alone, endpoints are learnt and who calls is not known.
    guess = peers_of.kind == LIVE
    callers = [p for p in peers_of.peers if guess or not p.endpoint]
    need = "" if callers else "; harmless while this side starts every handshake (all peers have an Endpoint)"

    def families(*statuses: str) -> List[str]:
        return [n for n, r in state.items() if r.status in statuses]

    reachable = families("open", "unfiltered", "restricted")
    unknown = families("unknown", "conditional")
    closed = families("filtered")
    out: List[Finding] = []
    if not reachable and not unknown:
        out.append(
            i.finding(
                "listen-port-filtered",
                INFO if not callers else WARNING if guess else CRITICAL,
                f"the firewall drops new packets to {port}: peers cannot start a handshake{need}",
            )
        )
        return out
    if not reachable:
        why = "; ".join(f"{n}: {_conditions(state[n])}" for n in unknown)
        out.append(i.finding("firewall-unknown", UNKNOWN, f"{port}: no certain verdict ({why})"))
    elif closed:
        out.append(i.finding("listen-port-filtered", INFO, f"{port} is open over {reachable[0]} but not {closed[0]}"))
    for fam in families("restricted"):
        r = state[fam]
        blocked = []
        roaming = 0
        for p in peers_of.peers:
            ip = endpoint_ip(p)
            if ip is None:
                roaming += not p.endpoint
            elif (ip.version == 6) == (fam == "IPv6") and not r.accepted.contains(int(ip)):
                blocked.append(p)
        for p in blocked:
            out.append(
                i.finding(
                    "listen-port-restricted",
                    WARNING,
                    f"the firewall does not accept new packets to {port} from {p.endpoint_text}: "
                    "this peer cannot start a handshake",
                    p,
                )
            )
        if not blocked:
            out.append(
                i.finding(
                    "listen-port-restricted",
                    WARNING if roaming else INFO,
                    f"{port} accepts {fam} from {r.sources()} only"
                    + (f": {roaming} peer(s) without Endpoint must come from there" if roaming else ""),
                )
            )
    return out


def _conditions(result) -> str:
    if result.status == "unknown":
        return "no ruleset given for this family"
    rules = dict.fromkeys(x.text for x in result.maybe_rules or result.caveats)
    return "depends on " + (" / ".join(list(rules)[:2]) or "conditions nftlint cannot evaluate")
