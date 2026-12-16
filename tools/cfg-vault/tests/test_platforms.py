import pytest

from cfg_vault.platforms import PLATFORMS, CaptureError, check_complete, clean_terminal, normalize

from .conftest import IOS


def norm(text, platform="cisco_ios", ignore=()):
    return normalize(text, PLATFORMS[platform], ignore)


def test_volatile_lines_do_not_make_a_difference():
    later = IOS.replace("4242", "4243").replace("10:11:12 UTC Tue Dec 15 2026 by alice", "11:00:00 UTC by bob")
    a, change_a = norm(IOS)
    b, change_b = norm(later)
    assert a == b
    assert "alice" in change_a and "bob" in change_b
    assert a.startswith("!\n") and a.endswith("\nend\n")


@pytest.mark.parametrize(
    "platform, volatile",
    [
        ("cisco_nxos", "!Time: Tue Dec 15 10:11:12 2026"),
        ("cisco_nxos", "!Running configuration last done at: Tue Dec 15 10:11:12 2026"),
        ("cisco_xr", "Tue Dec 15 10:11:12.123 UTC"),
        ("cisco_xr", "!! Last configuration change at Tue Dec 15 10:11:12 2026 by alice"),
        ("cisco_asa", ": Written by admin at 10:11:12.123 UTC Tue Dec 15 2026"),
        ("cisco_asa", "Cryptochecksum:0123456789abcdef0123456789abcdef"),
        ("juniper_junos", "## Last commit: 2026-12-15 10:11:12 UTC by alice"),
        ("fortinet", "#conf_file_ver=1234567890"),
        ("mikrotik_routeros", "# 2026-12-15 10:11:12 by RouterOS 7.16"),
    ],
)
def test_volatile_per_platform(platform, volatile):
    assert norm(f"{volatile}\nhostname x\n", platform)[0] == "hostname x\n"


def test_fortios_header_drops_the_account_only():
    text, _ = norm("#config-version=FGT60F-7.4.1:opmode=0:vdom=0:user=backup\nend", "fortinet")
    assert text == "#config-version=FGT60F-7.4.1:opmode=0:vdom=0\nend\n"


def test_terminal_artefacts():
    assert clean_terminal("a\r\nb\r\n") == "a\nb\n"
    assert clean_terminal("\x1b[24;1Hhostname x\x1b[K") == "hostname x"
    assert clean_terminal("--More-- \r         \r set x 1") == " set x 1"
    assert clean_terminal(" --More-- \x08\x08\x08\x08         \x08\x08\x08\x08 ip address") == " ip address"
    assert clean_terminal("description --More-- inside") == "description --More-- inside"


@pytest.mark.parametrize(
    "platform, text, message",
    [
        ("cisco_ios", "", "empty"),
        ("cisco_ios", "         ^\n% Invalid input detected at '^' marker.", "refused"),
        ("cisco_ios", "Command authorization failed.", "refused"),
        ("juniper_junos", "error: permission denied: configuration", "refused"),
        ("fortinet", "Unknown action 0\nCommand fail. Return code -1", "refused"),
        ("cisco_ios", "hostname x\nend", "only 2 line"),
        ("cisco_ios", IOS.replace("\nend\n", "\n"), "truncated"),
        ("juniper_junos", "system {\n host-name x;\n services {\n  ssh;\n  }\n a;", "truncated"),
    ],
)
def test_incomplete_captures_are_refused(platform, text, message):
    with pytest.raises(CaptureError, match=message):
        check_complete(norm(text, platform)[0], PLATFORMS[platform], 5)


def test_complete_captures():
    check_complete(norm(IOS)[0], PLATFORMS["cisco_ios"], 5)
    junos = "system {\n host-name x;\n services {\n  ssh; ## a comment\n }\n}\n"
    check_complete(norm(junos, "juniper_junos")[0], PLATFORMS["juniper_junos"], 5)
