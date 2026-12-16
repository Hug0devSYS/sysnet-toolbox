import subprocess
import textwrap

import pytest

from cfg_vault.cli import main

IOS = """\
Building configuration...

Current configuration : 4242 bytes
!
! Last configuration change at 10:11:12 UTC Tue Dec 15 2026 by alice
!
version 17.9
hostname core1
!
enable secret 9 $9$SECRETSALT$SECRETHASH
!
interface GigabitEthernet1
 description uplink
 ip address 10.0.0.1 255.255.255.0
!
snmp-server community SECRETcomm RO
!
line vty 0 4
 transport input ssh
!
end
"""


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch, tmp_path):
    """The developer's git configuration must not influence the tests (and conversely)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("CFG_VAULT_CONFIG", raising=False)


@pytest.fixture
def lab(tmp_path):
    """A vault with two 'file' devices, and helpers to drive it through the CLI."""

    class Lab:
        root = tmp_path
        vault = tmp_path / "vault"
        config = tmp_path / "cfg-vault.toml"

        def source(self, name, text):
            (tmp_path / f"{name}.txt").write_text(text)

        def configure(self, text):
            self.config.write_text(textwrap.dedent(text))

        def run(self, *args):
            return main([args[0], "-c", str(self.config), *args[1:]])

        def git(self, *args):
            cmd = ["git", "-C", str(self.vault), *args]
            return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

        def commits(self):
            return int(self.git("rev-list", "--count", "HEAD"))

    lab = Lab()
    lab.configure(
        """
        [vault]
        path = "vault"
        [defaults]
        transport = "file"
        platform = "cisco_ios"
        [[devices]]
        name = "core1"
        group = "core"
        source = "core1.txt"
        [[devices]]
        name = "sw1"
        source = "sw1.txt"
        """
    )
    lab.source("core1", IOS)
    lab.source("sw1", IOS.replace("core1", "sw1"))
    return lab
