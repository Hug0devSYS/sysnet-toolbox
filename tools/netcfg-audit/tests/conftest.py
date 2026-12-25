import os

import pytest

from netcfg_audit.devices import load_device
from netcfg_audit.engine import Device, audit
from netcfg_audit.rules import load_policy

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture(name: str) -> str:
    return os.path.join(FIXTURES, name)


@pytest.fixture
def run(tmp_path):
    """Audit configuration text against policy text; return the device."""

    def _run(config: str, policy: str, vendor: str = "auto", **kw) -> Device:
        path = tmp_path / "device.cfg"
        path.write_text(config)
        device = load_device(str(path), str(path), vendor)
        assert not device.error, device.error
        audit([device], load_policy([("test.yaml", policy)], kw.pop("cli_vars", None)), **kw)
        return device

    return _run


def by_rule(device: Device):
    return {r.rule.id: r for r in device.results}
