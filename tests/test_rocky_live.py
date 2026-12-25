"""One real Workstation target, read-only. Does not launch guests or open a console."""

import asyncio
import json
import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from mcp import Client

from vmcontrol.config import Settings, enroll
from vmcontrol.engine import Engine
from vmcontrol.providers.local import bios_uuid, isolation_blockers, read_vmx
from vmcontrol.server import make_server

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not os.environ.get("VMCONTROL_ROCKY_VMX"),
        reason="Provide one authorized existing Rocky VMX for read-only Workstation checks.",
    ),
]


def test_rocky_workstation_read_only():
    vmx = Path(os.environ["VMCONTROL_ROCKY_VMX"])
    config = read_vmx(vmx)
    if config.get("guestos") != "rockylinux-64":
        pytest.fail("Only a Rocky Linux 64-bit configuration is eligible.", pytrace=False)
    vm_id = "probe-" + secrets.token_hex(8)
    with TemporaryDirectory() as tmp:
        home = Path(tmp)
        enroll(home, "rocky-probe")
        path = home / "policy.json"
        policy = json.loads(path.read_text())
        policy["clients"]["rocky-probe"]["grants"] = {vm_id: "observe"}
        policy["targets"][vm_id] = {
            "provider": "workstation",
            "instance": "local",
            "label": "Rocky Linux",
            "uuid": bios_uuid(config),
            "vmrun": "/usr/bin/vmrun",
            "vmx": str(vmx),
            "backend": "none",
        }
        path.write_text(json.dumps(policy))
        engine = Engine(Settings("rocky-probe", True, home))

        async def run():
            async with Client(make_server(engine), read_timeout_seconds=25) as client:
                tools = {t.name: t for t in (await client.list_tools()).tools}

                async def read(tool, **params):
                    assert tools[tool].annotations.read_only_hint
                    reply = await client.call_tool(tool, params)
                    data = reply.structured_content
                    if reply.is_error or not data or data.get("environment") != "live":
                        pytest.fail(f"{tool} did not return live evidence.", pytrace=False)
                    return data

                assert (await read("server_health"))["mode"] == "live"
                rows = (await read("vm_list"))["vms"]
                assert [(r["vm_id"], r["permission"]) for r in rows] == [(vm_id, "observe")]
                status = await read("vm_status", vm_id=vm_id)
                assert status["state"] in {"stopped", "suspended", "running"}
                assert status["isolation"] == (not isolation_blockers(config))
                report = await read("vm_capabilities", vm_id=vm_id)
                caps = report["capabilities"]
                assert caps["management"]["available"]
                assert caps["management"]["evidence"] == "detected"
                for name in ("pointer", "keyboard", "screenshots", "pre_login"):
                    assert not caps[name]["available"]
                devices = (await read("device_list", vm_id=vm_id))["devices"]
                assert (await read("guest_health", vm_id=vm_id))["state"] == status["state"]
                print(
                    "Real Rocky Workstation via MCP",
                    "power",
                    status["state"],
                    "Tools",
                    status["guest_ready"],
                    "isolation flags",
                    status["isolation"],
                    "virtual devices reported",
                    len(devices),
                    "desktop disabled for this probe",
                )

        try:
            asyncio.run(run())
        finally:
            engine.shutdown()
