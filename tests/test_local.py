"""Simulated Workstation/Fusion. No VMware, host desktop or real guest involved."""

from __future__ import annotations

import ssl
import subprocess
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest

from vmcontrol.errors import Fault
from vmcontrol.providers import local

UUID = "33221100-5544-7766-8899-aabbccddeeff"
VMX = """# dummy VMX
.encoding = "UTF-8"
uuid.bios = "00 11 22 33 44 55 66 77-88 99 AA BB CC DD EE FF"
isolation.Tools.copy.disable = "TRUE"
isolation.tools.dnd.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
ethernet0.present = "TRUE"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
ide0:0.present = "TRUE"
ide0:0.deviceType = "cdrom-raw"
ide0:0.startConnected = "FALSE"
"""


class VmrunFixture:
    def __init__(self, path: Path):
        self.vmx = path / "Lab One.vmx"
        self.iso = path / "test.iso"
        self.iso.touch()
        self.vmx.write_text(VMX + f'sata0:1.fileName = "{self.iso}"\n')
        vmrun = path / "vmrun"
        vmrun.touch()  # Stat for version cache only. Never executed.
        self.target = {
            "provider": "workstation",
            "instance": "lab",
            "uuid": UUID,
            "vmx": str(self.vmx),
            "vmrun": str(vmrun),
            "headless_verified": True,
            "isolation_verified": True,
            "approved_nics": ["ethernet0"],
            "isos": {"media": str(self.iso)},
        }
        self.running, self.ready = True, True
        self.snapshots = ["baseline"]
        self.writes = []

    def __call__(self, executable, args, mutating=False):
        assert executable == self.target["vmrun"]
        if not args:
            return """vmrun version 1.17.0.25993741
start [gui|nogui]
stop [hard|soft]
reset [hard|soft]
suspend [hard|soft]
list
checkToolsState
listSnapshots
snapshot
revertToSnapshot
deleteSnapshot
connectNamedDevice
disconnectNamedDevice"""
        assert args[:2] == ["-T", "fusion" if self.target["provider"] == "fusion" else "ws"]
        if args[2] == "list":
            return f"Total running VMs: 1\n{self.vmx}" if self.running else "Total running VMs: 0"
        assert args[3] == str(self.vmx)
        if args[2] == "checkToolsState":
            return "running" if self.ready else "notRunning"
        if args[2] == "listSnapshots":
            return "\n".join([f"Total snapshots: {len(self.snapshots)}"] + self.snapshots)
        assert mutating
        self.writes.append(args)
        if args[2] == "start":
            self.running = True
        if args[2] == "stop":
            self.running = False
        if args[2] == "suspend":
            self.running = False
            self.vmx.write_text(VMX + 'checkpoint.vmState = "test.vmss"\n')
        if args[2] == "snapshot":
            self.snapshots.append(args[-1])
        if args[2] == "deleteSnapshot":
            self.snapshots.remove(args[-1])
        if args[2] == "revertToSnapshot":
            self.vmx.with_suffix(".vmsd").write_text(
                'snapshot.current = "4"\nsnapshot0.uid = "4"\nsnapshot0.displayName = "baseline"\n'
            )
        return ""

    def call(self, tool, check=lambda: None, **kwargs):
        return local.Local(self.target).perform(tool, kwargs, check, lambda n: None)


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    fixture = VmrunFixture(tmp_path)
    monkeypatch.setattr(local, "_run", fixture)
    return fixture


def test_vmx_enrollment(lab):
    assert local.bios_uuid(local.read_vmx(lab.vmx)) == UUID
    status = local.Local(lab.target).status()
    assert status["isolation"] and status["guest_ready"]
    assert status["version"] == "1.17.0.25993741"
    assert str(lab.vmx) not in str(status)
    lab.vmx.write_text(VMX.replace('dnd.disable = "TRUE"', 'dnd.disable = "FALSE"'))
    after = local.Local(lab.target).status()
    assert not after["isolation"]
    assert after["generation"] != status["generation"]
    assert "dnd.disable" in after["blockers"][0]
    lab.vmx.write_text(VMX.replace("00 11", "00 22"))
    with pytest.raises(Fault, match="UUID"):
        lab.call("device_list")


@pytest.mark.parametrize(
    "line",
    [
        'sharedFolder0.enabled = "true"',
        'sharedFolder0.present = "TRUE"',
        'sharedFolder.maxNum = "1"',
        'isolation.tools.hgfsServerSet.disable = "FALSE"',
        'isolation.tools.unity.disable = "FALSE"',
        'unity.enable = "TRUE"',
        'usb.autoConnect.device0 = "vid:123"',
        'usb.generic.allowHid = "TRUE"',
        'usb.generic.allowCCID = "TRUE"',
        'usb_ccid.present = "TRUE"',
        'usb.vbluetooth.startConnected = "TRUE"',
        'usb_xhci.present = "TRUE"',
        'isolation.tools.setGUIOptions.enable = "TRUE"',
        'serial0.fileType = "device"',
        'pciPassthru0.present = "TRUE"',
        'RemoteDisplay.vnc.enabled = "TRUE"',
    ],
)
def test_coupling_blocks_input(lab, line):
    lab.vmx.write_text(VMX + line)
    assert not local.Local(lab.target).status()["isolation"]


def test_fail_closed_ambiguous_vmx(lab):
    lab.vmx.write_text(VMX + 'isolation.tools.copy.disable = "false"')
    with pytest.raises(Fault, match="ambiguous"):
        local.Local(lab.target).status()


def test_encrypted_and_unattested(lab):
    lab.target["headless_verified"] = False
    with pytest.raises(Fault) as info:
        lab.call("vm_power", action="shutdown")
    assert info.value.code == "HOST_INTERFERENCE_RISK"
    lab.target["headless_verified"] = True
    lab.vmx.write_text(VMX + 'encryption.encryptedKey = "redacted"')
    status = local.Local(lab.target).status()
    assert not status["guest_ready"]
    assert "vm_power" not in status["capabilities"]
    assert "redacted" not in str(status)
    assert not lab.writes


@pytest.mark.parametrize("kind", ["workstation", "fusion"])
def test_power_lifecycle(lab, kind):
    lab.target.update(provider=kind)
    for action, command, argument in [
        ("shutdown", "stop", "soft"),
        ("start", "start", "nogui"),
        ("suspend", "suspend", "soft"),
        ("resume", "start", "nogui"),
        ("restart", "reset", "soft"),
        ("force_reset", "reset", "hard"),
    ]:
        result = lab.call("vm_power", action=action)
        assert result["verified"] == (command != "reset")
        assert lab.writes[-1][2:] == [command, str(lab.vmx), argument]


def test_no_soft_fallback_and_recheck(lab):
    lab.ready = False
    with pytest.raises(Fault, match="soft"):
        lab.call("vm_power", action="shutdown")
    check = Mock(side_effect=[None, Fault("LEASE_BUSY", "Ownership changed")])
    with pytest.raises(Fault, match="Ownership"):
        lab.call("vm_power", action="force_off", check=check)
    assert not lab.writes
    check = Mock(side_effect=[None, None, Fault("PAUSED", "stop")])
    with pytest.raises(Fault) as info:
        lab.call("vm_power", action="force_off", check=check)
    assert info.value.code == "OUTCOME_UNKNOWN"
    assert len(lab.writes) == 1


def test_snapshot_identity(lab):
    assert lab.call("snapshot_create", name="next")["verified"]
    assert lab.call("snapshot_restore", name="baseline")["verified"]
    deleted = lab.call("snapshot_delete", name="next")
    assert deleted["snapshots"] == [{"name": "baseline", "current": True, "ambiguous": False}]
    assert lab.call("snapshot_list")["snapshots"] == [
        {"name": "baseline", "current": True, "ambiguous": False}
    ]
    lab.snapshots.append("BASELINE")
    listed = lab.call("snapshot_list")["snapshots"]
    assert all(row["ambiguous"] for row in listed)
    with pytest.raises(Fault, match="unique"):
        lab.call("snapshot_delete", name="baseline")
    with pytest.raises(Fault, match="plain"):
        lab.call("snapshot_create", name="../bad")
    assert len(lab.writes) == 3


def test_devices(lab):
    assert len(lab.call("device_list")["devices"]) == 3
    assert lab.call("device_disconnect", device_id="ethernet0")["dispatched"]
    assert not lab.call("iso_mount", device_id="sata0_1", iso_id="media")["verified"]
    with pytest.raises(Fault):
        lab.call("iso_mount", device_id="sata0_1", iso_id="arbitrary")
    for device_id in ("ide0_0", "usb0", "sata0_1", "../somewhere"):
        with pytest.raises(Fault, match="Only virtual"):
            lab.call("device_connect", device_id=device_id)
    assert len(lab.writes) == 2
    assert lab.writes[-1][-1] == "sata0:1"
    lab.target["approved_nics"] = []
    with pytest.raises(Fault, match="allowlist"):
        lab.call("device_disconnect", device_id="ethernet0")


def test_rest_identity_and_tls(lab, monkeypatch):
    config = {
        "url": "https://127.0.0.1:23456",
        "ca": str(lab.vmx.parent / "ca.pem"),
        "user": "operator",
        "password_env": "TEST_REST_SECRET",
    }
    monkeypatch.setenv("TEST_REST_SECRET", "synthetic")
    client = httpx.Client
    context = ssl.create_default_context()
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", lambda self, cafile: None)
    inventory = [{"id": "VM1", "path": str(lab.vmx)}]

    def request(req):
        if req.url.path == "/api/vms":
            return httpx.Response(200, json=inventory)
        assert req.url.path == "/api/vms/VM1/power"
        return httpx.Response(200, json={"power_state": "poweredOn"})

    def factory(**kwargs):
        assert kwargs["verify"].check_hostname and kwargs["verify"].verify_mode == context.verify_mode
        assert kwargs["trust_env"] is kwargs["follow_redirects"] is False
        return client(transport=httpx.MockTransport(request), **kwargs)

    monkeypatch.setattr(local.httpx, "Client", factory)
    assert local._rest_state(config, lab.vmx) == "running"
    inventory.append({"id": "VM2", "path": str(lab.vmx)})
    with pytest.raises(Fault, match="unique"):
        local._rest_state(config, lab.vmx)
    for url in ("http://127.0.0.1:80", "https://example.com:443", "https://127.0.0.1:80/wrong"):
        with pytest.raises(Fault):
            local._rest_state(dict(config, url=url), lab.vmx)


def test_subprocess_boundary(monkeypatch):
    monkeypatch.setenv("DISPLAY", "forbidden")
    monkeypatch.setenv("FAKE_SECRET", "forbidden")
    run = Mock(side_effect=subprocess.TimeoutExpired("vmrun", 5))
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(Fault) as info:
        local._run("/configured/vmrun", ["-T", "ws", "start", "/lab/test.vmx", "nogui"], True)
    assert info.value.code == "OUTCOME_UNKNOWN"
    args, kwargs = run.call_args
    assert args[0][0] == "/configured/vmrun"
    assert kwargs["shell"] is False and kwargs["stdin"] == subprocess.DEVNULL
    assert "forbidden" not in kwargs["env"].values()
    assert run.call_count == 1


def test_status_crosscheck_and_missing_cli(lab, monkeypatch):
    rest = Mock(return_value="stopped")
    monkeypatch.setattr(local, "_rest_state", rest)
    lab.target["rest"] = {"user": "dummy"}
    status = local.Local(lab.target).status()
    assert status["state"] == "unknown"
    assert "vm_power" not in status["capabilities"]
    rest.side_effect = Fault("UNSUPPORTED_CAPABILITY", "Missing TLS trust.")
    status = local.Local(lab.target).status()
    assert status["state"] == "unknown"
    assert "Missing TLS trust." in status["blockers"]
    rest.side_effect = None
    lab.target["vmrun"] = str(lab.vmx.parent / "missing" / "vmrun")
    status = local.Local(lab.target).status()
    assert status["state"] == "stopped"
    assert status["capabilities"] == ["device_list"]


def test_revalidate_before_start(lab):
    lab.running = False
    lab.target["isolation_verified"] = False
    with pytest.raises(Fault, match="isolation"):
        lab.call("vm_power", action="start")
    lab.target["isolation_verified"] = True
    lab.vmx.write_text(VMX.replace('startConnected = "FALSE"', 'startConnected = "TRUE"'))
    with pytest.raises(Fault, match="isolation"):
        lab.call("vm_power", action="start")
    lab.vmx.write_text(VMX)

    def replace_before_dispatch(progress):
        lab.vmx.write_text(VMX + 'extra = "changed"')

    with pytest.raises(Fault, match="changed"):
        local.Local(lab.target).perform(
            "vm_power", {"action": "start"}, lambda: None, replace_before_dispatch
        )
    assert not lab.writes


def test_no_aliases_or_relative_executable(lab):
    with pytest.raises(Fault):
        local.Local({**lab.target, "vmrun": "vmrun"})
    with pytest.raises(Fault):
        local.Local({**lab.target, "vmrun": str(lab.vmx.parent / "another-command")})
    with pytest.raises(Fault):
        local.read_vmx("relative.vmx")
    with pytest.raises(Fault):
        local.read_vmx(lab.iso)


def test_lost_snapshot_confirmation(lab, monkeypatch):
    monkeypatch.setattr(local.Local, "_current_snapshot", lambda self, name: False)
    with pytest.raises(Fault) as info:
        lab.call("snapshot_restore", name="baseline")
    assert info.value.code == "OUTCOME_UNKNOWN"
    assert len(lab.writes) == 1


def test_iso_eject_requires_allowlisted_iso(lab):
    assert lab.call("iso_eject", device_id="sata0_1")["dispatched"]
    unapproved = lab.vmx.parent / "other.iso"
    unapproved.touch()
    lab.vmx.write_text(VMX + f'sata0:1.fileName = "{unapproved}"\n')
    with pytest.raises(Fault) as info:
        lab.call("iso_eject", device_id="sata0_1")
    assert info.value.code == "HOST_INTERFERENCE_RISK"


def test_vmrun_symlink_path_matching_and_permissions(lab, tmp_path, monkeypatch):
    alias = tmp_path / "linked.vmx"
    alias.symlink_to(lab.vmx)

    def listed(executable, args, mutating=False):
        if args and args[2] == "list":
            return f"Total running VMs: 1\n{alias}"
        return lab(executable, args, mutating)

    monkeypatch.setattr(local, "_run", listed)
    status = local.Local(lab.target).status()
    assert status["state"] == "running" and "start" in status["power_actions"]
    Path(lab.target["vmrun"]).chmod(0o777)
    bad = local.Local(lab.target).status()
    assert bad["state"] == "unknown" and any("writable" in b for b in bad["blockers"])


def test_rest_password_ref_and_tls_min_version(lab, tmp_path, monkeypatch):
    secret_file = tmp_path / "rest.secret"
    secret_file.write_text("rest-file-secret\n")
    secret_file.chmod(0o600)
    config = {
        "url": "https://127.0.0.1:23456",
        "ca": str(lab.vmx.parent / "ca.pem"),
        "user": "operator",
        "password_ref": f"file:{secret_file}",
    }
    client = httpx.Client
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", lambda self, cafile: None)

    def request(req):
        if req.url.path == "/api/vms":
            return httpx.Response(200, json=[{"id": "VM1", "path": str(lab.vmx)}])
        return httpx.Response(200, json={"power_state": "poweredOn"})

    def factory(**kwargs):
        assert kwargs["verify"].minimum_version == ssl.TLSVersion.TLSv1_2
        assert kwargs["auth"] == ("operator", "rest-file-secret")
        return client(transport=httpx.MockTransport(request), **kwargs)

    monkeypatch.setattr(local.httpx, "Client", factory)
    assert local._rest_state(config, lab.vmx) == "running"


def test_bios_uuid_order_and_power_poll_transient_vmx_retry(lab, monkeypatch):
    assert local.bios_uuid(local.read_vmx(lab.vmx), order="direct") == (
        "00112233-4455-6677-8899-aabbccddeeff"
    )
    monkeypatch.setattr(local.time, "sleep", lambda _: None)
    original_status = local.Local.status
    calls = {"n": 0}

    def flaky_status(self):
        calls["n"] += 1
        if calls["n"] == 2:
            raise Fault("VM_NOT_ALLOWED", "Transient VMX rewrite")
        return original_status(self)

    monkeypatch.setattr(local.Local, "status", flaky_status)
    result = lab.call("vm_power", action="shutdown")
    assert result["verified"] and result["state"] == "stopped" and calls["n"] >= 3
