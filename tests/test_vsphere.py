"""No sockets or live inventory. SDK structures plus a fake management endpoint."""

from contextlib import contextmanager
from types import SimpleNamespace as NS
from unittest.mock import Mock, call

import pytest

from vmcontrol.errors import Fault
from vmcontrol.providers import vsphere as vs

sdk = pytest.importorskip("pyVmomi")
vim = sdk.vim
VM_UUID = "00112233-4455-6677-8899-aabbccddeeff"
TARGET = {
    "provider": "vcenter",
    "uuid": VM_UUID,
    "instance": "lab",
    "host": "test.invalid",
    "user_env": "TEST_USER",
    "password_env": "TEST_PASSWORD",
    "isos": {"rescue": "[lab-store] private/rescue.iso"},
    "approved_nics": ["nic-4000"],
    "isolation_verified": True,
}


def task(state="success"):
    return NS(info=NS(state=state, progress=50), _GetMoId=lambda: "task-9")


@pytest.fixture
def endpoint(monkeypatch):
    cfg = NS(
        uuid=VM_UUID,
        instanceUuid=None,
        template=False,
        hardware=NS(device=[]),
        changeVersion="100",
        extraConfig=[NS(key=k, value="true") for k in vs._ISOLATION],
    )
    vm = NS(
        config=cfg,
        runtime=NS(powerState="poweredOff", bootTime=None, question=None, connectionState="connected"),
        guest=NS(toolsRunningStatus="guestToolsRunning", guestOperationsReady=True),
        _GetMoId=lambda: "vm-4",
        snapshot=None,
    )
    about = NS(
        version="7.0",
        build="123",
        apiVersion="7.0",
        osType="test-arch",
        apiType="VirtualCenter",
        instanceUuid=VM_UUID,
    )
    rights = set.union(*vs._RIGHTS.values())
    target = vs.VSphere(dict(TARGET))

    @contextmanager
    def connect(t):
        yield vim, about, vm, cfg, rights

    monkeypatch.setattr(vs, "_connect", connect)
    return target, vm, rights


@pytest.mark.parametrize("kind,api", [("esxi", "HostAgent"), ("vcenter", "VirtualCenter")])
def test_per_call_tls_and_distinct_endpoint_identity(monkeypatch, kind, api):
    monkeypatch.setenv("TEST_USER", "diagnostics")
    monkeypatch.setenv("TEST_PASSWORD", "confidential")
    stub = Mock()
    manager = Mock()
    auth = Mock()
    auth.HasPrivilegeOnEntity.side_effect = lambda v, s, rights: [False for _ in rights]
    search = Mock()
    vm = NS(config=NS(uuid=VM_UUID, template=False))
    search.FindAllByUuid.return_value = [vm]
    content = NS(
        about=NS(apiType=api), sessionManager=manager, authorizationManager=auth, searchIndex=search
    )
    monkeypatch.setattr(sdk, "SoapStubAdapter", stub)
    monkeypatch.setattr(vim, "ServiceInstance", lambda *a: NS(RetrieveContent=lambda: content))
    with vs._connect({**TARGET, "provider": kind}) as (_, _, found, _cfg, rights):
        assert found is vm and not rights
    search.FindAllByUuid.assert_called_once_with(uuid=VM_UUID, vmSearch=True, instanceUuid=False)
    assert stub.call_args.kwargs["sslContext"].check_hostname
    assert stub.call_args.kwargs["port"] == 443
    manager.Logout.assert_called_once()
    stub.return_value.DropConnections.assert_called_once()
    content.about.apiType = "Other"
    with pytest.raises(Fault, match="endpoint type"), vs._connect({**TARGET, "provider": kind}):
        pytest.fail("untrusted endpoint")
    assert manager.Logout.call_count == manager.Login.call_count == 1


def test_reject_ambiguous_clones_and_uuid_byte_swap():
    assert vs._identity({**TARGET, "uuid_order": "smbios_le"}) == "33221100-5544-7766-8899-aabbccddeeff"
    content = NS(about=NS(apiType="VirtualCenter"), searchIndex=Mock())
    content.searchIndex.FindAllByUuid.return_value = [object(), object()]
    with pytest.raises(Fault, match="ambiguous"):
        vs._bind(content, TARGET)
    content.searchIndex.FindAllByUuid.return_value = [
        NS(config=NS(uuid=VM_UUID, instanceUuid="50287722-eeab-4e15-90d8-6a1e568c5c64", template=False))
    ]
    with pytest.raises(Fault, match="identity changed"):
        vs._bind(content, {**TARGET, "vm_instance_uuid": VM_UUID})


def test_isolation_and_rights_fail_closed(endpoint):
    target, vm, rights = endpoint
    status = target.status()
    assert status["isolation"] and not status["guest_ready"]
    assert status["version"] == "7.0 build 123"
    vm.config.extraConfig.append(NS(key="isolation.tools.copy.disable", value="FALSE"))
    rights.clear()
    status = target.status()
    assert not status["isolation"] and "copy.disable" in status["blockers"][0]
    assert set(status["capabilities"]) == {"snapshot_list", "device_list"}
    with pytest.raises(Fault, match="privilege"):
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())


def test_stop_before_and_after_submission(endpoint):
    target, vm, _ = endpoint
    progress = Mock()
    vm.PowerOnVM_Task = Mock(return_value=task("running"))
    stop = Fault("STOPPED", "operator pause")
    with pytest.raises(Fault, match="pause"):
        target.perform("vm_power", {"action": "start"}, Mock(side_effect=[None, stop]), progress)
    vm.PowerOnVM_Task.assert_not_called()
    with pytest.raises(Fault) as err:
        target.perform("vm_power", {"action": "start"}, Mock(side_effect=[None, None, stop]), progress)
    assert err.value.code == "OUTCOME_UNKNOWN" and not err.value.retry
    vm.PowerOnVM_Task.assert_called_once()


def test_timeout_or_lost_reply_is_not_replayed(monkeypatch):
    operation = Mock(side_effect=OSError("sensitive VM name"))
    with pytest.raises(Fault) as err:
        vs._submitted(operation, lambda: True, Mock(), Mock())
    assert err.value.code == "OUTCOME_UNKNOWN" and "sensitive" not in err.value.message
    operation.assert_called_once()
    monkeypatch.setattr(vs.time, "monotonic", Mock(side_effect=[0, 1000]))
    with pytest.raises(Fault, match="task-9"):
        vs._submitted(task, lambda: True, Mock(), Mock())


def test_power_and_graceful_restart_verification(endpoint, monkeypatch):
    target, vm, _ = endpoint
    monkeypatch.setattr(vs.time, "sleep", lambda _: None)
    progress = Mock()

    def start():
        vm.runtime.powerState = "poweredOn"
        return task()

    vm.PowerOnVM_Task = start
    assert target.perform("vm_power", {"action": "start"}, Mock(), progress)["state"] == "running"
    assert target.status()["guest_ready"]
    vm.RebootGuest = Mock(return_value=None)
    monkeypatch.setattr(vs, "_ready", Mock(side_effect=[True, True, False, True]))
    finished = target.perform("vm_power", {"action": "restart"}, Mock(), progress)
    assert finished["verified"] and finished["task_id"].startswith("request-")
    assert progress.call_args_list == [call(100), call(100)]
    vm.RebootGuest.assert_called_once()


def test_snapshot_lifecycle_and_ambiguous_name(endpoint):
    target, vm, _ = endpoint
    ref = Mock()
    node = NS(name="baseline", snapshot=ref, childSnapshotList=[])

    def create(name, memory):
        assert name == "baseline" and not memory
        vm.snapshot = NS(rootSnapshotList=[node], currentSnapshot=ref)
        return task()

    vm.CreateSnapshotEx_Task = create
    args = {"name": "baseline"}
    assert target.perform("snapshot_create", args, Mock(), Mock())["verified"]
    assert target.perform("snapshot_list", {}, Mock(), Mock())["snapshots"][0]["current"]
    vm.snapshot.rootSnapshotList.append(node)
    with pytest.raises(Fault, match="ambiguous"):
        target.perform("snapshot_restore", args, Mock(), Mock())
    vm.snapshot.rootSnapshotList.pop()
    ref.RevertToSnapshot_Task.return_value = task()
    assert target.perform("snapshot_restore", args, Mock(), Mock())["verified"]
    ref.RevertToSnapshot_Task.assert_called_once_with(suppressPowerOn=True)

    def delete(removeChildren):
        assert not removeChildren
        vm.snapshot = None
        return task()

    ref.RemoveSnapshot_Task.side_effect = delete
    assert target.perform("snapshot_delete", args, Mock(), Mock())["verified"]


def test_virtual_devices_and_datastore_allowlist(endpoint):
    target, vm, _ = endpoint
    vm.runtime.powerState = "poweredOn"
    dev = vim.vm.device
    vm.config.hardware.device = [
        dev.VirtualCdrom(key=3000, connectable=dev.VirtualDevice.ConnectInfo(connected=False)),
        dev.VirtualVmxnet3(key=4000, connectable=dev.VirtualDevice.ConnectInfo(connected=True)),
        dev.VirtualUSB(key=5700),
    ]
    orig_cd = vm.config.hardware.device[0]

    def apply_reconfig(spec):
        # Verify in-place mutation of live cfg.hardware.device did NOT happen prior to dispatch.
        for change in spec.deviceChange:
            edited = change.device
            for i, existing in enumerate(vm.config.hardware.device):
                if existing.key == edited.key:
                    assert existing is not edited
                    vm.config.hardware.device[i] = edited
        return task()

    vm.ReconfigVM_Task = Mock(side_effect=apply_reconfig)
    items = target.perform("device_list", {}, Mock(), Mock())["devices"]
    assert [i["device_id"] for i in items] == ["cd-3000", "nic-4000"]
    assert [i["kind"] for i in items] == ["iso", "nic"]
    with pytest.raises(Fault, match="virtual"):
        target.perform("device_connect", {"device_id": "usb-5700"}, Mock(), Mock())
    with pytest.raises(Fault) as err:
        target.perform("device_connect", {"device_id": "cd-3000"}, Mock(), Mock())
    assert err.value.code == "VM_NOT_ALLOWED"
    with pytest.raises(Fault) as err:
        target.perform("device_disconnect", {"device_id": "cd-3000"}, Mock(), Mock())
    assert err.value.code == "VM_NOT_ALLOWED"
    with pytest.raises(Fault, match="approved"):
        target.perform("iso_mount", {"device_id": "cd-3000", "iso_id": "../x"}, Mock(), Mock())
    vm.ReconfigVM_Task.assert_not_called()
    result = target.perform("iso_mount", {"device_id": "cd-3000", "iso_id": "rescue"}, Mock(), Mock())
    assert result["connected"] and not orig_cd.connectable.connected
    spec = vm.ReconfigVM_Task.call_args.kwargs["spec"]
    assert spec.changeVersion == "100"
    assert spec.deviceChange[0].device.backing.fileName == TARGET["isos"]["rescue"]
    result = target.perform("iso_eject", {"device_id": "cd-3000"}, Mock(), Mock())
    assert not result["connected"]
    result = target.perform("device_disconnect", {"device_id": "nic-4000"}, Mock(), Mock())
    assert not result["connected"]


def test_revalidate_generation_and_refuse_passthrough(endpoint):
    target, vm, _ = endpoint
    status = target.status()
    vm.config.changeVersion = "updated"
    vm.PowerOnVM_Task = Mock()
    with pytest.raises(Fault, match="state changed"):
        target.perform(
            "vm_power", {"action": "start", "_generation": status["generation"]}, Mock(), Mock()
        )
    vm.config.hardware.device = [vim.vm.device.VirtualUSB(key=5700)]
    assert "start" not in target.status()["power_actions"]
    with pytest.raises(Fault, match="passthrough"):
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())
    vm.PowerOnVM_Task.assert_not_called()


def test_job_progress_and_failure(monkeypatch):
    from unittest.mock import PropertyMock

    monkeypatch.setattr(vs.time, "sleep", lambda _: None)
    remote = Mock()
    remote._GetMoId.return_value = "task-10"
    type(remote).info = PropertyMock(side_effect=[NS(state="running", progress=25), NS(state="success")])
    progress = Mock()
    assert vs._submitted(lambda: remote, lambda: True, Mock(), progress)["verified"]
    assert progress.call_args_list == [call(25), call(100)]
    with pytest.raises(Fault, match="failed"):
        vs._submitted(lambda: task("error"), lambda: False, Mock(), progress)


def test_refuse_mutation_on_unknown_credential_or_endpoint(monkeypatch):
    monkeypatch.delenv("TEST_USER", raising=False)
    stub = Mock()
    monkeypatch.setattr(sdk, "SoapStubAdapter", stub)
    with pytest.raises(Fault, match="credentials"), vs._connect(TARGET):
        pytest.fail()
    with pytest.raises(Fault, match="positive"), vs._connect({**TARGET, "port": -443}):
        pytest.fail()
    stub.assert_not_called()


def test_real_sdk_method_names_and_types_without_network():
    # Bind through pyVmomi's descriptors and intercept before the wire.
    stub = sdk.SoapStubAdapter(version="vim.version.v7_0")
    stub.InvokeMethod = Mock(return_value=[])
    vm = vim.VirtualMachine("vm-test", stub)
    vm.CreateSnapshotEx_Task(name="baseline", memory=False)
    assert stub.InvokeMethod.call_args.args[2] == ["baseline", None, False, None]
    vim.SearchIndex("index", stub).FindAllByUuid(uuid=VM_UUID, vmSearch=True, instanceUuid=False)
    assert stub.InvokeMethod.call_args.args[2] == [None, VM_UUID, True, False]
    for _, _, operation, _ in vs._POWER.values():
        getattr(vm, operation)()
        assert stub.InvokeMethod.call_args.args[1].wsdlName == operation
    snap = vim.vm.Snapshot("snapshot", stub)
    snap.RevertToSnapshot_Task(suppressPowerOn=True)
    snap.RemoveSnapshot_Task(removeChildren=False)
    vm.ReconfigVM_Task(spec=vim.vm.ConfigSpec(changeVersion="1"))


def test_replacement_same_name_new_identity_invalidates_approval(endpoint):
    target, vm, _ = endpoint
    ref = Mock()
    ref._GetMoId.return_value = "snapshot-original"
    vm.snapshot = NS(
        rootSnapshotList=[NS(name="baseline", snapshot=ref, childSnapshotList=[])], currentSnapshot=ref
    )
    before = target.status()["generation"]
    ref._GetMoId.return_value = "snapshot-replaced"
    with pytest.raises(Fault, match="state changed"):
        target.perform("snapshot_delete", {"name": "baseline", "_generation": before}, Mock(), Mock())
    ref.RemoveSnapshot_Task.assert_not_called()


def test_esxi_privilege_fallbacks_with_real_pyvmomi_types():
    vm = vim.VirtualMachine("vm-12")
    other = vim.VirtualMachine("vm-99")
    session = NS(key="sess-1", userName="lab-user")

    # Fallback 1: HasUserPrivilegeOnEntities returns EntityPrivilege[] with privAvailability.
    auth1 = Mock()
    auth1.HasPrivilegeOnEntity.side_effect = RuntimeError("NotSupported")
    ep_match = vim.AuthorizationManager.EntityPrivilege(
        entity=vm,
        privAvailability=[
            vim.AuthorizationManager.PrivilegeAvailability(
                privId="VirtualMachine.Interact.PowerOn", isGranted=True
            ),
            vim.AuthorizationManager.PrivilegeAvailability(
                privId="VirtualMachine.Interact.ConsoleInteract", isGranted=True
            ),
            vim.AuthorizationManager.PrivilegeAvailability(
                privId="VirtualMachine.Interact.PowerOff", isGranted=False
            ),
        ],
    )
    ep_other = vim.AuthorizationManager.EntityPrivilege(
        entity=other,
        privAvailability=[
            vim.AuthorizationManager.PrivilegeAvailability(
                privId="VirtualMachine.State.CreateSnapshot", isGranted=True
            )
        ],
    )
    auth1.HasUserPrivilegeOnEntities.return_value = [ep_other, ep_match]
    rights1 = vs._privileges(NS(authorizationManager=auth1), vm, session, "lab-user")
    assert rights1 == {"Interact.PowerOn", "Interact.ConsoleInteract"}
    assert not rights1.unsupported

    # Fallback 2: FetchUserPrivilegeOnEntities([vm], user) returns UserPrivilegeResult[] with str[].
    auth2 = Mock()
    auth2.HasPrivilegeOnEntity.side_effect = RuntimeError("NotSupported")
    auth2.HasUserPrivilegeOnEntities.side_effect = RuntimeError("NotSupported")
    upr = vim.AuthorizationManager.UserPrivilegeResult(
        entity=vm,
        privileges=[
            "VirtualMachine.Interact.PowerOn",
            "VirtualMachine.GuestOperations.Query",
        ],
    )
    auth2.FetchUserPrivilegeOnEntities.return_value = [upr]
    rights2 = vs._privileges(NS(authorizationManager=auth2), vm, session, "lab-user")
    auth2.FetchUserPrivilegeOnEntities.assert_called_once_with([vm], "lab-user")
    assert rights2 == {"Interact.PowerOn", "GuestOperations.Query"}
    assert not rights2.unsupported

    # Fallback 3: All queries unsupported -> empty set with unsupported=True.
    auth3 = Mock()
    auth3.HasPrivilegeOnEntity.side_effect = RuntimeError("NotSupported")
    auth3.HasUserPrivilegeOnEntities.side_effect = RuntimeError("NotSupported")
    auth3.FetchUserPrivilegeOnEntities.side_effect = RuntimeError("NotSupported")
    rights3 = vs._privileges(NS(authorizationManager=auth3), vm, session, "lab-user")
    assert not rights3 and rights3.unsupported


def test_approved_nics_independent_of_isos_and_start_isolation_and_sync_rejections(endpoint):
    target, vm, rights = endpoint
    # Non-empty isos with empty approved_nics MUST exclude device_connect / device_disconnect.
    target.target["approved_nics"] = []
    rights.add("Interact.ConsoleInteract")
    rights.add("GuestOperations.Query")
    vm.config.guestId = "windows9_64Guest"
    status = target.status()
    assert "iso_mount" in status["capabilities"]
    assert "device_connect" not in status["capabilities"]
    assert "device_disconnect" not in status["capabilities"]
    assert status["api_type"] == "VirtualCenter"
    assert status["guest_id"] == "windows9_64Guest"
    assert status["console_privileges"] is True
    assert status["guest_ops_privileges"] == ["GuestOperations.Query"]
    assert "pointer" in status["native_console_note"]

    # start/resume requires isolation_verified AND clean _isolation(cfg).
    target.target["isolation_verified"] = False
    with pytest.raises(Fault) as err:
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())
    assert err.value.code == "HOST_INTERFERENCE_RISK"
    target.target["isolation_verified"] = True
    vm.config.extraConfig.append(NS(key="RemoteDisplay.vnc.enabled", value="TRUE"))
    with pytest.raises(Fault) as err:
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())
    assert err.value.code == "HOST_INTERFERENCE_RISK"
    vm.config.extraConfig.pop()

    # Pending VM question blocks mutations.
    vm.runtime.question = object()
    with pytest.raises(Fault, match="question"):
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())
    vm.runtime.question = None

    # Host-backed serial/floppy/parallel blocks start.
    serial = vim.vm.device.VirtualSerialPort(
        key=9000,
        backing=vim.vm.device.VirtualSerialPort.DeviceBackingInfo(deviceName="/dev/ttyS0"),
        connectable=vim.vm.device.VirtualDevice.ConnectInfo(connected=False, startConnected=True),
    )
    vm.config.hardware.device = [serial]
    with pytest.raises(Fault) as err:
        target.perform("vm_power", {"action": "start"}, Mock(), Mock())
    assert err.value.code == "HOST_INTERFERENCE_RISK"
    vm.config.hardware.device = []

    # Deterministic synchronous SOAP rejections must NOT turn into OUTCOME_UNKNOWN.
    class InvalidPowerState(Exception):
        pass

    class NoPermission(Exception):
        pass

    with pytest.raises(Fault) as err:
        vs._submitted(Mock(side_effect=InvalidPowerState("wrong")), lambda: True, Mock(), Mock())
    assert err.value.code == "UNSUPPORTED_CAPABILITY"
    with pytest.raises(Fault) as err:
        vs._submitted(Mock(side_effect=NoPermission("denied")), lambda: True, Mock(), Mock())
    assert err.value.code == "POLICY_DENIED"


def test_ipv6_host_tls_min_version_endpoint_uuid_and_secret_refs(tmp_path, monkeypatch):
    import ssl

    ufile = tmp_path / "u.secret"
    pfile = tmp_path / "p.secret"
    ufile.write_text("esxi-user\n")
    pfile.write_text("esxi-pass\n")
    ufile.chmod(0o600)
    pfile.chmod(0o600)
    stub = Mock()
    manager = Mock()
    auth = Mock()
    auth.HasPrivilegeOnEntity.side_effect = lambda v, s, rights: [False for _ in rights]
    search = Mock()
    vm = NS(config=NS(uuid=VM_UUID, template=False))
    search.FindAllByUuid.return_value = [vm]
    content = NS(
        about=NS(apiType="HostAgent", instanceUuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        sessionManager=manager,
        authorizationManager=auth,
        searchIndex=search,
    )
    monkeypatch.setattr(sdk, "SoapStubAdapter", stub)
    monkeypatch.setattr(vim, "ServiceInstance", lambda *a: NS(RetrieveContent=lambda: content))
    cfg = {
        **TARGET,
        "provider": "esxi",
        "host": "fd00::10",
        "user_ref": f"file:{ufile}",
        "password_ref": f"file:{pfile}",
        "endpoint_uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    }
    with vs._connect(cfg) as (_, _, found, _, _):
        assert found is vm
    assert stub.call_args.kwargs["sslContext"].minimum_version == ssl.TLSVersion.TLSv1_2
    with pytest.raises(Fault, match="management server"), vs._connect({**cfg, "endpoint_uuid": VM_UUID}):
        pytest.fail("mismatch")
