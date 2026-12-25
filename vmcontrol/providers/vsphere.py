"""Scoped SOAP management. A new, non-retrying stub per call, no global session."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import ssl
import time
from contextlib import contextmanager, suppress
from copy import copy
from pathlib import Path
from uuid import UUID, uuid4

from vmcontrol.errors import Fault

_POWER = {
    # required state, final state, API, Interact privilege
    "start": ("stopped", "running", "PowerOnVM_Task", "PowerOn"),
    "resume": ("suspended", "running", "PowerOnVM_Task", "PowerOn"),
    "shutdown": ("running", "stopped", "ShutdownGuest", "PowerOff"),
    "restart": ("running", "running", "RebootGuest", "Reset"),
    "suspend": ("running", "suspended", "SuspendVM_Task", "Suspend"),
    "force_off": ("running", "stopped", "PowerOffVM_Task", "PowerOff"),
    "force_reset": ("running", "running", "ResetVM_Task", "Reset"),
}
_RIGHTS = {
    "snapshot_create": {"State.CreateSnapshot"},
    "snapshot_delete": {"State.RemoveSnapshot"},
    "snapshot_restore": {"State.RevertToSnapshot"},
    "device_connect": {"Interact.DeviceConnection"},
    "device_disconnect": {"Interact.DeviceConnection"},
    "iso_mount": {"Interact.DeviceConnection", "Interact.SetCDMedia"},
    "iso_eject": {"Interact.DeviceConnection"},
    **{k: {"Interact." + v[3]} for k, v in _POWER.items()},
}
_EXTRA_RIGHTS = (
    "Interact.ConsoleInteract",
    "GuestOperations.Query",
    "GuestOperations.Execute",
    "GuestOperations.Modify",
)
_ISOLATION = (
    "isolation.tools.copy.disable",
    "isolation.tools.paste.disable",
    "isolation.tools.dnd.disable",
)
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
_TIMEOUT = 120
_SYNC_REJECT_FAULTS = {
    "NoPermission": ("POLICY_DENIED", "vSphere denied this operation due to missing permissions."),
    "InvalidPowerState": (
        "UNSUPPORTED_CAPABILITY",
        "vSphere rejected this operation for the current VM power state.",
    ),
    "InvalidState": ("UNSUPPORTED_CAPABILITY", "vSphere rejected this operation for current VM state."),
    "NotSupported": ("UNSUPPORTED_CAPABILITY", "This vSphere endpoint does not support this operation."),
    "InvalidArgument": ("INVALID_ARGUMENT", "vSphere rejected the operation parameters."),
    "FileNotFound": ("UNSUPPORTED_CAPABILITY", "Configured datastore ISO file was not found."),
}


class _Rights(set):
    def __init__(self, items=(), *, unsupported: bool = False):
        super().__init__(items)
        self.unsupported = unsupported


def _require(ok, message, code="UNSUPPORTED_CAPABILITY"):
    if not ok:
        raise Fault(code, message)


def _valid_host(host: str) -> bool:
    if not isinstance(host, str) or not host:
        return False
    if re.fullmatch(r"[a-zA-Z0-9_.-]+", host):
        return True
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address)
    except ValueError:
        return False


def _secret(target: dict, ref_key: str, env_key: str) -> str:
    spec = target.get(ref_key)
    if spec:
        from vmcontrol.config import resolve_secret

        try:
            return resolve_secret(spec)
        except Fault:
            return ""
    env_name = target.get(env_key)
    if not env_name:
        return ""
    try:
        from vmcontrol.config import resolve_secret

        return resolve_secret(env_name)
    except ImportError:
        return os.environ.get(env_name, "")
    except Fault:
        return ""


def _identity(target):
    uid = UUID(target["uuid"])
    order = target.get("uuid_order", "direct")
    _require(order in ("direct", "smbios_le"), "Check the enrolled UUID byte order.")
    return str(UUID(bytes_le=uid.bytes) if order == "smbios_le" else uid)


def _state(runtime):
    return {"poweredOn": "running", "poweredOff": "stopped", "suspended": "suspended"}.get(
        runtime.powerState, "unknown"
    )


def _ready(vm):
    guest = vm.guest
    return bool(guest and guest.toolsRunningStatus == "guestToolsRunning" and guest.guestOperationsReady)


def _isolation(config):
    options = list(config.extraConfig or ())
    by_key: dict[str, list[str]] = {}
    for option in options:
        by_key.setdefault(option.key.lower(), []).append(str(option.value).lower())
    missing = [key for key in _ISOLATION if by_key.get(key) != ["true"]]
    blockers = [f"Verify {key}=TRUE while powered off and cold-start." for key in missing]
    if any(v != "false" for v in by_key.get("isolation.tools.setguioptions.enable", [])):
        blockers.append("Disable isolation.tools.setGUIOptions.enable and cold boot.")
    if any(v != "true" for v in by_key.get("isolation.tools.hgfsserverset.disable", [])):
        blockers.append("Set isolation.tools.hgfsServerSet.disable=TRUE and cold boot.")
    if any(
        re.fullmatch(r"sharedfolder\d+\.(?:enabled|present)", key) and any(v != "false" for v in vals)
        for key, vals in by_key.items()
    ) or any(v.strip() not in ("", "0") for v in by_key.get("sharedfolder.maxnum", [])):
        blockers.append("Disable VMware shared folders in VM extraConfig.")
    if any(v != "true" for v in by_key.get("isolation.tools.unity.disable", [])) or any(
        key.startswith("unity.") and key != "unity.wascapslockon" and any(v == "true" for v in vals)
        for key, vals in by_key.items()
    ):
        blockers.append("Disable Unity desktop integration in VM extraConfig.")
    if any(
        (
            key.startswith("usb.autoconnect")
            or key
            in {
                "usb.generic.allowhid",
                "usb.generic.allowccid",
                "usb.generic.autoconnect",
                "usb_ccid.present",
                "usb.vbluetooth.startconnected",
            }
        )
        and any(v != "false" for v in vals)
        for key, vals in by_key.items()
    ):
        blockers.append(
            "Remove USB auto-connect, HID, Bluetooth or smart-card redirection in extraConfig."
        )
    if any(v == "true" for v in by_key.get("remotedisplay.vnc.enabled", [])):
        blockers.append("Disable legacy RemoteDisplay.vnc in VM extraConfig.")
    return blockers


def _snapshot_tree(info):
    todo = list(info.rootSnapshotList) if info else []
    nodes = []
    while todo:
        node = todo.pop()
        nodes.append(node)
        _require(len(nodes) <= 1024, "Inspect this large snapshot tree manually.")
        todo.extend(node.childSnapshotList or ())
    return nodes


def _generation(vm, cfg, rt, tree):
    # Include immutable snapshot IDs. Replacing an approved snapshot with a
    # different snapshot of the same name must invalidate the approval.
    snaps = [
        (n.snapshot._GetMoId(), n.name, n.snapshot == tree.currentSnapshot) for n in _snapshot_tree(tree)
    ]
    stamp = (
        vm._GetMoId(),
        cfg.uuid,
        cfg.instanceUuid,
        cfg.changeVersion,
        str(rt.bootTime),
        rt.powerState,
        rt.connectionState,
        bool(rt.question),
        snaps,
    )
    return hashlib.sha256(repr(stamp).encode()).hexdigest()


def _connected_or_autostart(hw) -> bool:
    conn = getattr(hw, "connectable", None)
    return bool(conn and (conn.connected or conn.startConnected))


def _physical(vim, cfg):
    dev = vim.vm.device
    floppy_types = tuple(
        cls
        for name in ("DeviceBackingInfo", "RemoteDeviceBackingInfo")
        if (cls := getattr(dev.VirtualFloppy, name, None)) is not None
    )
    serial_dev = getattr(dev.VirtualSerialPort, "DeviceBackingInfo", None)
    parallel_dev = getattr(dev.VirtualParallelPort, "DeviceBackingInfo", None)
    for hw in cfg.hardware.device:
        if isinstance(hw, (dev.VirtualUSB, dev.VirtualPCIPassthrough, dev.VirtualSriovEthernetCard)):
            return True
        if (
            isinstance(hw, dev.VirtualCdrom)
            and not isinstance(hw.backing, dev.VirtualCdrom.IsoBackingInfo)
            and _connected_or_autostart(hw)
        ):
            return True
        if (
            floppy_types
            and isinstance(hw, dev.VirtualFloppy)
            and isinstance(hw.backing, floppy_types)
            and _connected_or_autostart(hw)
        ):
            return True
        if (
            serial_dev
            and isinstance(hw, dev.VirtualSerialPort)
            and isinstance(hw.backing, serial_dev)
            and _connected_or_autostart(hw)
        ):
            return True
        if (
            parallel_dev
            and isinstance(hw, dev.VirtualParallelPort)
            and isinstance(hw.backing, parallel_dev)
            and _connected_or_autostart(hw)
        ):
            return True
    return False


def _extract_entity_privileges(entries, key_set, vm=None):
    granted = set()
    for entry in entries or ():
        if vm is not None and getattr(entry, "entity", None) not in (None, vm):
            continue
        for priv in getattr(entry, "privAvailability", None) or ():
            pid = getattr(priv, "privId", "")
            short = pid.removeprefix("VirtualMachine.")
            if short in key_set and getattr(priv, "isGranted", False):
                granted.add(short)
        for priv in getattr(entry, "privileges", None) or ():
            if isinstance(priv, str):
                short = priv.removeprefix("VirtualMachine.")
                if short in key_set:
                    granted.add(short)
    return granted


def _privileges(content, vm, session, user=""):
    keys = sorted(set.union(*_RIGHTS.values()) | set(_EXTRA_RIGHTS))
    priv_ids = ["VirtualMachine." + k for k in keys]
    auth = content.authorizationManager
    with suppress(Exception):
        allowed = auth.HasPrivilegeOnEntity(vm, session.key, priv_ids)
        return _Rights(key for key, grant in zip(keys, allowed, strict=True) if grant)
    key_set = set(keys)
    raw_user = getattr(session, "userName", None)
    principal = raw_user if isinstance(raw_user, str) and raw_user else user
    # Direct ESXi hosts may not implement HasPrivilegeOnEntity; try user/entity fallbacks.
    if principal and hasattr(auth, "HasUserPrivilegeOnEntities"):
        with suppress(Exception):
            entries = auth.HasUserPrivilegeOnEntities([vm], principal, priv_ids)
            return _Rights(_extract_entity_privileges(entries, key_set, vm))
    if principal and hasattr(auth, "FetchUserPrivilegeOnEntities"):
        with suppress(Exception):
            entries = auth.FetchUserPrivilegeOnEntities([vm], principal)
            return _Rights(_extract_entity_privileges(entries, key_set, vm))
    # If privilege verification is unsupported on this host, fail closed and preserve read-only inventory.
    return _Rights(unsupported=True)


def _endpoint(about, target):
    expected = {"esxi": "HostAgent", "vcenter": "VirtualCenter"}.get(target["provider"])
    _require(
        expected and about.apiType == expected, "Unexpected vSphere endpoint type.", "VM_NOT_ALLOWED"
    )
    if target.get("endpoint_uuid"):
        _require(
            about.instanceUuid and UUID(about.instanceUuid) == UUID(target["endpoint_uuid"]),
            "Unexpected management server identity.",
            "VM_NOT_ALLOWED",
        )


def _bind(content, target):
    bios = _identity(target)
    found = content.searchIndex.FindAllByUuid(uuid=bios, vmSearch=True, instanceUuid=False)
    _require(found and len(found) == 1, "BIOS UUID is missing or ambiguous.", "VM_NOT_ALLOWED")
    vm = found[0]
    cfg = vm.config
    _require(
        cfg and not cfg.template and str(UUID(cfg.uuid)) == bios,
        "VM identity verification failed.",
        "VM_NOT_ALLOWED",
    )
    if target.get("vm_instance_uuid"):
        _require(
            cfg.instanceUuid and UUID(cfg.instanceUuid) == UUID(target["vm_instance_uuid"]),
            "VM instance identity changed.",
            "VM_NOT_ALLOWED",
        )
    return vm, cfg


@contextmanager
def _connect(target):
    try:
        from pyVmomi import SoapStubAdapter, vim
    except ImportError:
        raise Fault("UNSUPPORTED_CAPABILITY", "Install the pinned pyVmomi package.") from None
    stub = logged_in = None
    try:
        port = target.get("port", 443)
        host = target["host"]
        _require(
            isinstance(port, int) and 1 <= port <= 65535 and _valid_host(host),
            "Supply a TLS hostname or IPv6 literal and positive TCP port.",
        )
        user = _secret(target, "user_ref", "user_env")
        password = _secret(target, "password_ref", "password_env")
        _require(
            user and password, "Load the vSphere credentials from the configured secret references."
        )
        ca = target.get("ca")
        _require(not ca or Path(ca).is_absolute(), "Use an absolute CA bundle path.")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        if ca:
            tls.load_verify_locations(cafile=ca)
        else:
            tls.load_default_certs()
        stub = SoapStubAdapter(
            host=host, port=port, sslContext=tls, version="vim.version.v7_0", httpConnectionTimeout=8
        )
        content = vim.ServiceInstance("ServiceInstance", stub).RetrieveContent()
        # Refuse the wrong product before presenting credentials.
        _endpoint(content.about, target)
        session = content.sessionManager.Login(user, password, None)
        logged_in = content.sessionManager
        vm, cfg = _bind(content, target)
        yield vim, content.about, vm, cfg, _privileges(content, vm, session, user)
    except Fault:
        raise
    except TimeoutError:
        raise Fault("TIMEOUT", "vSphere did not respond before the read deadline.", True) from None
    except Exception:  # noqa: BLE001 - never disclose raw SDK exceptions across the transport.
        raise Fault(
            "UNSUPPORTED_CAPABILITY",
            "Verify vSphere TLS, API 7.0 support, credentials and inventory privileges.",
        ) from None
    finally:
        if logged_in:
            with suppress(Exception):
                logged_in.Logout()
        if stub:
            with suppress(Exception):
                stub.DropConnections()


def _sync_rejection(exc: Exception) -> Fault | None:
    for cls in type(exc).__mro__:
        if cls.__name__ in _SYNC_REJECT_FAULTS:
            code, msg = _SYNC_REJECT_FAULTS[cls.__name__]
            return Fault(code, msg)
    return None


def _submitted(submit, verified, check, progress):
    """Submit once. A stop after submission cannot undo a remote operation."""
    deadline = time.monotonic() + _TIMEOUT
    check()
    task_id = "request-" + uuid4().hex
    dispatched = False
    try:
        task = submit()
        dispatched = True
        if task is not None:
            task_id = task._GetMoId()
            if not _SAFE_NAME.fullmatch(task_id):
                task_id = "opaque-task"
        while time.monotonic() < deadline:
            check()
            if task is not None:
                info = task.info
                if info.state == "error":
                    raise Fault(
                        "PROVIDER_ERROR", f"vSphere task {task_id} failed. Inspect Recent Tasks."
                    )
                if info.state == "success":
                    task = None
                elif info.progress is not None:
                    progress(min(max(int(info.progress), 0), 99))
            if task is None and verified():
                progress(100)
                return {"task_id": task_id, "progress": 100, "verified": True}
            time.sleep(0.35)
    except Exception as exc:
        if isinstance(exc, Fault) and exc.code == "PROVIDER_ERROR":
            raise
        if not dispatched:
            sync_fault = _sync_rejection(exc)
            if sync_fault is not None:
                raise sync_fault from None
    raise Fault(
        "OUTCOME_UNKNOWN",
        f"Request {task_id} may still be in progress.",
        next_step="Inspect vSphere Recent Tasks and VM state before considering a new request.",
    )


def _power(vm, action, check, progress):
    before, after, method, _ = _POWER[action]
    rt = vm.runtime
    _require(_state(rt) == before, f"Power operation requires state {before}.")
    if action in ("restart", "shutdown"):
        _require(_ready(vm), "Wait for VMware Tools before a graceful request.")
    tools_went_down = False

    def verified():
        nonlocal tools_went_down
        now = vm.runtime
        if _state(now) != after:
            return False
        if action == "restart":
            ready = _ready(vm)
            tools_went_down |= not ready
            return ready and (tools_went_down or (now.bootTime and now.bootTime != rt.bootTime))
        return True

    return {
        **_submitted(getattr(vm, method), verified, check, progress),
        "state": after,
        "required_state": before,
        "action": action,
    }


def _snapshot(vm, info, tool, args, check, progress):
    nodes = _snapshot_tree(info)
    if tool == "snapshot_list":
        return {
            "snapshots": [
                {
                    "name": n.name if _SAFE_NAME.fullmatch(n.name) else None,
                    "current": n.snapshot == info.currentSnapshot,
                    "ambiguous": sum(x.name == n.name for x in nodes) > 1,
                }
                for n in nodes
            ]
        }
    name = args["name"]
    _require(_SAFE_NAME.fullmatch(name), "Use a simple alphanumeric snapshot name.")
    matches = [n for n in nodes if n.name == name]
    if tool == "snapshot_create":
        _require(not matches, "Snapshot name already exists.")

        def submit():
            return vm.CreateSnapshotEx_Task(name=name, memory=False)
    else:
        _require(len(matches) == 1, "Snapshot name is missing or ambiguous.")
        ref = matches[0].snapshot
        if tool == "snapshot_restore":

            def submit():
                return ref.RevertToSnapshot_Task(suppressPowerOn=True)
        else:

            def submit():
                return ref.RemoveSnapshot_Task(removeChildren=False)

    state = None

    def verified():
        nonlocal state
        state = _state(vm.runtime)
        current = vm.snapshot
        remaining = [n for n in _snapshot_tree(current) if n.name == name]
        if tool == "snapshot_delete":
            return not remaining
        return (
            len(remaining) == 1
            and current.currentSnapshot == remaining[0].snapshot
            and (
                tool == "snapshot_create"
                or (current.currentSnapshot == ref and state in ("stopped", "suspended"))
            )
        )

    return {**_submitted(submit, verified, check, progress), "name": name, "state": state}


def _devices(vim, cfg):
    dev = vim.vm.device
    for hw in cfg.hardware.device:
        if isinstance(hw, dev.VirtualCdrom):
            yield "cd-" + str(hw.key), hw
        elif isinstance(hw, (dev.VirtualVmxnet3, dev.VirtualE1000, dev.VirtualE1000e)):
            yield "nic-" + str(hw.key), hw


def _device(vim, vm, cfg, target, tool, args, check, progress):
    dev = vim.vm.device
    isos = target.get("isos", {})
    approved = target.get("approved_nics", [])
    items = dict(_devices(vim, cfg))
    if tool == "device_list":
        return {
            "devices": [
                {
                    "device_id": key,
                    "kind": "nic" if key.startswith("nic-") else "iso",
                    "connected": bool(item.connectable and item.connectable.connected),
                    "effect": "May interrupt guest connectivity"
                    if key.startswith("nic-")
                    else "Changes guest media availability",
                    "ownership": "Virtual NIC" if key.startswith("nic-") else "ISO operations only",
                    "allowlisted": key in approved if key.startswith("nic-") else bool(isos),
                }
                for key, item in items.items()
            ]
        }
    key = args["device_id"]
    item = items.get(key)
    _require(
        item and item.connectable,
        "Only virtual NICs and virtual CD drives are supported.",
        "HOST_INTERFERENCE_RISK",
    )
    _require(_state(vm.runtime) == "running", "Device changes require a running VM.")
    mounted = tool in ("device_connect", "iso_mount")
    path = None
    edited = copy(item)
    edited.connectable = copy(item.connectable)
    if key.startswith("nic-"):
        _require(
            tool.startswith("device_") and key in approved,
            "This NIC or operation is outside the lab allowlist.",
            "VM_NOT_ALLOWED",
        )
    elif tool == "iso_mount":
        path = isos.get(args["iso_id"])
        _require(
            path
            and re.fullmatch(r"\[[\w .-]+\] [\w ./-]+\.iso", path, re.IGNORECASE)
            and ".." not in path
            and not path.split("] ", 1)[1].startswith("/"),
            "Select an approved datastore ISO.",
            "VM_NOT_ALLOWED",
        )
        _require(
            not edited.connectable.connected
            or isinstance(edited.backing, dev.VirtualCdrom.IsoBackingInfo),
            "Disconnect physical or client media manually.",
            "HOST_INTERFERENCE_RISK",
        )
        edited.backing = dev.VirtualCdrom.IsoBackingInfo(fileName=path)
    elif tool == "iso_eject":
        _require(
            isinstance(edited.backing, dev.VirtualCdrom.IsoBackingInfo)
            and edited.backing.fileName in isos.values(),
            "Only approved datastore ISO media can be connected or ejected.",
            "HOST_INTERFERENCE_RISK",
        )
        path = edited.backing.fileName
    else:
        raise Fault("VM_NOT_ALLOWED", "Use iso_mount or iso_eject for virtual CD/DVD drives.")
    edited.connectable.connected = mounted
    if tool == "iso_eject":
        edited.connectable.startConnected = False
    edit = dev.VirtualDeviceSpec(operation="edit", device=edited)
    spec = vim.vm.ConfigSpec(changeVersion=cfg.changeVersion, deviceChange=[edit])

    def verified():
        new = dict(_devices(vim, vm.config)).get(key)
        return bool(
            new
            and new.connectable
            and new.connectable.connected == mounted
            and (tool != "iso_eject" or not new.connectable.startConnected)
            and (
                not path
                or (
                    isinstance(new.backing, dev.VirtualCdrom.IsoBackingInfo)
                    and new.backing.fileName == path
                )
            )
        )

    return {
        **_submitted(lambda: vm.ReconfigVM_Task(spec=spec), verified, check, progress),
        "device_id": key,
        "connected": mounted,
    }


class VSphere:
    def __init__(self, target: dict):
        self.target = target

    def status(self) -> dict:
        with _connect(self.target) as (vim, about, vm, cfg, rights):
            rt = vm.runtime
            isolation = _isolation(cfg)
            blockers = isolation.copy()
            available = [tool for tool, needed in _RIGHTS.items() if needed <= rights]
            power = [op for op in _POWER if op in available]
            if _physical(vim, cfg):
                isolation.append(
                    "Remove physical passthrough or disconnect non-ISO media before control."
                )
                blockers.append(isolation[-1])
                power = [op for op in power if op not in ("start", "resume", "restart", "force_reset")]
            if not self.target.get("isos"):
                available = [op for op in available if not op.startswith("iso_")]
            if not self.target.get("approved_nics"):
                available = [op for op in available if not op.startswith("device_")]
            caps = ["snapshot_list", "device_list"]
            if not rights:
                if getattr(rights, "unsupported", False):
                    blockers.append(
                        "Endpoint does not support vSphere privilege verification queries; mutations disabled."
                    )
                else:
                    blockers.append("No mutation privileges verified on the VM.")
            if rt.question or rt.connectionState != "connected":
                blockers.append("Resolve the pending VM question or connection issue manually.")
                power = []
            else:
                caps += [op for op in available if op not in _POWER]
                if power:
                    caps.append("vm_power")
            guest_id = getattr(cfg, "guestId", None)
            return {
                "state": _state(rt),
                "guest_ready": _state(rt) == "running" and _ready(vm),
                "isolation": not isolation and not rt.question and rt.connectionState == "connected",
                "blockers": blockers,
                "version": f"{about.version} build {about.build}",
                "api_version": about.apiVersion,
                "api_type": about.apiType,
                "arch": guest_id or about.osType,
                "guest_id": guest_id,
                "endpoint_os": about.osType,
                "generation": _generation(vm, cfg, rt, vm.snapshot),
                "capabilities": caps,
                "power_actions": power,
                "privileges": sorted(rights),
                "console_privileges": "Interact.ConsoleInteract" in rights,
                "guest_ops_privileges": sorted(k for k in rights if k.startswith("GuestOperations.")),
                "native_console_note": (
                    "CreateScreenshot_Task and PutUsbScanCodes do not provide pointer control or session focus proof."
                ),
            }

    def perform(self, tool: str, args: dict, check, progress) -> dict:
        check()
        with _connect(self.target) as (vim, _, vm, cfg, rights):
            tree = vm.snapshot if tool.startswith("snapshot_") or "_generation" in args else None
            if tool not in ("snapshot_list", "device_list"):
                op = args.get("action") if tool == "vm_power" else tool
                _require(
                    op in _RIGHTS and _RIGHTS[op] <= rights and (tool == "vm_power") == (op in _POWER),
                    "No verified privilege for this operation.",
                )
                rt = vm.runtime
                _require(
                    not rt.question and rt.connectionState == "connected",
                    "Resolve the pending VM question or connection issue manually.",
                )
                if "_generation" in args:
                    _require(
                        args["_generation"] == _generation(vm, cfg, rt, tree),
                        "VM state changed since approval.",
                        "SESSION_MISMATCH",
                    )
            if tool == "vm_power":
                if args["action"] in ("start", "resume", "restart", "force_reset"):
                    _require(
                        not _physical(vim, cfg),
                        "Remove physical passthrough or non-ISO media.",
                        "HOST_INTERFERENCE_RISK",
                    )
                if args["action"] in ("start", "resume"):
                    _require(
                        not _isolation(cfg) and self.target.get("isolation_verified") is True,
                        "Resolve VM isolation blockers and attest isolation_verified before start or resume.",
                        "HOST_INTERFERENCE_RISK",
                    )
                return _power(vm, args["action"], check, progress)
            if tool.startswith("snapshot_"):
                return _snapshot(vm, tree, tool, args, check, progress)
            return _device(vim, vm, cfg, self.target, tool, args, check, progress)
