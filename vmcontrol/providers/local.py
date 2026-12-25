"""Workstation and Fusion management. No local viewer, guest input or capture."""

from __future__ import annotations

import hashlib
import os
import platform
import re
import ssl
import subprocess
import time
import uuid
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from vmcontrol.errors import Fault

POWER = {
    # argument, mode, required state, final state
    "start": ("start", "nogui", "stopped", "running"),
    "resume": ("start", "nogui", "suspended", "running"),
    "shutdown": ("stop", "soft", "running", "stopped"),
    "restart": ("reset", "soft", "running", "running"),
    "suspend": ("suspend", "soft", "running", "suspended"),
    "force_off": ("stop", "hard", "running", "stopped"),
    "force_reset": ("reset", "hard", "running", "running"),
}
SNAPSHOTS = {
    "snapshot_create": "snapshot",
    "snapshot_restore": "revertToSnapshot",
    "snapshot_delete": "deleteSnapshot",
}
DEVICES = {
    "device_connect": "connectNamedDevice",
    "device_disconnect": "disconnectNamedDevice",
    "iso_mount": "connectNamedDevice",
    "iso_eject": "disconnectNamedDevice",
}
ISOLATION = tuple(f"isolation.tools.{key}.disable" for key in ("copy", "paste", "dnd"))
_SAFE_SNAPSHOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}")
_SAFE_GUEST_OS = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_UNCERTAIN = "vmrun may have applied the operation. Check VM state before any new request."
Check = Callable[[], None]


def _unsupported(message: str) -> Fault:
    return Fault("UNSUPPORTED_CAPABILITY", message)


def _absolute_local(path: Path) -> bool:
    # UNC/device paths can involve network authentication or ownership of
    # physical media. Neither is acceptable for local management.
    return path.is_absolute() and not str(path).startswith(("//", "\\\\"))


def _same_path(raw: str, expected: Path) -> bool:
    candidate = Path(raw)
    if candidate == expected:
        return True
    try:
        return candidate.resolve(strict=True) == expected
    except OSError:
        return False


def _secret(config: dict, ref_key: str, env_key: str) -> str:
    spec = config.get(ref_key)
    if spec:
        from vmcontrol.config import resolve_secret

        return resolve_secret(spec)
    env_name = config.get(env_key)
    if not env_name:
        return ""
    try:
        from vmcontrol.config import resolve_secret

        return resolve_secret(env_name)
    except ImportError:
        return os.environ.get(env_name, "")
    except Fault:
        return ""


def _settings(path: Path) -> tuple[dict[str, str], str]:
    """Only parse a bounded, ordinary, unambiguous VMware key-value file."""
    try:
        if not _absolute_local(path) or path.resolve(strict=True) != path or not path.is_file():
            raise ValueError
        with path.open("rb") as stream:
            raw = stream.read(2_097_153)
        if len(raw) > 2_097_152 or b"\0" in raw:
            raise ValueError
        data = {}
        for line in raw.decode("utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = re.fullmatch(r'\s*([^\s=]+)\s*=\s*"([^"]*)"\s*(?:#.*)?', line)
            if not match or match[1].lower() in data:
                raise ValueError
            data[match[1].lower()] = match[2]
        return data, hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, RuntimeError):
        raise Fault(
            "VM_NOT_ALLOWED",
            "Missing or ambiguous VMware metadata. Verify the absolute local path, UTF-8 encoding and unique keys.",
        ) from None


def read_vmx(path: str | Path) -> dict[str, str]:
    """Local operator use only. Never return the raw mapping via MCP or logs."""
    vmx = Path(path)
    if vmx.suffix.lower() != ".vmx":
        raise Fault("VM_NOT_ALLOWED", "Select an absolute .vmx path.")
    return _settings(vmx)[0]


def bios_uuid(vmx: dict[str, str], order: str = "smbios_le") -> str:
    """Convert VMX byte order to the canonical SMBIOS UUID (Broadcom KB 344089)."""
    try:
        raw = bytes.fromhex(vmx["uuid.bios"].replace("-", ""))
        if order == "direct":
            return str(uuid.UUID(bytes=raw))
        if order == "smbios_le":
            return str(uuid.UUID(bytes_le=raw))
        raise ValueError
    except (ValueError, KeyError):
        raise Fault("VM_NOT_ALLOWED", "Enroll the VM with a unique, valid uuid.bios.") from None


def isolation_blockers(data: dict[str, str]) -> list[str]:
    reasons = [
        f"Power off, set {key} to TRUE and cold boot."
        for key in ISOLATION
        if data.get(key, "").lower() != "true"
    ]
    if data.get("isolation.tools.setguioptions.enable", "false").lower() != "false":
        reasons.append("Disable isolation.tools.setGUIOptions.enable and cold boot.")
    if "isolation.tools.hgfsserverset.disable" in data and (
        data["isolation.tools.hgfsserverset.disable"].lower() != "true"
    ):
        reasons.append("Set isolation.tools.hgfsServerSet.disable to TRUE and cold boot.")
    if any(
        re.fullmatch(r"sharedfolder\d+\.(?:enabled|present)", key) and value.lower() != "false"
        for key, value in data.items()
    ) or ("sharedfolder.maxnum" in data and data["sharedfolder.maxnum"].strip() not in ("", "0")):
        reasons.append("Disable VMware shared folders for this lab VM.")
    if (
        "isolation.tools.unity.disable" in data
        and data["isolation.tools.unity.disable"].lower() != "true"
    ) or any(
        key.startswith("unity.") and key != "unity.wascapslockon" and value.lower() == "true"
        for key, value in data.items()
    ):
        reasons.append("Disable VMware Unity desktop integration before automation.")
    if any(
        key.startswith("usb.autoconnect")
        and value.lower() != "false"
        or key
        in {
            "usb.generic.allowhid",
            "usb.generic.allowccid",
            "usb.generic.autoconnect",
            "usb_ccid.present",
            "usb.vbluetooth.startconnected",
        }
        and value.lower() != "false"
        for key, value in data.items()
    ):
        reasons.append("Remove USB auto-connect and physical HID or card passthrough before automation.")
    if (
        any(
            data.get(ctrl, "false").lower() == "true"
            for ctrl in ("usb.present", "ehci.present", "usb_xhci.present")
        )
        and data.get("usb.generic.autoconnect", "").lower() != "false"
    ):
        reasons.append(
            "Set usb.generic.autoConnect to FALSE or remove USB controllers before automation."
        )
    if any(
        row["kind"] == "physical_cd"
        and data.get(row["device_id"].replace("_", ":") + ".startconnected", "true").lower() != "false"
        for row in _devices(data)
    ):
        reasons.append("Disable physical CD/DVD auto-connect before automation.")
    if any(
        (
            (m := re.fullmatch(r"((?:serial|parallel|floppy)\d+)\.filetype", key))
            and value.lower() == "device"
            and data.get(m[1] + ".present", "true").lower() != "false"
        )
        or (re.fullmatch(r"pcipassthru\d+\.present", key) and value.lower() != "false")
        for key, value in data.items()
    ):
        reasons.append("Remove host-backed serial, parallel, floppy or PCI passthrough devices.")
    if data.get("remotedisplay.vnc.enabled", "false").lower() == "true" and (
        data.get("remotedisplay.vnc.ip", "").strip() not in ("127.0.0.1", "::1")
        or not (
            data.get("remotedisplay.vnc.password", "").strip()
            or data.get("remotedisplay.vnc.key", "").strip()
        )
    ):
        reasons.append("Disable public or unauthenticated RemoteDisplay.vnc listener in VMX.")
    return reasons


def _devices(data: dict[str, str]) -> list[dict]:
    result = []
    for key, value in sorted(data.items()):
        device, _, field = key.partition(".")
        if field != "present" or value.lower() != "true":
            continue
        if re.fullmatch(r"ethernet\d+", device):
            kind, effect = "nic", "Changing this link can interrupt guest connectivity."
        elif re.fullmatch(r"(?:sata|scsi|ide)\d+:\d+", device) and data.get(
            device + ".devicetype", ""
        ).lower().startswith("cdrom"):
            kind = "iso" if data[device + ".devicetype"].lower() == "cdrom-image" else "physical_cd"
            effect = "Changing media can interrupt guest access. Physical drives are denied."
        else:
            continue
        result.append(
            {
                "device_id": device.replace(":", "_"),
                "kind": kind,
                "effect": effect,
                "connected": None,
                "ownership": "guest virtual" if kind != "physical_cd" else "host",
            }
        )
    return result


def _run(executable: str, args: list[str], mutating: bool = False) -> str:
    """Only the fixed vendor executable is invoked, without display or credential env."""
    env = {
        k: os.environ[k]
        for k in (
            "HOME",
            "USER",
            "TMP",
            "TEMP",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "SYSTEMROOT",
            "PROGRAMDATA",
        )
        if k in os.environ
    }
    env.update(PATH=os.defpath, LANG="C", LC_ALL="C")
    try:
        proc = subprocess.run(
            [executable, *args],
            shell=False,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if not args else subprocess.DEVNULL,
            timeout=60 if mutating else 5,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        if mutating:
            raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN) from None
        raise Fault("TIMEOUT", "vmrun did not reply before its read deadline.", retry=True) from None
    except OSError:
        raise _unsupported(
            "Cannot execute the configured vmrun. Check its path and permissions."
        ) from None
    if proc.returncode and args:
        if mutating:
            raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN)
        raise _unsupported(
            "vmrun query failed. Check permissions, installation and VMware service state."
        )
    try:
        return proc.stdout.decode("utf-8").rstrip("\r\n")
    except UnicodeError:
        if mutating:
            raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN) from None
        raise _unsupported("vmrun output must be UTF-8.") from None


@lru_cache(maxsize=8)
def _help(executable: str, mtime_ns: int) -> tuple[str, str]:
    output = _run(executable, [])
    version = re.search(r"vmrun version ([0-9.]+)", output, re.IGNORECASE)
    if not version:
        raise _unsupported("vmrun version could not be established from the installed usage text.")
    return version[1], output


def _entries(output: str, label: str) -> list[str]:
    lines = output.splitlines()
    if (
        not lines
        or not re.fullmatch(label + r":\s*\d+", lines[0], re.IGNORECASE)
        or int(lines[0].split(":")[1]) != len(lines) - 1
    ):
        raise _unsupported("Unrecognized vmrun list response. Check runtime version and locale.")
    return lines[1:]


def _rest_state(config: dict, vmx: Path) -> str:
    """Optional independent readback. Never launch vmrest or trust a loose REST ID."""
    try:
        url = urlsplit(config["url"])
        if (
            url.scheme != "https"
            or url.hostname not in ("127.0.0.1", "::1")
            or not url.port
            or url.username
            or url.password
            or url.path
            or url.query
            or url.fragment
        ):
            raise ValueError
        password = _secret(config, "password_ref", "password_env")
        if not password or not Path(config["ca"]).is_absolute():
            raise ValueError
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_verify_locations(cafile=config["ca"])
        with httpx.Client(
            base_url=config["url"],
            verify=tls,
            headers={"Accept": "application/vnd.vmware.vmw.rest-v1+json"},
            auth=(config["user"], password),
            trust_env=False,
            follow_redirects=False,
            timeout=4,
        ) as client:
            records = client.get("/api/vms").raise_for_status().json()
            ids = [row["id"] for row in records if _same_path(row["path"], vmx)]
            if (
                len(ids) != 1
                or not re.fullmatch(r"[a-zA-Z0-9_-]+", ids[0])
                or sum(row["id"] == ids[0] for row in records) != 1
            ):
                raise ValueError
            data = client.get(f"/api/vms/{ids[0]}/power").raise_for_status().json()
            return {
                "poweredOn": "running",
                "poweredOff": "stopped",
                "suspended": "suspended",
                "paused": "unknown",
            }[data["power_state"]]
    except (httpx.HTTPError, KeyError, TypeError, OSError, ValueError, Fault):
        raise _unsupported(
            "Check the vmrest loopback URL, CA, secret reference, unique VM path and API version."
        ) from None


class Local:
    def __init__(self, target: dict):
        self.target = target
        self.vmx = Path(target["vmx"])
        self.executable = Path(target["vmrun"])  # Keep /usr/bin/vmrun symlink basename for AppLoader.
        self.kind = {"workstation": "ws", "fusion": "fusion"}[target["provider"]]
        if (
            self.vmx.suffix.lower() != ".vmx"
            or not _absolute_local(self.vmx)
            or not _absolute_local(self.executable)
            or self.executable.name.lower() not in ("vmrun", "vmrun.exe")
        ):
            raise Fault(
                "VM_NOT_ALLOWED", "Use an absolute .vmx path and the installed vmrun executable."
            )

    def _exec_mtime(self) -> int:
        st = self.executable.stat()
        bad_perm = os.name != "nt" and (
            bool(st.st_mode & 0o002)
            or (bool(st.st_mode & 0o020) and (st.st_uid != os.geteuid() or st.st_gid != os.getegid()))
        )
        if not self.executable.is_file() or bad_perm:
            raise _unsupported("Configured vmrun executable must be a trusted non-writable file.")
        return st.st_mtime_ns

    def _identity(self) -> tuple[dict[str, str], str]:
        data, digest = _settings(self.vmx)
        order = self.target.get("vmx_uuid_order", "smbios_le")
        if bios_uuid(data, order=order) != self.target["uuid"].lower():
            raise Fault(
                "VM_NOT_ALLOWED",
                "VM BIOS UUID changed. Check for replacement, moves or clones and re-enroll.",
            )
        return data, digest

    def _invoke(self, command: str, *args: str, mutating: bool = False) -> str:
        path = [] if command == "list" else [str(self.vmx)]
        return _run(str(self.executable), ["-T", self.kind, command, *path, *args], mutating)

    def status(self) -> dict:
        data, digest = self._identity()
        blockers = isolation_blockers(data)
        isolated = not blockers
        if any(key.startswith(("encryption.", "encryptedvm.")) for key in data):
            blockers.append(
                "Encrypted VM metadata may require an interactive prompt. No vmrun VM operations allowed."
            )
            encrypted = True
        else:
            encrypted = False
        headless = self.target.get("headless_verified") is True
        if not headless:
            blockers.append(
                "Verify no prompts, open consoles, shared files or physical-device capture before enabling headless_verified."
            )
        state, ready, version, capabilities = "unknown", False, "unavailable", ["device_list"]
        power_actions: list[str] = []
        vmrun_available = False
        try:
            version, help_text = _help(str(self.executable), self._exec_mtime())
            running = _entries(self._invoke("list"), "Total running VMs")
            vmrun_available = True
            if any(_same_path(entry, self.vmx) for entry in running):
                state = "running"
            elif data.get("checkpoint.vmstate", "").lower().endswith(".vmss"):
                state = "suspended"
            else:
                state = "stopped"
            if self.target.get("rest"):
                rest_state = _rest_state(self.target["rest"], self.vmx)
                if state != rest_state:
                    state = "unknown"
                    blockers.append("REST and vmrun differ or the VM is paused. Verify state manually.")
            commands = set(re.findall(r"(?m)^\s*([A-Za-z]+)\b", help_text))
            if not encrypted and "listSnapshots" in commands:
                capabilities.append("snapshot_list")
            if not encrypted and headless and state != "unknown":
                power_actions = [
                    action
                    for action, (cmd, _, _, _) in POWER.items()
                    if cmd in commands and (cmd != "start" or "nogui" in help_text)
                ]
                if "nogui" in help_text and power_actions:
                    capabilities.append("vm_power")
                capabilities.extend(
                    tool
                    for tool, cmd in SNAPSHOTS.items()
                    if cmd in commands and "snapshot_list" in capabilities
                )
                if state == "running":
                    devices = _devices(data)
                    nic = any(
                        d["kind"] == "nic" and d["device_id"] in self.target.get("approved_nics", [])
                        for d in devices
                    )
                    media = bool(self.target.get("isos")) and any(d["kind"] == "iso" for d in devices)
                    for tool, cmd in DEVICES.items():
                        if cmd in commands and (media if tool.startswith("iso_") else nic):
                            capabilities.append(tool)
            if state == "running" and not encrypted and "checkToolsState" in commands:
                ready = self._invoke("checkToolsState").strip().lower() == "running"
        except OSError:
            blockers.append("Install vmrun at the configured path.")
        except Fault as error:
            blockers.append(str(error))
            if self.target.get("rest") and len(capabilities) == 1:
                state = "unknown"
        if not vmrun_available and self.target.get("rest"):
            try:
                state = _rest_state(self.target["rest"], self.vmx)
            except Fault as error:
                blockers.append(str(error))
        lock = Path(str(self.vmx) + ".lck")
        try:
            lock_time = lock.stat().st_ctime_ns
        except OSError:
            lock_time = 0
        try:
            snapshot_time = self.vmx.with_suffix(".vmsd").stat().st_mtime_ns
        except OSError:
            snapshot_time = 0
        generation = hashlib.sha256(
            f"{digest}:{state}:{lock_time}:{snapshot_time}:{version}".encode()
        ).hexdigest()
        raw_guest = data.get("guestos", "")
        guest_os = raw_guest if _SAFE_GUEST_OS.fullmatch(raw_guest) else None
        return {
            "state": state,
            "guest_ready": ready,
            "isolation": isolated,
            "blockers": blockers,
            "version": version,
            "arch": platform.machine(),
            "guest_os": guest_os,
            "generation": generation,
            "capabilities": capabilities,
            "power_actions": power_actions,
        }

    def _snapshots(self) -> list[str]:
        return _entries(self._invoke("listSnapshots"), "Total snapshots")

    def _current_snapshot_name(self) -> str | None:
        try:
            metadata, _ = _settings(self.vmx.with_suffix(".vmsd"))
        except Fault:
            return None
        current = metadata.get("snapshot.current")
        if not current:
            return None
        names = [
            metadata.get(k.split(".")[0] + ".displayname")
            for k, v in metadata.items()
            if re.fullmatch(r"snapshot\d+\.uid", k) and v == current
        ]
        return names[0] if len(names) == 1 and isinstance(names[0], str) else None

    def _current_snapshot(self, name: str) -> bool:
        return self._current_snapshot_name() == name

    def _snapshot_records(self, names: list[str] | None = None) -> list[dict]:
        items = self._snapshots() if names is None else names
        current_name = self._current_snapshot_name()
        folded = [item.casefold() for item in items]
        return [
            {
                "name": item if (_SAFE_SNAPSHOT.fullmatch(item) and item == item.strip()) else None,
                "current": bool(
                    current_name is not None
                    and item == current_name
                    and folded.count(item.casefold()) == 1
                ),
                "ambiguous": folded.count(item.casefold()) > 1,
            }
            for item in items
        ]

    def _device(self, tool: str, args: dict, data: dict) -> tuple[str, str]:
        device = args["device_id"]
        kind = next((row["kind"] for row in _devices(data) if row["device_id"] == device), None)
        if kind == "nic" and tool.startswith("device_"):
            if device not in self.target.get("approved_nics", []):
                raise Fault("VM_NOT_ALLOWED", "This virtual NIC is outside the operator allowlist.")
            return DEVICES[tool], "VM network connectivity may change."
        if kind != "iso" or not tool.startswith("iso_"):
            raise Fault(
                "HOST_INTERFERENCE_RISK",
                "Only virtual NICs and configured ISO-backed drives may change.",
            )
        configured = Path(data.get(device.replace("_", ":") + ".filename", ""))
        if tool == "iso_mount":
            approved = Path(self.target.get("isos", {}).get(args["iso_id"], ""))
            if (
                not _absolute_local(approved)
                or approved != configured
                or approved.suffix.lower() != ".iso"
                or approved.resolve() != approved
                or not approved.is_file()
            ):
                raise _unsupported(
                    "Only the approved ISO already configured on this drive can be connected. VMX editing is disabled."
                )
        else:
            allowed_isos = [Path(p) for p in self.target.get("isos", {}).values() if p]
            if (
                not _absolute_local(configured)
                or configured.suffix.lower() != ".iso"
                or not any(_same_path(str(configured), item) for item in allowed_isos)
            ):
                raise Fault(
                    "HOST_INTERFERENCE_RISK",
                    "Only an approved ISO configured on this drive can be ejected.",
                )
        return DEVICES[tool], "Guest access to configured installation media may change."

    def perform(self, tool: str, args: dict, check: Check, progress: Callable[[int], None]) -> dict:
        check()
        data, digest = self._identity()
        if tool == "device_list":
            approved_nics = set(self.target.get("approved_nics", []))
            has_isos = bool(self.target.get("isos"))
            return {
                "devices": [
                    {
                        **row,
                        "allowlisted": row["device_id"] in approved_nics
                        if row["kind"] == "nic"
                        else (has_isos if row["kind"] == "iso" else False),
                    }
                    for row in _devices(data)
                ],
                "scope": "VMX configuration only. Runtime link state unavailable.",
            }
        status = self.status()
        if "_generation" in args and args["_generation"] != status["generation"]:
            raise Fault("SESSION_MISMATCH", "VM state changed since approval.")
        if tool not in status["capabilities"]:
            if tool in {*SNAPSHOTS, *DEVICES, "vm_power"} and not self.target.get("headless_verified"):
                raise Fault(
                    "HOST_INTERFERENCE_RISK",
                    "Headless operation must first be verified for this VM and build.",
                )
            if tool in DEVICES:
                # Surface physical-device and allowlist denials even when no
                # permitted device on the VM supports this tool.
                self._device(tool, args, data)
            raise _unsupported("Check vmrun help, VM state and capability blockers.")
        if tool == "snapshot_list":
            return {"snapshots": self._snapshot_records()}
        effect = ""
        if tool == "vm_power":
            command, parameter, required, expected = POWER[args["action"]]
            if status["state"] != required:
                raise _unsupported(f"This action requires a {required} VM.")
            if parameter == "soft" and not status["guest_ready"]:
                raise _unsupported(
                    "Start VMware Tools to use soft power actions. No automatic hard fallback."
                )
            if command == "start" and (
                not status["isolation"] or not self.target.get("isolation_verified")
            ):
                raise Fault(
                    "HOST_INTERFERENCE_RISK",
                    "Resolve VM isolation blockers before headless start or resume.",
                )
        elif tool in SNAPSHOTS:
            if tool == "snapshot_restore" and (
                not status["isolation"] or not self.target.get("isolation_verified")
            ):
                raise Fault(
                    "HOST_INTERFERENCE_RISK",
                    "Verify guest isolation and the snapshot's physical device settings before restore.",
                )
            command, parameter = SNAPSHOTS[tool], args["name"]
            if not _SAFE_SNAPSHOT.fullmatch(parameter) or parameter != parameter.strip():
                raise _unsupported("Use a plain, unique snapshot name up to 64 characters.")
            matches = [item for item in self._snapshots() if item.casefold() == parameter.casefold()]
            if matches != ([] if tool == "snapshot_create" else [parameter]):
                raise Fault("SESSION_MISMATCH", "Check the snapshot list for an exact, unique name.")
        else:
            command, effect = self._device(tool, args, data)
            parameter = args["device_id"].replace("_", ":")
        _, help_text = _help(str(self.executable), self._exec_mtime())
        if not re.search(rf"(?m)^\s*{re.escape(command)}\b", help_text):
            raise _unsupported("The installed vmrun does not advertise this command.")
        progress(10)
        if self._identity()[1] != digest:
            raise Fault("SESSION_MISMATCH", "Configuration changed before dispatch.")
        check()
        self._invoke(command, parameter, mutating=True)
        try:
            progress(80)
            check()
            if tool == "vm_power":
                deadline = time.monotonic() + 20
                while True:
                    try:
                        after = self.status()
                    except (Fault, OSError):
                        after = None
                    if after and after["state"] == expected:
                        # A running VM alone doesn't prove it has rebooted.
                        return {
                            "state": expected,
                            "verified": command != "reset",
                            "mode": parameter,
                            "effect": "Check guest boot identity before proceeding."
                            if command == "reset"
                            else "Power state verified.",
                        }
                    if time.monotonic() >= deadline:
                        raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN)
                    time.sleep(0.25)
                    check()
            if tool in SNAPSHOTS:
                names = self._snapshots()
                verified = names.count(parameter) == (0 if tool == "snapshot_delete" else 1)
                if tool == "snapshot_restore":
                    verified = verified and self._current_snapshot(parameter)
                if not verified:
                    raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN)
                return {
                    "verified": True,
                    "snapshots": self._snapshot_records(names),
                    "state": self.status()["state"],
                }
            # vmrun acknowledges a request but does not expose live device link state.
            return {
                "verified": False,
                "dispatched": True,
                "effect": effect,
                "next_step": "Confirm the link or media inside the guest.",
            }
        except (Fault, OSError):
            raise Fault("OUTCOME_UNKNOWN", _UNCERTAIN) from None
