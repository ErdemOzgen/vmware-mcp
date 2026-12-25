"""Private, serial guest RPC server. Never imported by the host MCP package."""

import base64
import io
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import time
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path

from pydantic import Field, ValidationError, model_validator

from vmcontrol.channel import MAX_NATIVE, context, observation_id, pin, receive, send
from vmcontrol.config import Digest, FileId, Port, Strict, private, private_address
from vmcontrol.errors import Fault
from vmcontrol.schema import GUI, TOOLS, Id
from vmcontrol.staging import file_stamp, read_file, write_file

_ALLOWED_EDITORS = {
    "notepad.exe",
    "mousepad",
    "gedit",
    "kate",
    "xed",
    "leafpad",
    "gnome-text-editor",
}


class Enrollment(Strict):
    uuid: str
    session: str
    display: str = ""
    apps: list[str]
    host: str
    port: Port
    ca: str
    cert: str
    key: str
    fingerprint: Digest
    editor: str | None = None
    profiles: list[Id] = Field(default_factory=list)
    staging: str | None = None
    files: list[FileId] = Field(default_factory=list)
    pki_status: str | None = None
    services: list[Id] = Field(default_factory=list)
    displays: list[Id] = Field(default_factory=lambda: ["display-0"])

    @model_validator(mode="after")
    def pinned(self):
        private_address(self.host)
        if str(uuid.UUID(self.uuid)) != self.uuid or not uuid.UUID(self.uuid).int:
            raise ValueError("Provide the nonzero canonical guest UUID.")
        if (
            not self.displays
            or not self.session
            or not all(Path(p).is_absolute() for p in (self.ca, self.cert, self.key))
        ):
            raise ValueError("Specify session, displays and absolute local certificate paths.")
        return self


def identity():
    try:
        if sys.platform == "win32":
            sys.coinit_flags = 0
            from comtypes.client import CoGetObject

            wmi = CoGetObject("winmgmts:")
            (row,) = wmi.ExecQuery("SELECT Vendor, UUID FROM Win32_ComputerSystemProduct")
            # The early-bound WMI interface exposes product data via ISWbemPropertySet.
            vendor = row.Properties_.Item("Vendor").Value
            value = row.Properties_.Item("UUID").Value
        elif sys.platform == "linux":
            dmi = Path("/sys/class/dmi/id")
            vendor = (dmi / "sys_vendor").read_text().strip()
            try:
                value = (dmi / "product_uuid").read_text().strip()
            except PermissionError:
                raise Fault(
                    "VM_NOT_ALLOWED",
                    "Cannot read /sys/class/dmi/id/product_uuid as non-root user. "
                    "Grant 0440 root:<group> read access via a guest udev rule instead of running as root.",
                ) from None
        else:
            raise ValueError
        if vendor.lower() not in ("vmware, inc.", "vmware, inc", "vmware") or not uuid.UUID(value).int:
            raise ValueError
        return str(uuid.UUID(value))
    except Fault:
        raise
    except Exception:  # noqa: BLE001 - prevent OS and driver errors entering the wire
        raise Fault(
            "VM_NOT_ALLOWED", "Cannot attest VMware DMI vendor and readable BIOS UUID in this guest."
        ) from None


def now():
    return datetime.now(UTC).isoformat()


def _systemctl_path() -> str:
    for candidate in ("/usr/bin/systemctl", "/bin/systemctl"):
        if Path(candidate).is_file():
            return candidate
    return "/usr/bin/systemctl"


def _allowed_editor_path(raw_path: str, enrolled_apps: list[str]) -> Path:
    p = Path(raw_path)
    if sys.platform == "win32":
        app_match = p.name.casefold() in {a.casefold() for a in enrolled_apps}
    else:
        app_match = p.name in enrolled_apps
    if not p.is_absolute() or not app_match or p.name.lower() not in _ALLOWED_EDITORS:
        raise Fault("POLICY_DENIED", "Only an approved guest editor may be launched.")
    if p.is_junction():
        raise Fault("POLICY_DENIED", "Only an approved guest editor may be launched.")
    if p.is_symlink():
        try:
            resolved = p.resolve(strict=True)
            if (
                not resolved.is_file()
                or resolved.name.lower() not in _ALLOWED_EDITORS
                or (os.name != "nt" and resolved.stat().st_mode & 0o022)
            ):
                raise ValueError
        except (OSError, ValueError):
            raise Fault("POLICY_DENIED", "Only an approved guest editor may be launched.") from None
    return p


def native_action(tool, args, meta, size):
    """Apply the closed schema again, accounting for signed multi-monitor origins."""
    if tool not in GUI or args.get("display_id") != meta["display_id"]:
        raise Fault("POLICY_DENIED", "Action or display outside enrollment.")
    adjusted = dict(args)
    native = {}
    if tool.startswith("pointer_"):
        if args.get("coordinate_space") != "native_guest_pixels":
            raise Fault("POLICY_DENIED", "Use mapped guest pixels.")
        native["coordinate_space"] = args["coordinate_space"]
        adjusted["coordinate_space"] = "returned_image_pixels"
        for prefix in ["", "to_"] if tool == "pointer_drag" else [""]:
            for i, axis in enumerate(("x", "y")):
                key = prefix + axis
                value = args.get(key)
                if type(value) is not int or not 0 <= value - meta["origin"][i] < size[i]:
                    raise Fault("POLICY_DENIED", "Point outside guest display.")
                native[key] = value
                adjusted[key] = value - meta["origin"][i]
    try:
        cleaned = TOOLS[tool][0].model_validate(adjusted).model_dump()
    except ValidationError:
        raise Fault("POLICY_DENIED", "Guest action failed schema validation.") from None
    return cleaned | native


class Service:
    def __init__(self, cfg):
        self.cfg = cfg
        self.verify()
        self.generation = secrets.token_hex(18)
        self.desktop = None
        self.blocker = None
        self._ensure_desktop()

    def _ensure_desktop(self):
        if self.desktop is not None:
            return self.desktop
        try:
            from guest_drivers import open_desktop

            desktop = open_desktop(self.cfg)
            desktop.generation = self.generation
            self.desktop = desktop
            self.blocker = None
        except Fault as e:
            self.blocker = e.message
        except Exception:  # noqa: BLE001 - prevent OS and driver errors entering the wire
            self.blocker = "Guest display dependencies or accessibility services unavailable."
        return self.desktop

    def verify(self):
        if identity() != self.cfg["uuid"]:
            raise Fault("VM_NOT_ALLOWED", "BIOS UUID mismatch. Re-enroll after cloning.")

    def health(self):
        displays = []
        desktop = self._ensure_desktop()
        blocker = self.blocker
        if desktop:
            try:
                displays = [d for d in desktop.displays() if d in self.cfg["displays"]]
            except Fault as e:
                blocker = e.message
            except Exception:  # noqa: BLE001 - prevent OS and driver errors entering the wire
                blocker = "Cannot validate guest session."
        return {
            "session": self.cfg["session"],
            "displays": displays,
            "generation": self.generation,
            "desktop": bool(displays),
            "architecture": platform.machine(),
            "profiles": [
                name
                for name in self.cfg.get("profiles", [])
                if name in {"system", "pki_status", "ldap_status", "editor"}
                and (name != "editor" or bool(desktop and self.cfg.get("editor")))
                and (name != "pki_status" or bool(self.cfg.get("pki_status")))
                and (name != "ldap_status" or bool(sys.platform == "linux" and self.cfg.get("services")))
            ],
            "files": self.cfg.get("files", []) if self.cfg.get("staging") else [],
            "apps": self.cfg.get("apps", []),
            "platform": f"{platform.system()} {platform.release()}",
            "unicode": bool(displays),
            "accessibility": bool(displays),
            "blocker": blocker,
        }

    def task(self, tool, args, check, mark_partial=lambda: None):
        c = self.cfg
        if tool == "guest_run_profile":
            profile = args["profile"]
            if profile not in c["profiles"]:
                raise Fault("POLICY_DENIED", "Disabled profile.")
            base = {"profile": profile, "timestamp": now(), "session": "guest-user"}
            if profile == "system":
                return dict(base, architecture=platform.machine(), system=platform.system())
            if profile == "editor" and self._ensure_desktop() and c.get("editor"):
                p = _allowed_editor_path(c["editor"], c["apps"])
                self.desktop._safe_session()
                check()
                mark_partial()
                subprocess.Popen(
                    [str(p)],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                )
                return dict(base, session=c["session"], dispatched=True, verified=False)
            if profile == "ldap_status" and sys.platform == "linux":
                service = args["parameters"]["service"]
                if service not in c["services"]:
                    raise Fault("POLICY_DENIED", "Service not authorized.")
                check()
                cmd = subprocess.run(
                    [
                        _systemctl_path(),
                        "--no-pager",
                        "--no-ask-password",
                        "is-active",
                        service + ".service",
                    ],
                    shell=False,
                    check=False,
                    timeout=3,
                    stdin=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                )
                status = cmd.stdout.strip()
                return dict(
                    base,
                    service=service,
                    status=status.decode()
                    if status in {b"active", b"inactive", b"activating", b"failed"}
                    else "unknown",
                )
            if profile == "pki_status" and c.get("pki_status"):
                p = Path(c["pki_status"])
                if p.is_absolute() and p.resolve() == p and p.is_file() and p.stat().st_size <= 128:
                    match = re.fullmatch(
                        r"(PKI-[0-9]{3,6}) (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\s?", p.read_text()
                    )
                    if match:
                        return dict(base, code=match[1], timestamp=match[2])
            raise Fault("UNSUPPORTED_CAPABILITY", "Missing guest profile prerequisites.")
        if not c.get("staging") or args["file_id"] not in c["files"]:
            raise Fault("POLICY_DENIED", "File not enrolled.")
        root = Path(c["staging"])
        check()
        if tool == "guest_file_upload":
            return write_file(
                root, args["file_id"], args["data"], args["overwrite"], args.get("expected")
            )
        if tool == "guest_file_download":
            return {"data": read_file(root, args["file_id"])}
        raise Fault("POLICY_DENIED", "Unknown file operation.")

    def handle(self, conn):
        pin(conn, self.cfg["fingerprint"], self.cfg["uuid"])
        self.verify()
        send(
            conn,
            {"uuid": self.cfg["uuid"], "session": self.cfg["session"], "generation": self.generation},
        )
        req = receive(conn)
        partial = False
        last = 0

        def ping():
            nonlocal last
            if time.monotonic() - last > 0.035:
                send(conn, {"guard": True})
                if receive(conn) != {"proceed": True}:
                    raise ConnectionError
                last = time.monotonic()

        def mark_partial():
            nonlocal partial
            partial = True

        def act_guard():
            ping()
            mark_partial()

        try:
            if req["generation"] != self.generation:
                raise Fault("SESSION_MISMATCH", "Generation changed.")
            method, p = req["method"], req["params"]
            if method == "health":
                result = self.health()
            elif method == "file_stamp":
                if not self.cfg.get("staging") or p["file_id"] not in self.cfg["files"]:
                    raise Fault("POLICY_DENIED", "Verify both staging allowlists.")
                result = {"stamp": file_stamp(Path(self.cfg["staging"]), p["file_id"])}
            elif method == "task":
                tool, args = p["tool"], dict(p["args"])
                if tool not in ("guest_file_upload", "guest_file_download", "guest_run_profile"):
                    raise ValueError
                data = args.pop("data", None)
                expected = args.pop("expected", None)
                args = TOOLS[tool][0].model_validate(args).model_dump()
                if tool == "guest_file_upload":
                    args["data"] = data
                    args["expected"] = expected
                result = self.task(tool, args, ping, mark_partial)
            elif method in ("observe", "act") and self._ensure_desktop():
                display = p["display_id"] if method == "observe" else p["args"]["display_id"]
                if display not in self.cfg["displays"]:
                    raise Fault("SESSION_MISMATCH", "Display not enrolled.")
                img, meta = self.desktop.observe(display)
                if img.width * img.height > MAX_NATIVE:
                    raise Fault("POLICY_DENIED", "Display too large.")
                if method == "observe":
                    buff = io.BytesIO()
                    img.save(buff, format="PNG", compress_level=2)
                    result = {"png": base64.b64encode(buff.getvalue()).decode(), "meta": meta}
                else:
                    if observation_id(meta, img.size) != p["baseline"]:
                        raise Fault("STALE_FRAME", "Target changed.")
                    args = native_action(p["tool"], p["args"], meta, img.size)
                    try:
                        result = self.desktop.act(p["tool"], args, act_guard)
                    finally:
                        self.desktop.release()
            else:
                raise Fault("UNSUPPORTED_CAPABILITY", "Desktop unavailable.")
            send(conn, {"result": result})
        except Fault as exc:
            send(conn, {"error": exc.code, "partial": partial})
        except Exception:  # noqa: BLE001 - prevent OS/driver errors from crashing the daemon
            with suppress(Exception):
                send(
                    conn,
                    {
                        "error": "OUTCOME_UNKNOWN" if partial else "UNSUPPORTED_CAPABILITY",
                        "partial": partial,
                    },
                )


def serve(path: Path):
    if not path.is_absolute():
        raise Fault("POLICY_DENIED", "Use an absolute guest enrollment path.")
    private(path.parent, True)
    config = Enrollment.model_validate_json(private(path).read_bytes()).model_dump(exclude_none=True)
    addr = private_address(config["host"])
    ctx = context(config, server=True)
    service = Service(config)
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family) as sock:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((addr, config["port"]))
        sock.listen(4)
        while True:
            raw, _ = sock.accept()
            with raw:
                raw.settimeout(4)
                with suppress(Exception), ctx.wrap_socket(raw, server_side=True) as conn:
                    service.handle(conn)
