"""Only selected by the explicit offline configuration. No OS desktop APIs."""

import base64
import time

from PIL import Image, ImageDraw, ImageFont

from ..config import digest
from ..errors import Fault
from ..schema import LIFECYCLE

_POWER = {
    "start": ("stopped", "running"),
    "resume": ("suspended", "running"),
    "shutdown": ("running", "stopped"),
    "restart": ("running", "running"),
    "suspend": ("running", "suspended"),
    "force_off": ("running", "stopped"),
    "force_reset": ("running", "running"),
}
_PKI_CODE = "PKI-407"
_PKI_TIMESTAMP = "2026-04-12T10:15:00Z"
_LDAP_TIMESTAMP = "2026-04-12T10:15:08+00:00"
_PKI_STATUS_TEXT = f"Enrollment status: {_PKI_CODE} {_PKI_TIMESTAMP}"


class Fake:
    def __init__(self, target):
        self.target = target
        self.state = "running"
        self.generation = 1
        self.isolated = True
        self.events = []
        self.event_log = []
        self.held = []
        self.text = ""
        self.selected = None
        self.pki_mode = any(app.casefold() == "pki-enroll.exe" for app in target.get("apps", []))
        self.pki_status_loaded = False
        self.focus = "PKI Lab Enrollment Status" if self.pki_mode else "editor"
        self.protected = False
        self.modal = False
        self.size = (1600, 900)
        self.snapshots = []
        self.current_snapshot = None
        self.devices = {"nic-1": False, "cd-1": False}
        self.fail = None
        self.files = {}

    def status(self):
        blockers = []
        if not self.isolated:
            blockers.append("Simulated VM isolation is disabled.")
        return {
            "state": self.state,
            "guest_ready": self.state == "running",
            "isolation": self.isolated,
            "generation": str(self.generation),
            "blockers": blockers,
            "version": "offline-1",
            "arch": "simulated",
            "capabilities": sorted(LIFECYCLE | {"device_list", "snapshot_list"}),
        }

    def _snapshot_records(self):
        return [
            {
                "name": name,
                "current": name == self.current_snapshot,
                "ambiguous": self.snapshots.count(name) > 1,
            }
            for name in self.snapshots
        ]

    def perform(self, tool, args, check, progress):
        check()
        if self.fail == "perform_timeout":
            raise TimeoutError
        if self.fail == "perform_disconnect":
            raise ConnectionError
        if tool == "snapshot_list":
            return {"snapshots": self._snapshot_records()}
        if tool == "device_list":
            approved = set(self.target.get("approved_nics", ["nic-1"]))
            return {
                "devices": [
                    {
                        "device_id": k,
                        "kind": "nic" if k.startswith("nic") else "iso",
                        "connected": v,
                        "ownership": "virtual",
                        "effect": "guest network" if k.startswith("nic") else "virtual media",
                        "allowlisted": k in approved if k.startswith("nic") else True,
                    }
                    for k, v in self.devices.items()
                ]
            }
        progress(20)
        if tool == "vm_power":
            required, expected = _POWER[args["action"]]
            if self.state != required:
                raise Fault("UNSUPPORTED_CAPABILITY", f"This action requires a {required} VM.")
            if args["action"] in ("start", "resume") and not self.isolated:
                raise Fault("HOST_INTERFERENCE_RISK", "Resolve VM isolation blockers before start.")
            self.state = expected
        elif tool.startswith("snapshot_"):
            name = args["name"]
            if tool == "snapshot_create" and name not in self.snapshots:
                self.snapshots.append(name)
                self.current_snapshot = name
            elif name in self.snapshots and tool == "snapshot_delete":
                self.snapshots.remove(name)
                if self.current_snapshot == name:
                    self.current_snapshot = self.snapshots[-1] if self.snapshots else None
            elif name in self.snapshots and tool == "snapshot_restore":
                self.current_snapshot = name
            else:
                raise Fault("POLICY_DENIED", "Snapshot precondition failed.")
        else:
            device = args["device_id"]
            if device not in self.devices or (tool.startswith("iso_") and device != "cd-1"):
                raise Fault("HOST_INTERFERENCE_RISK", "Only simulated virtual devices allowed.")
            if tool == "iso_mount":
                allowed_isos = self.target.get("isos")
                if allowed_isos is not None and args["iso_id"] not in allowed_isos:
                    raise Fault("POLICY_DENIED", "ISO is not enrolled.")
            self.devices[device] = tool in {"device_connect", "iso_mount"}
        self.generation += 1
        progress(100)
        return {"verified": True, "state": self.state, "simulated": True}

    def health(self):
        return {
            "session": "interactive",
            "generation": str(self.generation),
            "displays": ["display-0", "display-1"],
            "desktop": True,
            "architecture": "simulated",
            "unicode": True,
            "accessibility": True,
        }

    def _observe_pki(self, display_id):
        img = Image.new("RGB", self.size, "#193042")
        d = ImageDraw.Draw(img)
        font = ImageFont.load_default(size=23)
        d.text(
            (70, 55),
            self.target["label"] + "   /   " + display_id + "   /   PKI LAB SIMULATION",
            fill="white",
            font=font,
        )
        d.rounded_rectangle((64, 112, self.size[0] - 64, self.size[1] - 64), 12, "#f1f5f9")
        d.text((95, 140), "PKI Lab Enrollment Status", fill="#0f172a", font=font)
        buttons = [
            ("btn-status", "Status", (95, 200, 180, 44), "#0891b2"),
            ("btn-submit", "Submit Enrollment", (300, 200, 240, 44), "#64748b"),
            ("btn-sign", "Sign Certificate", (565, 200, 240, 44), "#64748b"),
        ]
        ox = 0 if display_id == "display-0" else -self.size[0]
        elements = []
        for idx, (eid, label, (bx, by, bw, bh), color) in enumerate(buttons):
            d.rectangle((bx, by, bx + bw, by + bh), fill=color, outline="#0f172a", width=2)
            d.text((bx + 14, by + 10), label, fill="white", font=font)
            elements.append(
                {
                    "id": eid,
                    "role": "button",
                    "name": label,
                    "bounds": [bx + ox, by, bw, bh],
                    "editable": False,
                    "focused": idx == 0,
                }
            )
        if self.pki_status_loaded:
            d.rectangle((95, 280, 820, 340), fill="white", outline="#0891b2", width=2)
            d.text((112, 298), f"{_PKI_CODE} {_PKI_TIMESTAMP}", fill="#0f172a", font=font)
            elements.append(
                {
                    "id": "txt-status",
                    "role": "text",
                    "name": _PKI_STATUS_TEXT,
                    "bounds": [95 + ox, 280, 725, 60],
                    "editable": False,
                    "focused": False,
                }
            )
        return img, {
            "display_id": display_id,
            "origin": [ox, 0],
            "orientation": 0,
            "app": "pki-enroll.exe",
            "focus": self.focus,
            "editable": False,
            "protected": self.protected,
            "modal": self.modal,
            "elements": elements,
            "session": "interactive",
            "generation": str(self.generation),
            "evidence": {
                "value": f"{_PKI_CODE} {_PKI_TIMESTAMP}" if self.pki_status_loaded else "",
                "selection": "",
            },
        }

    def observe(self, display_id, check=lambda: None):
        check()
        if self.fail == "timeout":
            raise Fault("TIMEOUT", "Synthetic observation timeout.", True)
        if self.fail == "observe_disconnect":
            raise ConnectionError
        if display_id not in self.health()["displays"]:
            raise Fault("SESSION_MISMATCH", "Display not enrolled.")
        if self.pki_mode:
            return self._observe_pki(display_id)
        img = Image.new("RGB", self.size, "#193042")
        d = ImageDraw.Draw(img)
        font = ImageFont.load_default(size=23)
        d.text(
            (70, 55),
            self.target["label"] + "   /   " + display_id + "   /   SIMULATION",
            fill="white",
            font=font,
        )
        d.rounded_rectangle((64, 112, self.size[0] - 64, self.size[1] - 64), 12, "#f1f5f9")
        d.text((105, 148), "Editor", fill="#374151", font=font)
        d.rectangle(
            (95, 208, self.size[0] - 95, 345),
            fill="white",
            outline="#0891b2" if self.focus == "editor" else "#888888",
            width=3,
        )
        max_chars = max(0, (self.size[0] - 228) // 14)
        if self.selected:
            i, j = self.selected
            ci, cj = max(0, min(i, max_chars)), max(0, min(j, max_chars))
            if cj > ci:
                d.rectangle((114 + ci * 14, 239, 114 + cj * 14, 269), fill="#93c5fd")
        for i, c in enumerate(self.text[:max_chars]):
            d.text((114 + i * 14, 240), c, fill="#0f172a", font=font)
        ox = 0 if display_id == "display-0" else -self.size[0]
        element = {
            "id": "edit",
            "role": "text",
            "name": "Editor",
            "bounds": [95 + ox, 208, self.size[0] - 190, 137],
            "editable": True,
            "focused": self.focus == "editor",
        }
        return img, {
            "display_id": display_id,
            "origin": [ox, 0],
            "orientation": 0,
            "app": "demo-editor",
            "focus": self.focus,
            "editable": self.focus == "editor",
            "protected": self.protected,
            "modal": self.modal,
            "elements": [element],
            "session": "interactive",
            "generation": str(self.generation),
            "evidence": {
                "value": self.text,
                "selection": self.text[slice(*self.selected)] if self.selected else "",
            },
        }

    def _apply_key_press(self, key: str):
        if key == "backspace":
            if self.selected:
                i, j = self.selected
                self.text = self.text[:i] + self.text[j:]
                self.selected = None
            elif self.text:
                self.text = self.text[:-1]
        elif key == "delete":
            if self.selected:
                i, j = self.selected
                self.text = self.text[:i] + self.text[j:]
                self.selected = None
        elif key in {"left", "right", "home", "end", "up", "down", "esc", "escape"}:
            self.selected = None
        elif key == "space":
            i, j = self.selected or (len(self.text), len(self.text))
            self.text = self.text[:i] + " " + self.text[j:]
            self.selected = None
        elif len(key) == 1 and key.isascii() and key.isalnum():
            i, j = self.selected or (len(self.text), len(self.text))
            self.text = self.text[:i] + key + self.text[j:]
            self.selected = None

    def act(self, tool, args, check):
        check()
        if self.fail == "act_timeout":
            raise Fault("TIMEOUT", "Synthetic action timeout.", True)
        try:
            if tool in {"pointer_drag", "keyboard_chord"}:
                self.held.append(tool)
                if self.fail == "disconnect":
                    raise ConnectionError
                deadline = time.monotonic() + args.get("duration_ms", 0) / 1000
                while time.monotonic() < deadline:
                    check()
                    time.sleep(0.01)
            elif self.fail == "disconnect":
                raise ConnectionError
            check()
            self.events.append((self.target["uuid"], tool))
            self.event_log.append(
                {
                    "vm": self.target["uuid"],
                    "tool": tool,
                    "display_id": args.get("display_id"),
                    "args": {
                        k: v
                        for k, v in args.items()
                        if k not in {"session_id", "frame_id", "action_id", "vm_id"}
                    },
                }
            )
            if self.pki_mode:
                if tool == "ui_invoke" and args.get("element_id") == "btn-status":
                    self.pki_status_loaded = True
                elif tool == "pointer_click":
                    lx = args["x"] % self.size[0]
                    if 95 <= lx < 275 and 200 <= args["y"] < 244:
                        self.pki_status_loaded = True
            else:
                if tool == "pointer_click":
                    lx = args["x"] % self.size[0]
                    self.focus = (
                        "editor"
                        if (95 <= lx <= self.size[0] - 95 and 208 <= args["y"] <= 345)
                        else "toolbar"
                    )
                    self.selected = None
                    if self.focus == "editor" and args["count"] == 2 and self.text:
                        i = min(max(0, (lx - 114) // 14), len(self.text) - 1)
                        start = self.text.rfind(" ", 0, i) + 1
                        end = (self.text + " ").find(" ", i)
                        if end < start:
                            end = len(self.text)
                        self.selected = (start, end)
                if tool == "ui_invoke":
                    self.focus = "editor"
                if tool in ("keyboard_type", "ui_set_value"):
                    i, j = self.selected or (len(self.text), len(self.text))
                    self.text = (
                        args["value"]
                        if tool == "ui_set_value"
                        else self.text[:i] + args["text"] + self.text[j:]
                    )
                    self.selected = None
                if tool == "keyboard_press":
                    key = args["key"].lower()
                    for _ in range(args.get("repeat", 1)):
                        self._apply_key_press(key)
                if tool == "keyboard_chord":
                    chord = "+".join(args["keys"]).lower()
                    if chord == "ctrl+a":
                        self.selected = (0, len(self.text))
                    elif chord in {"ctrl+left", "ctrl+right"}:
                        self.selected = None
                    elif chord in {"ctrl+shift+left", "ctrl+shift+right"} and self.text:
                        self.selected = (0, len(self.text))
                if tool == "pointer_drag":
                    bounds = sorted(
                        min(len(self.text), max(0, (args[k] % self.size[0] - 114) // 14))
                        for k in ("x", "to_x")
                    )
                    self.selected = tuple(bounds)
            if self.fail == "lost_ack":
                raise TimeoutError
            return {"dispatched": True, "verified": False}
        finally:
            self.release()

    def release(self):
        if self.fail == "release_fail" and self.held:
            raise Fault("OUTCOME_UNKNOWN", "Synthetic release confirmation failed.")
        self.held.clear()

    def file_stamp(self, file_id, check):
        check()
        if file_id not in self.files:
            return "absent"
        return digest(self.files[file_id].encode("ascii"))

    def task(self, tool, args, check):
        check()
        if tool == "guest_run_profile":
            profile = args["profile"]
            if profile == "editor":
                self.focus = "editor"
                return {
                    "simulated": True,
                    "session": "interactive",
                    "profile": "editor",
                    "timestamp": _PKI_TIMESTAMP,
                    "dispatched": True,
                    "verified": False,
                }
            if profile == "system":
                return {
                    "simulated": True,
                    "session": "guest-user",
                    "profile": "system",
                    "timestamp": _PKI_TIMESTAMP,
                    "system": "SimulatedOS",
                    "architecture": "simulated",
                }
            if profile == "pki_status":
                return {
                    "simulated": True,
                    "session": "guest-user",
                    "profile": "pki_status",
                    "code": _PKI_CODE,
                    "timestamp": _PKI_TIMESTAMP,
                }
            if profile == "ldap_status":
                return {
                    "simulated": True,
                    "session": "guest-user",
                    "profile": "ldap_status",
                    "service": args["parameters"]["service"],
                    "status": "active",
                    "timestamp": _LDAP_TIMESTAMP,
                }
            raise Fault("UNSUPPORTED_CAPABILITY", "Unknown simulated profile.")
        if tool == "guest_file_upload":
            if args["file_id"] in self.files and not args["overwrite"]:
                raise Fault("APPROVAL_REQUIRED", "Existing file. Explicit overwrite needs approval.")
            if args["overwrite"] and args.get("expected") != self.file_stamp(args["file_id"], check):
                raise Fault("SESSION_MISMATCH", "Simulated file changed.")
            raw = base64.b64decode(args["data"], validate=True)
            self.files[args["file_id"]] = args["data"]
            return {"transferred": True, "bytes": len(raw)}
        if args["file_id"] not in self.files:
            raise Fault("UNSUPPORTED_CAPABILITY", "Staging file absent.")
        return {"data": self.files[args["file_id"]]}
