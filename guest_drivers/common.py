"""Desktop state and bounded actions shared by the two interactive guest drivers."""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field

from vmcontrol.errors import Fault

SENSITIVE = re.compile(
    r"\b(password|passcode|sign[ -]?in|log[ -]?in|authenticate|pin|otp|mfa|2fa|"
    r"verification code|security key|smart[ -]?card|confirm signature|sign document|"
    r"parola|şifre|sifre|oturum aç|mot de passe|connexion|authentification|code pin)\b",
    re.IGNORECASE,
)
_TOOLBAR_ROLES = {"button", "push_button", "link", "menu_item"}
_TOOLBAR_ACTION = re.compile(r"^\s*(?:sign[ -]?in|log[ -]?in|oturum aç|connexion)\s*$", re.IGNORECASE)


def require(condition, reason="Guest desktop could not be verified.", code="UNSUPPORTED_CAPABILITY"):
    if not condition:
        raise Fault(code, reason)


def sensitive(label):
    require(
        not SENSITIVE.search(label or ""),
        "Protected prompt requires human intervention.",
        "GUEST_LOCKED",
    )


def _check_element_label(role, name, editable, focused):
    if role in _TOOLBAR_ROLES and not editable and not focused and _TOOLBAR_ACTION.fullmatch(name or ""):
        return
    sensitive(name)


def opaque(*values):
    return hashlib.sha256(repr(values).encode()).hexdigest()[:32]


@dataclass
class View:
    window: int
    app: str
    bounds: tuple[int, int, int, int]
    revision: str
    elements: list = field(default_factory=list)
    objects: dict = field(default_factory=dict)

    def contains(self, x, y):
        left, top, width, height = self.bounds
        return left <= x < left + width and top <= y < top + height

    def add(self, obj, identity, role, name, bounds, editable, focused):
        _check_element_label(role, name, editable, focused)
        x, y, width, height = bounds
        if width <= 0 or height <= 0 or not self.contains(x + width // 2, y + height // 2):
            return
        element_id = opaque(self.window, identity, bounds, role, name)
        require(element_id not in self.objects, "Duplicate accessible identity.", "STALE_FRAME")
        self.objects[element_id] = obj
        self.elements.append(
            {
                "id": element_id,
                "role": role,
                "name": (name or "")[:128],
                "bounds": list(bounds),
                "editable": bool(editable),
                "focused": bool(focused),
            }
        )

    def find(self, key=None):
        matches = [e for e in self.elements if (e["id"] == key if key is not None else e["focused"])]
        require(len(matches) == 1, "Need one visible, current accessible target.", "STALE_FRAME")
        return matches[0]

    @property
    def focus(self):
        return opaque(self.window, self.app, self.revision, self.bounds, self.find()["id"])


class Desktop:
    def __init__(self, config):
        self.apps = config["apps"]
        self.session = str(config["session"])
        self.generation = secrets.token_hex(16)
        self.held = []
        self.last = None

    def displays(self):
        self._safe_session()
        return list(self._displays())

    def observe(self, display_id):
        self.last = None
        before = self._view(display_id)
        before.find()
        self._guard(before)
        image = self._capture(before.bounds)
        after = self._view(display_id)
        require(
            before.focus == after.focus and image.size == after.bounds[2:],
            "Desktop changed during capture.",
            "STALE_FRAME",
        )
        self.last = (display_id, after.focus)
        return image, {
            "display_id": display_id,
            "origin": list(after.bounds[:2]),
            "orientation": 0,
            "app": after.app,
            "focus": after.focus,
            "editable": after.find()["editable"],
            "protected": False,
            "modal": False,
            "elements": after.elements,
            "session": self.session,
            "generation": self.generation,
        }

    def _down(self, kind, value):
        # Even if the acknowledgement is lost, attempt to release the affected control.
        self.held.append((kind, value))
        self._event(kind, value, True)

    def release(self):
        self.last = None
        failed = []
        for kind, value in reversed(self.held):
            try:
                self._safe_session()
                self._event(kind, value, False)
            except Exception:  # noqa: BLE001 - attempt remaining releases before quarantining
                failed.append((kind, value))
        self.held = failed[::-1]
        if failed:
            raise Fault(
                "OUTCOME_UNKNOWN",
                "Guest input release could not be confirmed.",
                next_step="Quarantine input and have the guest operator check keys and buttons.",
            )

    def act(self, tool, args, check):
        require(not self.held, "A prior release failed.", "OUTCOME_UNKNOWN")
        require(self.last, "Capture a fresh frame before dispatch.", "STALE_FRAME")
        display, focus = self.last
        self.last = None
        view = self._view(display)
        require(
            view.focus == focus and display == args.get("display_id", display),
            "Guest display or input focus changed.",
            "STALE_FRAME",
        )
        self._idle()

        def guard():
            check()
            self._guard(view)

        try:
            if tool in {"pointer_move", "pointer_scroll", "pointer_click", "pointer_drag"}:
                self._pointer(view, guard, tool, args)
            elif tool in {"keyboard_press", "keyboard_chord"}:
                keys = args["keys"] if tool == "keyboard_chord" else [args["key"]]
                codes = [self._key(k.lower()) for k in keys]
                require(1 <= len(codes) <= 6 and len(set(codes)) == len(codes), "Invalid key sequence.")
                count = args.get("repeat", 1)
                interval = args.get("interval_ms", 0)
                require(
                    1 <= count <= 32 and 0 <= interval <= 500 and (count - 1) * interval <= 5000,
                    "Repeat timing exceeds guest limits.",
                )
                for i in range(count):
                    if i:
                        time.sleep(interval / 1000)
                        require(
                            self._view(display).focus == focus, "Guest focus changed.", "STALE_FRAME"
                        )
                    for code in codes:
                        guard()
                        self._down("key", code)
                    self.release()
            elif tool in {"keyboard_type", "ui_set_value", "ui_invoke"}:
                if tool != "keyboard_type":
                    require(args.get("element_id"), "Missing accessible identity.", "STALE_FRAME")
                target = view.find(None if tool == "keyboard_type" else args["element_id"])
                text = args["text"] if tool == "keyboard_type" else args.get("value", "")
                if tool != "ui_invoke":
                    require(
                        target["editable"]
                        and 1 <= len(text) <= 2048
                        and not re.search(r"[\x00-\x1f\x7f]", text),
                        "A verified editable control and valid text are required.",
                    )
                self._semantic(tool, view.objects[target["id"]], text, guard)
            else:
                raise Fault("UNSUPPORTED_CAPABILITY", "Unknown guest action.")
        finally:
            self.release()
        return {"dispatched": True, "verified": False}

    def _pointer(self, view, guard, tool, args):
        x, y = args["x"], args["y"]
        button = args.get("button", "left")
        count = args.get("count", 1)
        require(button in {"left", "middle", "right"} and count in {1, 2}, "Invalid click.")
        self._point(view, x, y)
        if tool == "pointer_drag":
            end_x, end_y, ms = args["to_x"], args["to_y"], args["duration_ms"]
            require(1 <= ms <= 5000, "Drag duration exceeds guest limits.")
            self._point(view, end_x, end_y)
        if tool == "pointer_scroll":
            require(1 <= abs(args["delta"]) <= 32, "Invalid scroll magnitude.")
        guard()
        self._move(x, y)
        if tool == "pointer_move":
            return
        if tool == "pointer_scroll":
            guard()
            self._at(x, y)
            self._scroll(args["delta"], guard)
            return
        for _ in range(count if tool == "pointer_click" else 1):
            guard()
            self._point(view, x, y)
            self._at(x, y)
            self._down("button", button)
            if tool == "pointer_drag":
                start = time.monotonic()
                previous = (x, y)
                while True:
                    t = min(1.0, (time.monotonic() - start) * 1000 / ms)
                    px, py = round(x + (end_x - x) * t), round(y + (end_y - y) * t)
                    guard()
                    self._at(*previous)
                    self._point(view, px, py)
                    self._move(px, py)
                    previous = (px, py)
                    if t == 1.0:
                        break
                    time.sleep(min(0.016, (1 - t) * ms / 1000))
            self.release()
