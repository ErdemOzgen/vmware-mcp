"""Private, explicitly bound RFB 3.8 inside an operator-provided mTLS gateway.

There is no listener, discovery, clipboard implementation, viewer, native console
ticket or unencrypted fallback in this adapter. Use one instance per lease.
"""

from __future__ import annotations

import os
import secrets
import socket
import struct
import time
from typing import Annotated

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from PIL import Image, ImageChops
from pydantic import Field

from vmcontrol.channel import MAX_NATIVE, Helper, context, pin
from vmcontrol.config import Endpoint
from vmcontrol.errors import Fault
from vmcontrol.schema import GUI, Id


class Console(Endpoint):
    desktop_name: Annotated[str, Field(min_length=1, max_length=256)]
    verified_build: Annotated[str, Field(min_length=1, max_length=128)]
    password_env: Id | None = None
    password_ref: Annotated[str, Field(min_length=1, max_length=256)] | None = None
    binding_verified: bool = False
    input: bool = False


VERSION = b"RFB 003.008\n"
PIXEL_FORMAT = struct.pack("!B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
RAW_ONLY = struct.pack("!BBHi", 2, 0, 1, 0)
MODIFIERS = {
    "shift": 0xFFE1,
    "ctrl": 0xFFE3,
    "control": 0xFFE3,
    "alt": 0xFFE9,
    "altgr": 0xFE03,
    "meta": 0xFFEB,
    "super": 0xFFEB,
}
KEYS = {
    "backspace": 0xFF08,
    "tab": 0xFF09,
    "enter": 0xFF0D,
    "esc": 0xFF1B,
    "escape": 0xFF1B,
    "space": 32,
    "home": 0xFF50,
    "left": 0xFF51,
    "up": 0xFF52,
    "right": 0xFF53,
    "down": 0xFF54,
    "pageup": 0xFF55,
    "pagedown": 0xFF56,
    "end": 0xFF57,
    "insert": 0xFF63,
    "delete": 0xFFFF,
    "dead_grave": 0xFE50,
    "dead_acute": 0xFE51,
    "dead_circumflex": 0xFE52,
    "dead_tilde": 0xFE53,
    "dead_diaeresis": 0xFE57,
    **{f"f{i}": 0xFFBD + i for i in range(1, 13)},
    **{c: ord(c) for c in "abcdefghijklmnopqrstuvwxyz0123456789"},
}


def _require(test, message, code="UNSUPPORTED_CAPABILITY"):
    if not test:
        raise Fault(code, message)


def _secret(cfg: Console) -> str:
    if cfg.password_ref:
        from vmcontrol.config import resolve_secret

        try:
            return resolve_secret(cfg.password_ref)
        except Fault:
            return ""
    if not cfg.password_env:
        return ""
    try:
        from vmcontrol.config import resolve_secret

        return resolve_secret(cfg.password_env)
    except ImportError:
        return os.environ.get(cfg.password_env, "")
    except Fault:
        return ""


def _response(password, challenge):
    # Legacy VNC wire convention, used only inside authenticated TLS.
    key = bytes(int(f"{byte:08b}"[::-1], 2) for byte in password)
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return enc.update(challenge) + enc.finalize()


def _same_frame(a: Image.Image, b: Image.Image) -> bool:
    """Compare console and witness frames while tolerating blinking carets and taskbar clock ticks."""
    if a.size != b.size:
        return False
    box = ImageChops.difference(a, b).getbbox()
    if box is None:
        return True
    x0, y0, x1, y1 = box
    w, h = a.size
    bw, bh = x1 - x0, y1 - y0
    # Blinking text caret (standard or HiDPI)
    if w >= 64 and h >= 64 and bw <= 6 and 5 <= bh <= 96:
        return True
    # Small top/bottom panel clock tick on a real desktop display
    return bool(w >= 320 and h >= 200 and (y1 <= 48 or y0 >= h - 64) and bw <= 180 and bh <= 48)


def _focus_invariant(meta: dict, size: tuple[int, int]) -> tuple:
    return (
        size,
        meta.get("session"),
        meta.get("generation"),
        meta.get("display_id"),
        tuple(meta.get("origin", ())),
        meta.get("orientation"),
        meta.get("app"),
        meta.get("focus"),
        bool(meta.get("modal")),
        bool(meta.get("protected")),
    )


class RFB:
    def __init__(self, target: dict, helper: Helper | None = None):
        try:
            self.cfg = Console.model_validate(target["console"])
        except (ValueError, KeyError):
            raise Fault(
                "POLICY_DENIED", "Invalid console enrollment. Check certificate and binding fields."
            ) from None
        _require(
            self.cfg.binding_verified and self.cfg.displays == ["display-0"],
            "Verify one dedicated VM console, its unique desktop name and its single display.",
            "HOST_INTERFERENCE_RISK",
        )
        _require(
            not self.cfg.input or (helper and target.get("isolation_verified") is True),
            "Console input needs verified guest isolation and the enrolled focus helper.",
            "HOST_INTERFERENCE_RISK",
        )
        self.target = target
        self.helper = helper
        self.sock = None
        self.bound = False
        self.last = None
        self.generation = None
        self.guest_generation = None
        self.submitted = False

    def bind(self, version: str):
        self.bound = version == self.cfg.verified_build and version.lower() not in (
            "unknown",
            "unavailable",
        )
        if not self.bound:
            self.release()
            raise Fault(
                "SESSION_MISMATCH", "Verify RFB support and re-enroll this exact provider build."
            )

    def _read(self, n):
        data = bytearray()
        while len(data) < n:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self.sock.settimeout(min(3, remaining))
            chunk = self.sock.recv(min(n - len(data), 65536))
            if not chunk:
                raise ConnectionError
            data.extend(chunk)
        return bytes(data)

    def _connect(self):
        cfg = self.cfg
        password = _secret(cfg)
        _require(
            len(password) == 8 and password.isascii() and password.isprintable(),
            "Provision a separate eight-character ASCII VNC secret via the configured reference.",
        )
        ctx = context(cfg.model_dump())
        with socket.create_connection((cfg.host, cfg.port), timeout=3) as raw:
            self.sock = ctx.wrap_socket(raw, server_hostname=cfg.server_name)
        pin(self.sock, cfg.fingerprint)
        identities = [v for k, v in self.sock.getpeercert().get("subjectAltName", ()) if k == "URI"]
        _require(
            identities == ["urn:uuid:" + self.target["uuid"]],
            "Gateway certificate must identify exactly this guest UUID.",
            "SESSION_MISMATCH",
        )
        self.deadline = time.monotonic() + 6
        _require(self._read(12) == VERSION, "This console requires RFB 3.8.")
        self.sock.sendall(VERSION)
        types = self._read(self._read(1)[0])
        _require(
            b"\x02" in types and b"\x01" not in types,
            "Only an authenticated VNC upstream (no unauthenticated type) may be used.",
            "HOST_INTERFERENCE_RISK",
        )
        self.sock.sendall(b"\x02")
        self.sock.sendall(_response(password.encode("ascii"), self._read(16)))
        _require(self._read(4) == bytes(4), "Console credentials rejected.", "POLICY_DENIED")
        self.sock.sendall(b"\x01")  # shared, never disconnect a previous viewer
        w, h, n = struct.unpack("!HH16xI", self._read(24))
        _require(
            0 < w * h <= MAX_NATIVE and 0 < n <= 1024, "Unsupported console greeting or resolution."
        )
        _require(
            self._read(n) == cfg.desktop_name.encode("utf-8"),
            "Console name differs from enrollment.",
            "SESSION_MISMATCH",
        )
        self.size = (w, h)
        self.sock.sendall(PIXEL_FORMAT + RAW_ONLY)
        self.generation = secrets.token_hex(18)

    def health(self):
        _require(self.bound, "Compare the console build with a fresh management status first.")
        try:
            if self.sock is None:
                self._connect()
            if self.cfg.input:
                health = self.helper.health()
                _require(
                    health["desktop"]
                    and health["session"] == self.cfg.session
                    and health["displays"] == ["display-0"]
                    and self.guest_generation in (None, health["generation"]),
                    "Enroll the same single interactive display and current guest session.",
                    "SESSION_MISMATCH",
                )
                self.guest_generation = health["generation"]
            else:
                health = {
                    "session": self.cfg.session,
                    "displays": ["display-0"],
                    "desktop": True,
                    "unicode": False,
                    "accessibility": False,
                    "architecture": "unverified",
                    "blocker": "Observation only. Paired input is disabled.",
                }
            return dict(health, generation=self.generation, input=self.cfg.input)
        except Exception as exc:
            self.release()
            if isinstance(exc, Fault):
                raise
            raise Fault(
                "UNSUPPORTED_CAPABILITY", "Check RFB gateway trust, credentials and protocol."
            ) from None

    def _frame(self, check):
        # Collect non-incremental Raw updates until the full frame is covered or deadline expires.
        overall_deadline = time.monotonic() + 6
        self.deadline = overall_deadline
        check()
        self.sock.sendall(struct.pack("!BBHHHH", 3, 0, 0, 0, *self.size))
        frame = Image.new("RGB", self.size)
        coverage = Image.new("L", self.size)
        remaining = self.size[0] * self.size[1]
        rects = 0
        got_update = False
        while True:
            check()
            if got_update:
                self.deadline = min(overall_deadline, time.monotonic() + 1.0)
            kind = self._read(1)[0]
            if kind == 2:
                # RFC 6143 Bell notification carries no payload; ignore safely.
                continue
            _require(
                kind == 0,
                "Expected a bounded framebuffer update. Clipboard and extensions are prohibited.",
            )
            _, count = struct.unpack("!BH", self._read(3))
            _require(
                1 <= count <= 2048 and rects + count <= 2048,
                "Expected a bounded framebuffer update. Clipboard and extensions are prohibited.",
            )
            got_update = True
            rects += count
            for _ in range(count):
                check()
                x, y, w, h, encoding = struct.unpack("!HHHHi", self._read(12))
                _require(
                    encoding == 0
                    and x + w <= self.size[0]
                    and y + h <= self.size[1]
                    and 0 < w * h <= remaining,
                    "Geometry or encoding changed. Reopen this session.",
                    "STALE_FRAME",
                )
                remaining -= w * h
                pixels = Image.frombytes("RGB", (w, h), self._read(w * h * 4), "raw", "BGRX")
                frame.paste(pixels, (x, y))
                coverage.paste(255, (x, y, x + w, y + h))
            if remaining == 0:
                break
        _require(
            not remaining and coverage.getextrema() == (255, 255),
            "Full console frame missing. Reopen this session.",
            "STALE_FRAME",
        )
        return frame

    def observe(self, display_id, check=lambda: None):
        self.last = None
        _require(
            self.sock and self.bound and display_id == "display-0",
            "Console or display mismatch. Refresh the session.",
            "SESSION_MISMATCH",
        )
        try:
            frame = self._frame(check)
            if not self.cfg.input:
                return frame, {
                    "display_id": display_id,
                    "origin": [0, 0],
                    "orientation": 0,
                    "app": "rfb-observer",
                    "focus": "unknown",
                    "editable": False,
                    "protected": False,
                    "modal": False,
                    "elements": [],
                    "session": self.cfg.session,
                    "generation": self.generation,
                }
            guest, meta = self.helper.observe(display_id, check)
            _require(
                meta["session"] == self.cfg.session
                and meta["generation"] == self.guest_generation
                and meta["display_id"] == display_id
                and meta["origin"] == [0, 0]
                and not meta["orientation"]
                and guest.size == self.size,
                "Console and helper scopes differ.",
                "SESSION_MISMATCH",
            )
            _require(
                not meta["modal"]
                and not meta["protected"]
                and meta["focus"]
                and meta["app"] in self.target["apps"],
                "Verify the guest window manually.",
                "GUEST_LOCKED",
            )
            _require(
                _same_frame(frame, guest),
                "Console and guest pixels differ. Wait for a static frame.",
                "STALE_FRAME",
            )
            self.last = (_focus_invariant(meta, guest.size), frame, time.monotonic())
            return frame, dict(meta, generation=self.generation)
        except Exception as exc:
            self.release()
            if isinstance(exc, Fault):
                raise
            raise Fault("SESSION_MISMATCH", "Console disconnected. Reopen and observe.") from None

    def _event(self, data):
        # Bound writes while a virtual key or button can be held.
        self.sock.settimeout(0.25)
        self.submitted = True
        self.sock.sendall(data)

    def _keys(self, tool, args, check):
        names = [s.lower() for s in (args["keys"] if tool == "keyboard_chord" else [args["key"]])]
        if tool == "keyboard_press":
            _require(
                len(names) == 1 and (names[0] in KEYS or names[0] in MODIFIERS),
                "Unsupported RFB keysym sequence. Use guest Unicode for text.",
            )
            keys = [KEYS[names[0]] if names[0] in KEYS else MODIFIERS[names[0]]]
        else:
            _require(
                2 <= len(names) <= 5 and all(n in MODIFIERS for n in names[:-1]) and names[-1] in KEYS,
                "Unsupported RFB keysym sequence. Use guest Unicode for text.",
            )
            keys = [MODIFIERS[n] for n in names[:-1]] + [KEYS[names[-1]]]
            _require(
                len(keys) == len(set(keys)),
                "Unsupported RFB keysym sequence. Use guest Unicode for text.",
            )
        for i in range(args.get("repeat", 1)):
            if i:
                time.sleep(args["interval_ms"] / 1000)
            held = []
            try:
                for key in keys:
                    check()
                    held.append(key)
                    self._event(struct.pack("!BB2xI", 4, 1, key))
            finally:
                release_err = None
                for key in reversed(held):
                    try:
                        self._event(struct.pack("!BB2xI", 4, 0, key))
                    except Exception as exc:  # noqa: BLE001 - attempt all remaining releases
                        release_err = release_err or exc
                if release_err is not None:
                    raise release_err

    def _pointer(self, tool, args, check):
        x, y = args["x"], args["y"]
        ex, ey = args.get("to_x", x), args.get("to_y", y)
        _require(
            all(0 <= a < self.size[0] and 0 <= b < self.size[1] for a, b in [(x, y), (ex, ey)]),
            "Pointer target outside the console.",
            "STALE_FRAME",
        )
        mask = {"left": 1, "middle": 2, "right": 4}[args.get("button", "left")]
        count = args.get("count", 1)
        if tool == "pointer_scroll":
            count = abs(args["delta"])
            mask = 8 if args["delta"] > 0 else 16
            _require(1 <= count <= 10, "Scroll one to ten notches.")
        if tool == "pointer_move":
            check()
            self._event(struct.pack("!BBHH", 5, 0, x, y))
            return
        for _ in range(count):
            check()
            px, py = x, y
            if tool == "pointer_drag":
                self._event(struct.pack("!BBHH", 5, 0, x, y))
            try:
                self._event(struct.pack("!BBHH", 5, mask, x, y))
                if tool == "pointer_drag":
                    duration = args["duration_ms"] / 1000
                    start = time.monotonic()
                    while True:
                        fraction = min((time.monotonic() - start) / duration, 1)
                        check()
                        px, py = round(x + fraction * (ex - x)), round(y + fraction * (ey - y))
                        self._event(struct.pack("!BBHH", 5, mask, px, py))
                        if fraction >= 1:
                            break
                        time.sleep(0.016)
            finally:
                self._event(struct.pack("!BBHH", 5, 0, px, py))

    def act(self, tool, args, check):
        _require(
            self.cfg.input and self.helper and tool in GUI,
            "This console cannot dispatch unpaired input.",
            "HOST_INTERFERENCE_RISK",
        )
        baseline, self.last = self.last, None
        _require(
            baseline and time.monotonic() - baseline[2] <= self.target["frame_seconds"],
            "Observe this console again.",
            "STALE_FRAME",
        )
        self.submitted = False
        try:
            frame, meta = self.observe(args["display_id"], check)
            _require(
                self.last
                and self.last[0] == baseline[0]
                and _same_frame(frame, baseline[1])
                and time.monotonic() - baseline[2] <= self.target["frame_seconds"],
                "Console focus or target changed.",
                "STALE_FRAME",
            )
            self.last = None
            check()
            if tool in {"keyboard_type", "ui_invoke", "ui_set_value"}:
                return self.helper.act(tool, args, check)
            # Recheck focus invariants between repeats. Never wait for a remote capture
            # while holding a drag or a modifier. The lease is checked throughout.
            last_guard = time.monotonic()

            def guard():
                nonlocal last_guard
                check()
                if time.monotonic() - last_guard > 0.25:
                    guest, current = self.helper.observe("display-0", check)
                    _require(
                        _focus_invariant(current, guest.size) == baseline[0],
                        "Focus changed during input.",
                        "STALE_FRAME",
                    )
                    last_guard = time.monotonic()
                    check()

            if tool.startswith("keyboard_"):
                _require(meta["editable"], "Focus an approved guest editor first.", "STALE_FRAME")
                self._keys(tool, args, guard if tool == "keyboard_press" else check)
            else:
                self._pointer(tool, args, guard if tool != "pointer_drag" else check)
            # RFB has no input ack. Require the stream to answer after release.
            self._frame(check)
            return {"dispatched": True, "verified": False}
        except Exception as exc:
            if self.submitted:
                self.release()
                raise Fault(
                    "OUTCOME_UNKNOWN", "RFB dispatch or release uncertain. Check the VM manually."
                ) from None
            if isinstance(exc, Fault):
                if exc.code not in {
                    "STALE_FRAME",
                    "GUEST_LOCKED",
                    "POLICY_DENIED",
                    "UNSUPPORTED_CAPABILITY",
                }:
                    self.release()
                raise
            self.release()
            raise Fault("SESSION_MISMATCH", "Console unavailable. Reopen and observe.") from None

    def release(self):
        self.last = None
        self.guest_generation = None
        self.generation = None
        if self.sock:
            self.sock.close()
            self.sock = None
        if self.helper:
            self.helper.release()
