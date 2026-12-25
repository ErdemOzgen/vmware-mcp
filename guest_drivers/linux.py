"""X11 only. Nothing here opens a connection on module import."""

import os
import re
from pathlib import Path

from vmcontrol.errors import Fault

from .common import Desktop, View, opaque, require

LOGIN = "org.freedesktop.login1"
PORTAL = "org.freedesktop.portal.Desktop"


def local_display(config, env):
    display = config.get("display", "")
    require(
        env.get("XDG_SESSION_TYPE") == "x11"
        and not env.get("WAYLAND_DISPLAY")
        and not env.get("SSH_CONNECTION")
        and re.fullmatch(r":[0-9]+(?:\.0)?", display)
        and display == env.get("DISPLAY")
        and str(config["session"]) == env.get("XDG_SESSION_ID"),
        "Pin this local X11 display and logind session. SSH and XWayland are disabled.",
        "SESSION_MISMATCH",
    )
    return "unix/" + display  # Disallow python-xlib's default TCP fallback.


def _bus_call(scope, service, path, interface, method, params):
    from gi.repository import Gio

    bus = Gio.bus_get_sync(getattr(Gio.BusType, scope), None)
    return bus.call_sync(
        service, path, interface, method, params, None, Gio.DBusCallFlags.NO_AUTO_START, 800, None
    ).unpack()[0]


def properties(scope, service, path, interface):
    from gi.repository import GLib

    return _bus_call(
        scope,
        service,
        path,
        "org.freedesktop.DBus.Properties",
        "GetAll",
        GLib.Variant("(s)", (interface,)),
    )


def wayland_blocker():
    try:
        path = "/org/freedesktop/portal/desktop"
        remote = properties("SESSION", PORTAL, path, "org.freedesktop.portal.RemoteDesktop")
        screen = properties("SESSION", PORTAL, path, "org.freedesktop.portal.ScreenCast")
        available = remote["AvailableDeviceTypes"] & 3 == 3 and screen["AvailableSourceTypes"] & 1
    except Exception:  # noqa: BLE001 - no portal or unknown reply is always a refusal
        available = False
    if available:
        return (
            "Wayland portals detected. No consented, paired PipeWire and input session is implemented. "
            "Select a dedicated X11 login."
        )
    return (
        "No active Wayland portals offering keyboard, pointer and monitor capture. Select an X11 login."
    )


class Linux(Desktop):
    def __init__(self, config):
        super().__init__(config)
        if os.environ.get("WAYLAND_DISPLAY") or os.environ.get("XDG_SESSION_TYPE") == "wayland":
            raise Fault("UNSUPPORTED_CAPABILITY", wayland_blocker())
        name = local_display(config, os.environ)
        require(
            os.geteuid() != 0, "Start the helper as the interactive non-root user.", "SESSION_MISMATCH"
        )
        import gi
        from gi.repository import GLib

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
        from Xlib import XK, X, display

        self.path = _bus_call(
            "SYSTEM",
            LOGIN,
            "/org/freedesktop/login1",
            LOGIN + ".Manager",
            "GetSession",
            GLib.Variant("(s)", (self.session,)),
        )
        self.display = config["display"]
        self._safe_session()
        self.X, self.XK, self.spi = X, XK, Atspi
        require(Atspi.init() in {0, 1}, "Cannot initialize the guest accessibility registry.")
        Atspi.set_timeout(800, 1500)
        self.x = display.Display(name)
        self.root = self.x.screen().root
        randr_ok = (
            self.x.has_extension("RANDR")
            and hasattr(self.root, "xrandr_get_monitors")
            and hasattr(self.x, "xrandr_query_version")
        )
        if randr_ok:
            try:
                ver = self.x.xrandr_query_version()
                randr_ok = (ver.major_version, ver.minor_version) >= (1, 5)
            except Exception:  # noqa: BLE001
                randr_ok = False
        require(
            self.x.has_extension("XTEST") and randr_ok,
            "Requires XTEST, RandR 1.5 and accessible controls on the guest display.",
        )
        self.error = False
        self.xtest_error = False
        self._dispatching = False
        self.x.set_error_handler(self._error)

    def _error(self, *_):
        self.error = True
        if self._dispatching:
            self.xtest_error = True

    def _safe_session(self):
        try:
            p = properties("SYSTEM", LOGIN, self.path, LOGIN + ".Session")
            ok = (
                p["Id"] == self.session
                and p["User"][0] == os.geteuid()
                and p["Active"]
                and not p["LockedHint"]
                and not p["Remote"]
                and p["Type"] == "x11"
                and p["Display"].removesuffix(".0") == self.display.removesuffix(".0")
            )
        except Exception:  # noqa: BLE001 - logind errors fail closed
            ok = False
        require(ok, "logind cannot confirm an active unlocked local guest display.", "GUEST_LOCKED")

    def _prop(self, window, prop):
        item = window.get_full_property(self.x.get_atom(prop), self.X.AnyPropertyType)
        require(
            item is not None and len(item.value) == 1, "Missing or ambiguous active window evidence."
        )
        return int(item.value[0])

    def _active(self):
        try:
            wid = self._prop(self.root, "_NET_ACTIVE_WINDOW")
            require(wid, "No active guest window.", "GUEST_LOCKED")
            current = self.x.get_input_focus().focus
            for _ in range(32):
                if getattr(current, "id", None) == wid:
                    return current
                if not current or isinstance(current, int) or current == self.root:
                    break
                current = current.query_tree().parent
            raise Fault("STALE_FRAME", "X11 keyboard focus and the active guest window differ.")
        except Fault:
            raise
        except Exception:  # noqa: BLE001 - convert Xlib/protocol errors cleanly
            raise Fault("STALE_FRAME", "Active X11 window changed during inspection.") from None

    def _displays(self):
        try:
            monitors = sorted(
                self.root.xrandr_get_monitors().monitors,
                key=lambda m: (not m.primary, m.x, m.y, m.name),
            )
            return {
                f"display-{i}": (m.x, m.y, m.width_in_pixels, m.height_in_pixels)
                for i, m in enumerate(monitors)
            }
        except Fault:
            raise
        except Exception:  # noqa: BLE001
            raise Fault("UNSUPPORTED_CAPABILITY", "Cannot enumerate guest X11 monitors.") from None

    def _view(self, display):
        self._safe_session()
        self.error = False
        try:
            window = self._active()
            pid = self._prop(window, "_NET_WM_PID")
            app = Path(os.readlink(f"/proc/{pid}/exe")).name
            require(app in self.apps, "Foreground guest application is not enrolled.", "GUEST_LOCKED")
            monitors = self._displays()
            require(display in monitors, "No such active display.", "SESSION_MISMATCH")
            view = View(window.id, app, monitors[display], opaque(pid, monitors))
            spi = self.spi
            state = spi.StateType
            desktop = spi.get_desktop(0)
            require(desktop, "Guest accessibility desktop unavailable.")
            desktop.clear_cache()

            def children(node):
                count = node.get_child_count()
                require(0 <= count <= 256, "Accessible tree exceeds the guest safety limit.")
                return [node.get_child_at_index(i) for i in range(count)]

            windows = [
                w
                for a in children(desktop)
                if a and a.get_process_id() == pid
                for w in children(a)
                if w and w.get_state_set().contains(state.ACTIVE)
            ]
            require(len(windows) == 1, "Need a unique active AT-SPI window matching the X11 process.")
            queue = list(windows)
            for node in queue:
                require(len(queue) <= 512, "Accessible tree exceeds the guest safety limit.")
                if not node:
                    continue
                flags = node.get_state_set()
                role = node.get_role()
                require(
                    role not in {spi.Role.PASSWORD_TEXT, spi.Role.DIALOG, spi.Role.ALERT}
                    and not flags.contains(state.MODAL),
                    "Protected field or guest dialog.",
                    "GUEST_LOCKED",
                )
                queue.extend(children(node))
                if not flags.contains(state.SHOWING) or not node.is_component():
                    continue
                name = node.get_name() or ""
                r = node.get_extents(spi.CoordType.SCREEN)
                editable = flags.contains(state.EDITABLE) and node.is_editable_text()
                view.add(
                    node,
                    (pid, node.path),
                    node.get_role_name().replace(" ", "_"),
                    name,
                    (r.x, r.y, r.width, r.height),
                    editable,
                    flags.contains(state.FOCUSED),
                )
            return view
        except Fault:
            raise
        except Exception:  # noqa: BLE001 - prevent GLib/Xlib errors from crashing helper
            raise Fault(
                "UNSUPPORTED_CAPABILITY", "Linux X11 or AT-SPI cannot verify the guest control."
            ) from None

    def _guard(self, view):
        self._safe_session()
        require(
            self._active().id == view.window and view.bounds in self._displays().values(),
            "Guest window or monitor changed.",
            "STALE_FRAME",
        )

    def _point(self, view, x, y):
        require(view.contains(x, y), "Outside this monitor.", "STALE_FRAME")
        try:
            node = self.root.translate_coords(self.root, x, y).child
            for _ in range(32):
                if not node:
                    break
                if node.id == view.window:
                    return
                node = node.translate_coords(self.root, x, y).child
        except Exception:  # noqa: BLE001
            raise Fault("STALE_FRAME", "Foreground window changed during hit test.") from None
        raise Fault("STALE_FRAME", "Pointer target is outside the foreground guest window.")

    def _idle(self):
        try:
            self.x.sync()
            require(
                not self.xtest_error
                and not any(self.x.query_keymap())
                and not self.root.query_pointer().mask & 0x1F00,
                "Guest input already active or X11 connection needs a reset.",
                "OUTCOME_UNKNOWN",
            )
        except Fault:
            raise
        except Exception:  # noqa: BLE001
            raise Fault("OUTCOME_UNKNOWN", "Cannot confirm idle X11 input state.") from None

    def _capture(self, bounds):
        from PIL import Image

        _, _, width, height = bounds
        try:
            self.error = False
            require(
                0 < width * height <= 12_000_000
                and self.x.screen().root_depth == 24
                and self.x.display.info.image_byte_order == self.X.LSBFirst,
                "Requires a bounded 24-bit little-endian X11 framebuffer.",
            )
            frame = self.root.get_image(*bounds, self.X.ZPixmap, 0xFFFFFFFF)
            require(len(frame.data) == width * height * 4, "Expected 32-bit padded X11 pixels.")
            return Image.frombytes("RGB", (width, height), frame.data, "raw", "BGRX")
        except Fault:
            raise
        except Exception:  # noqa: BLE001
            raise Fault("UNSUPPORTED_CAPABILITY", "Guest X11 framebuffer capture failed.") from None

    def _send(self, *args, **kwargs):
        self.error = False
        self._dispatching = True
        try:
            self.x.xtest_fake_input(*args, **kwargs)
            self.x.sync()
            require(not self.error, "XTEST returned an error.", "OUTCOME_UNKNOWN")
        except Fault:
            raise
        except Exception:  # noqa: BLE001
            self.xtest_error = True
            raise Fault("OUTCOME_UNKNOWN", "XTEST dispatch failed.") from None
        finally:
            self._dispatching = False

    def _move(self, x, y):
        self._send(self.X.MotionNotify, root=self.root, x=x, y=y)
        self._at(x, y)

    def _at(self, x, y):
        try:
            point = self.root.query_pointer()
        except Exception:  # noqa: BLE001
            raise Fault("OUTCOME_UNKNOWN", "Cannot confirm X11 pointer position.") from None
        require((point.root_x, point.root_y) == (x, y), "Pointer moved unexpectedly.", "OUTCOME_UNKNOWN")

    def _event(self, kind, value, down):
        if kind == "button":
            code = {"left": 1, "middle": 2, "right": 3, "up": 4, "down": 5}[value]
            self._send(self.X.ButtonPress if down else self.X.ButtonRelease, code)
        else:
            self._send(self.X.KeyPress if down else self.X.KeyRelease, value)

    def _scroll(self, delta, guard):
        for _ in range(abs(delta)):
            guard()
            self._down("button", "up" if delta > 0 else "down")
            self.release()

    def _key(self, name):
        keysyms = {
            "ctrl": "Control_L",
            "control": "Control_L",
            "shift": "Shift_L",
            "alt": "Alt_L",
            "enter": "Return",
            "esc": "Escape",
            "escape": "Escape",
            "backspace": "BackSpace",
            "space": "space",
            "pageup": "Prior",
            "pagedown": "Next",
            "super": "Super_L",
            "meta": "Super_L",
        }
        special = {
            "altgr": 0xFE03,
            "dead_grave": 0xFE50,
            "dead_acute": 0xFE51,
            "dead_circumflex": 0xFE52,
            "dead_tilde": 0xFE53,
            "dead_diaeresis": 0xFE57,
        }
        sym = special.get(name) or (
            ord(name)
            if len(name) == 1 and name.isascii()
            else self.XK.string_to_keysym(keysyms.get(name, name.capitalize()))
        )
        code = self.x.keysym_to_keycode(sym) if sym else 0
        require(code, "Guest layout has no such key. Use Unicode text entry for characters.")
        level0 = self.x.keycode_to_keysym(code, 0)
        if isinstance(level0, int):
            require(
                level0 == sym,
                "Key requires a modifier on this guest layout. Use Unicode text entry or an explicit chord.",
            )
        return code

    def _semantic(self, tool, node, text, guard):
        dispatched = False
        try:
            node.clear_cache()
            require(node.get_state_set().contains(self.spi.StateType.ENABLED), "Control is disabled.")
            if tool == "ui_invoke":
                require(node.is_action() and node.get_n_actions() == 1, "Need a unique AT-SPI action.")
                guard()
                dispatched = True
                ok = node.do_action(0)
            elif tool == "ui_set_value":
                guard()
                dispatched = True
                ok = node.set_text_contents(text)
            else:
                require(
                    node.get_state_set().contains(self.spi.StateType.FOCUSED)
                    and node.is_text()
                    and node.get_n_selections() == 0,
                    "Need a focused editable field without a selection.",
                )
                offset = node.get_caret_offset()
                require(offset >= 0, "Guest caret position unavailable.")
                guard()
                dispatched = True
                ok = node.insert_text(offset, text, len(text.encode("utf-8")))
            require(ok, "AT-SPI did not confirm the action.", "OUTCOME_UNKNOWN")
        except Fault:
            raise
        except Exception:  # noqa: BLE001 - prevent GLib/AT-SPI errors from crashing helper
            raise Fault(
                "OUTCOME_UNKNOWN" if dispatched else "UNSUPPORTED_CAPABILITY",
                "AT-SPI action failed or target became unavailable.",
            ) from None
