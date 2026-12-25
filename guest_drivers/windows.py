"""Interactive Windows guest only. No desktop API is loaded at module import."""

import ctypes as c
import ntpath
import os
import sys
import threading
from ctypes import wintypes as w

from vmcontrol.errors import Fault

from .common import Desktop, View, opaque, require


class Mouse(c.Structure):
    _fields_ = [
        ("x", w.LONG),
        ("y", w.LONG),
        ("data", w.DWORD),
        ("flags", w.DWORD),
        ("time", w.DWORD),
        ("extra", c.c_size_t),
    ]


class Key(c.Structure):
    _fields_ = [
        ("vk", w.WORD),
        ("scan", w.WORD),
        ("flags", w.DWORD),
        ("time", w.DWORD),
        ("extra", c.c_size_t),
    ]


class Payload(c.Union):
    _fields_ = [("mouse", Mouse), ("key", Key)]


class Input(c.Structure):
    _fields_ = [("kind", w.DWORD), ("payload", Payload)]


def unicode_units(text):
    raw = text.encode("utf-16-le")
    return [int.from_bytes(raw[i : i + 2], "little") for i in range(0, len(raw), 2)]


def _signature(fn, result, *args):
    fn.restype = result
    fn.argtypes = args


VK = {
    "alt": 0xA4,
    "altgr": 0xA5,
    "ctrl": 0xA2,
    "control": 0xA2,
    "shift": 0xA0,
    "enter": 13,
    "esc": 27,
    "escape": 27,
    "tab": 9,
    "space": 32,
    "backspace": 8,
    "home": 36,
    "end": 35,
    "pageup": 33,
    "pagedown": 34,
    "delete": 46,
    "insert": 45,
    "left": 37,
    "up": 38,
    "right": 39,
    "down": 40,
    "meta": 91,
    "super": 91,
    **{f"f{i}": 111 + i for i in range(1, 13)},
}
ROLES = {
    50000: "button",
    50002: "check_box",
    50003: "combo_box",
    50004: "edit",
    50005: "link",
    50007: "list_item",
    50008: "list",
    50011: "menu_item",
    50020: "text",
    50030: "document",
    50032: "window",
    50033: "pane",
}
_IDLE_VKS = (1, 2, 4, 5, 6, *range(8, 255))


class Windows(Desktop):
    def __init__(self, config):
        super().__init__(config)
        self.u = u = c.WinDLL("user32", use_last_error=True)
        self.k = k = c.WinDLL("kernel32", use_last_error=True)
        self.a = a = c.WinDLL("advapi32", use_last_error=True)
        self.local = threading.local()
        self._monitor_cb = c.WINFUNCTYPE(w.BOOL, w.HANDLE, w.HDC, c.POINTER(w.RECT), w.LPARAM)
        handle, dword, ptr, boolean = w.HANDLE, w.DWORD, c.c_void_p, w.BOOL
        _signature(k.ProcessIdToSessionId, boolean, dword, ptr)
        _signature(k.WTSGetActiveConsoleSessionId, dword)
        _signature(k.GetCurrentThreadId, dword)
        _signature(k.OpenProcess, handle, dword, boolean, dword)
        _signature(k.CloseHandle, boolean, handle)
        _signature(k.QueryFullProcessImageNameW, boolean, handle, dword, w.LPWSTR, ptr)
        _signature(k.GetSystemDirectoryW, w.UINT, w.LPWSTR, w.UINT)
        _signature(a.OpenProcessToken, boolean, handle, dword, ptr)
        _signature(a.GetTokenInformation, boolean, handle, dword, ptr, dword, ptr)
        _signature(a.GetSidSubAuthorityCount, c.POINTER(c.c_ubyte), ptr)
        _signature(a.GetSidSubAuthority, c.POINTER(dword), ptr, dword)
        _signature(u.GetSystemMetrics, c.c_int, c.c_int)
        _signature(u.EnumDisplayMonitors, boolean, w.HDC, ptr, self._monitor_cb, w.LPARAM)
        _signature(u.SetThreadDpiAwarenessContext, handle, handle)
        _signature(u.OpenInputDesktop, handle, dword, boolean, dword)
        _signature(u.CloseDesktop, boolean, handle)
        _signature(u.GetThreadDesktop, handle, dword)
        _signature(u.GetUserObjectInformationW, boolean, handle, c.c_int, ptr, dword, ptr)
        _signature(u.GetForegroundWindow, handle)
        _signature(u.GetWindowThreadProcessId, dword, handle, ptr)
        _signature(u.GetKeyboardLayout, handle, dword)
        _signature(u.MapVirtualKeyExW, w.UINT, w.UINT, w.UINT, handle)
        _signature(u.GetWindow, handle, handle, w.UINT)
        _signature(u.GetClassNameW, c.c_int, handle, w.LPWSTR, c.c_int)
        _signature(u.GetDpiForWindow, w.UINT, handle)
        _signature(u.GetAncestor, handle, handle, w.UINT)
        _signature(u.WindowFromPoint, handle, w.POINT)
        _signature(u.SendInput, w.UINT, w.UINT, ptr, c.c_int)
        _signature(u.GetAsyncKeyState, c.c_short, c.c_int)
        _signature(u.SetCursorPos, boolean, c.c_int, c.c_int)
        _signature(u.GetCursorPos, boolean, ptr)
        self._safe_session()
        self.integrity, _ = self._process(os.getpid())
        require(self.integrity < 0x3000, "Run the helper without elevation.", "GUEST_LOCKED")

    def _safe_session(self):
        session = w.DWORD()
        require(
            self.k.ProcessIdToSessionId(os.getpid(), c.byref(session))
            and session.value > 0
            and str(session.value) == self.session
            and self.k.WTSGetActiveConsoleSessionId() == session.value
            and not self.u.GetSystemMetrics(0x1000),
            "Need the enrolled local Windows console. Session 0 and RDP are disabled.",
            "SESSION_MISMATCH",
        )
        require(self.u.SetThreadDpiAwarenessContext(-4), "Per-monitor DPI awareness v2 is required.")
        desktop = self.u.OpenInputDesktop(0, False, 1)
        require(desktop, "Secure or locked input desktop.", "GUEST_LOCKED")
        try:
            for handle in (desktop, self.u.GetThreadDesktop(self.k.GetCurrentThreadId())):
                buf = c.create_unicode_buffer(256)
                needed = w.DWORD()
                require(
                    handle
                    and self.u.GetUserObjectInformationW(handle, 2, buf, c.sizeof(buf), c.byref(needed))
                    and buf.value.lower() == "default",
                    "A non-default guest desktop is active.",
                    "GUEST_LOCKED",
                )
        finally:
            self.u.CloseDesktop(desktop)

    def _process(self, pid):
        process = self.k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        require(process, "Cannot verify guest process.", "GUEST_LOCKED")
        token = w.HANDLE()
        try:
            name = c.create_unicode_buffer(32768)
            length = w.DWORD(len(name))
            require(
                self.k.QueryFullProcessImageNameW(process, 0, name, c.byref(length))
                and self.a.OpenProcessToken(process, 8, c.byref(token)),
                "Cannot verify process integrity.",
                "GUEST_LOCKED",
            )
            buf = c.create_string_buffer(256)
            require(
                self.a.GetTokenInformation(token, 25, buf, c.sizeof(buf), c.byref(length)),
                "Cannot verify integrity label.",
                "GUEST_LOCKED",
            )
            sid = c.c_void_p.from_buffer(buf).value
            n = self.a.GetSidSubAuthorityCount(sid)[0]
            return self.a.GetSidSubAuthority(sid, n - 1)[0], ntpath.basename(name.value)
        finally:
            if token.value:
                self.k.CloseHandle(token)
            self.k.CloseHandle(process)

    def _displays(self):
        monitors = []
        cb_factory = getattr(self, "_monitor_cb", None) or c.WINFUNCTYPE(
            w.BOOL, w.HANDLE, w.HDC, c.POINTER(w.RECT), w.LPARAM
        )

        @cb_factory
        def add(monitor, dc, rect, data):
            r = rect.contents
            monitors.append((r.left, r.top, r.right - r.left, r.bottom - r.top))
            return True

        try:
            require(self.u.EnumDisplayMonitors(None, None, add, 0), "Cannot enumerate guest displays.")
        except Fault:
            raise
        except Exception:  # noqa: BLE001
            raise Fault("UNSUPPORTED_CAPABILITY", "Cannot enumerate guest displays.") from None
        monitors.sort(key=lambda rect: (rect[:2] != (0, 0), rect))
        return {f"display-{i}": rect for i, rect in enumerate(monitors)}

    def _automation(self):
        if not hasattr(self.local, "automation"):
            sys.coinit_flags = 0  # Dedicated guest helper uses a multithreaded COM apartment.
            import comtypes
            from comtypes import client

            comtypes.CoInitializeEx(0)
            directory = c.create_unicode_buffer(32768)
            require(
                self.k.GetSystemDirectoryW(directory, len(directory)),
                "Missing Windows system directory.",
            )
            module = client.GetModule(ntpath.join(directory.value, "UIAutomationCore.dll"))
            self.local.module = module
            self.local.automation = client.CreateObject(
                module.CUIAutomation, interface=module.IUIAutomation
            )
        return self.local.automation

    def _view(self, display):
        self._safe_session()
        hwnd = self.u.GetForegroundWindow()
        pid = w.DWORD()
        thread_id = self.u.GetWindowThreadProcessId(hwnd, c.byref(pid))
        cls = c.create_unicode_buffer(256)
        require(
            hwnd
            and thread_id
            and self.u.GetClassNameW(hwnd, cls, len(cls))
            and cls.value != "#32770"
            and not self.u.GetWindow(hwnd, 4),
            "Unknown or owned guest dialog.",
            "GUEST_LOCKED",
        )
        integrity, app = self._process(pid.value)
        enrolled = [name for name in self.apps if name.casefold() == app.casefold()]
        require(
            integrity <= self.integrity and len(enrolled) == 1,
            "Protected, elevated or unenrolled foreground guest application.",
            "GUEST_LOCKED",
        )
        displays = self._displays()
        require(display in displays, "Unknown guest display.", "SESSION_MISMATCH")
        self.layout = self.u.GetKeyboardLayout(thread_id)
        view = View(
            hwnd,
            enrolled[0],
            displays[display],
            opaque(pid.value, self.u.GetDpiForWindow(hwnd), self.layout, displays),
        )
        try:
            ui = self._automation()
            window = ui.ElementFromHandle(hwnd)
            focused = ui.GetFocusedElement()
            require(
                focused and focused.CurrentProcessId == pid.value and not focused.CurrentIsPassword,
                "Unverified or protected guest focus.",
                "GUEST_LOCKED",
            )
            not_supported = getattr(ui, "ReservedNotSupportedValue", None)
            walker = ui.ControlViewWalker
            queue = [window]
            for obj in queue:
                require(not obj.CurrentIsPassword, "Protected guest field.", "GUEST_LOCKED")
                if obj.CurrentIsOffscreen:
                    continue
                rect = obj.CurrentBoundingRectangle
                role = ROLES.get(obj.CurrentControlType, "control")
                if role == "window":
                    pattern = obj.GetCurrentPattern(10009)
                    if pattern:
                        wpattern = pattern.QueryInterface(self.local.module.IUIAutomationWindowPattern)
                        require(not wpattern.CurrentIsModal, "Unexpected guest modal.", "GUEST_LOCKED")
                raw_id = obj.GetRuntimeId()
                fid = tuple(raw_id) if raw_id else ()
                require(fid, "Missing accessible identity.")
                editable = obj.CurrentIsEnabled and role in {"edit", "document"}
                if editable:
                    pattern = obj.GetCurrentPattern(10002)
                    if pattern:
                        editable = not pattern.QueryInterface(
                            self.local.module.IUIAutomationValuePattern
                        ).CurrentIsReadOnly
                    else:
                        # Document providers such as RichEdit may only expose TextPattern.
                        text = obj.GetCurrentPattern(10014)
                        if text:
                            iface = text.QueryInterface(self.local.module.IUIAutomationTextPattern)
                            readonly = iface.DocumentRange.GetAttributeValue(40015)
                            if isinstance(readonly, bool):
                                editable = not readonly
                            elif not_supported is not None and readonly == not_supported:
                                editable = bool(getattr(obj, "CurrentIsKeyboardFocusable", False))
                            else:
                                editable = False
                        else:
                            editable = False
                view.add(
                    obj,
                    fid,
                    role,
                    obj.CurrentName,
                    (rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top),
                    editable,
                    ui.CompareElements(obj, focused),
                )
                child = walker.GetFirstChildElement(obj)
                while child:
                    require(len(queue) < 512, "Accessible tree exceeds the guest safety limit.")
                    queue.append(child)
                    child = walker.GetNextSiblingElement(child)
            view.find()
            return view
        except Fault:
            raise
        except Exception:  # noqa: BLE001 - suppress COM details from untrusted guest apps
            raise Fault(
                "UNSUPPORTED_CAPABILITY", "Windows UI Automation cannot verify the guest control."
            ) from None

    def _guard(self, view):
        self._safe_session()
        require(
            self.u.GetForegroundWindow() == view.window and view.bounds in self._displays().values(),
            "Guest window or display changed.",
            "STALE_FRAME",
        )

    def _capture(self, bounds):
        from PIL import ImageGrab

        x, y, width, height = bounds
        require(0 < width * height <= 12_000_000, "Guest display exceeds the pixel limit.")
        try:
            return ImageGrab.grab(
                bbox=(x, y, x + width, y + height), all_screens=True, include_layered_windows=True
            )
        except Exception:  # noqa: BLE001
            raise Fault("UNSUPPORTED_CAPABILITY", "Guest display capture failed.") from None

    def _idle(self):
        require(
            not any(self.u.GetAsyncKeyState(vk) & 0x8000 for vk in _IDLE_VKS),
            "Guest input already active.",
            "OUTCOME_UNKNOWN",
        )

    def _point(self, view, x, y):
        require(
            view.contains(x, y)
            and self.u.GetAncestor(self.u.WindowFromPoint(w.POINT(x, y)), 2) == view.window,
            "Point is outside the foreground guest window.",
            "STALE_FRAME",
        )

    def _move(self, x, y):
        require(self.u.SetCursorPos(x, y), "Guest pointer move failed.", "OUTCOME_UNKNOWN")
        self._at(x, y)

    def _at(self, x, y):
        p = w.POINT()
        require(
            self.u.GetCursorPos(c.byref(p)) and (x, y) == (p.x, p.y),
            "Guest pointer move could not be confirmed.",
            "OUTCOME_UNKNOWN",
        )

    def _send(self, packet):
        require(
            self.u.SendInput(1, c.byref(packet), c.sizeof(Input)) == 1,
            "Windows input failed or was blocked by UIPI.",
            "OUTCOME_UNKNOWN",
        )

    def _event(self, kind, value, down):
        if kind == "button":
            flags = {"left": 2, "middle": 32, "right": 8}[value] * (1 if down else 2)
            self._send(Input(0, Payload(mouse=Mouse(flags=flags))))
        else:
            flags = 4 if kind == "unicode" else 8 | int(value > 0xFF)
            scan = value if kind == "unicode" else value & 0xFF
            self._send(Input(1, Payload(key=Key(0, scan, flags | (0 if down else 2)))))

    def _scroll(self, delta, guard):
        self._send(Input(0, Payload(mouse=Mouse(data=delta * 120, flags=0x800))))

    def _key(self, name):
        virtual = (
            ord(name.upper()) if len(name) == 1 and name.isascii() and name.isalnum() else VK.get(name)
        )
        require(
            virtual, "Unknown Windows key. Use Unicode text entry for punctuation and composed text."
        )
        scan = self.u.MapVirtualKeyExW(virtual, 4, self.layout)
        require(scan and scan >> 8 in {0, 0xE0}, "Key is unavailable on the active guest layout.")
        return scan

    def _semantic(self, tool, obj, text, guard):
        dispatched = False
        try:
            ui = self._automation()
            module = self.local.module
            require(
                obj.CurrentIsEnabled and not obj.CurrentIsPassword,
                "Protected or disabled field.",
                "GUEST_LOCKED",
            )
            if tool == "keyboard_type":
                for ch in text:
                    guard()
                    require(
                        ui.CompareElements(obj, ui.GetFocusedElement()) and not obj.CurrentIsPassword,
                        "Guest typing target changed.",
                        "OUTCOME_UNKNOWN",
                    )
                    dispatched = True
                    for unit in unicode_units(ch):
                        self._down("unicode", unit)
                        self.release()
                return
            if tool == "ui_invoke":
                pattern = obj.GetCurrentPattern(10000)
                require(pattern, "UIA InvokePattern unavailable.")
                action = pattern.QueryInterface(module.IUIAutomationInvokePattern)
                guard()
                dispatched = True
                action.Invoke()
            else:
                pattern = obj.GetCurrentPattern(10002)
                require(pattern, "UIA ValuePattern unavailable.")
                action = pattern.QueryInterface(module.IUIAutomationValuePattern)
                require(not action.CurrentIsReadOnly, "Read-only guest control.")
                guard()
                dispatched = True
                action.SetValue(text)
        except Fault:
            raise
        except Exception:  # noqa: BLE001 - prevent COM errors from crashing guest helper
            raise Fault(
                "OUTCOME_UNKNOWN" if dispatched else "UNSUPPORTED_CAPABILITY",
                "Windows UI Automation action failed.",
            ) from None
