"""No OS desktop, guest, X server, system bus or input API is opened by these tests."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from PIL import Image

from guest_drivers import open_desktop, service
from guest_drivers.common import Desktop, View, require, sensitive
from guest_drivers.linux import Linux, local_display, wayland_blocker
from guest_drivers.windows import Windows, unicode_units
from vmcontrol.errors import Fault


def noop():
    pass


@pytest.mark.parametrize(
    "vendor,count,valid",
    [("VMware, Inc.", 1, True), ("Other", 1, False), ("VMware", 2, False), ("VMware", 0, False)],
)
def test_windows_identity_uses_one_wmi_product(monkeypatch, vendor, count, valid):
    # Mirror the pinned comtypes ISWbemObject interface without contacting an OS service.
    uuid = "579b2ba2-832a-4af3-b411-cdb79f4c778c"
    values = {"UUID": uuid.upper(), "Vendor": vendor}
    props = SimpleNamespace(Item=lambda key: SimpleNamespace(Value=values[key]))
    query = Mock(return_value=[SimpleNamespace(Properties_=props)] * count)
    bind = Mock(return_value=SimpleNamespace(ExecQuery=query))
    monkeypatch.setitem(sys.modules, "comtypes.client", SimpleNamespace(CoGetObject=bind))
    monkeypatch.setattr(service, "sys", SimpleNamespace(platform="win32"))
    if valid:
        assert service.identity() == uuid
    else:
        with pytest.raises(Fault) as err:
            service.identity()
        assert err.value.code == "VM_NOT_ALLOWED"
    bind.assert_called_once_with("winmgmts:")
    query.assert_called_once_with("SELECT Vendor, UUID FROM Win32_ComputerSystemProduct")


class Harness(Desktop):
    def __init__(self):
        super().__init__({"apps": ["editor"], "session": "3"})
        self.events = []
        self.revision = "original"
        self.rect = (-640, 0, 640, 480)
        self.locked = False
        self.position = None
        self.editable = True

    def _safe_session(self):
        require(not self.locked, "locked", "GUEST_LOCKED")

    def _view(self, display):
        self._safe_session()
        view = View(10, "editor", self.rect, self.revision)
        view.add(None, "edit1", "edit", "Note", (-600, 50, 100, 100), self.editable, True)
        return view

    def _capture(self, rect):
        return Image.new("RGB", rect[2:])

    def _guard(self, view):
        self._safe_session()

    def _event(self, *args):
        self.events.append(args)

    def _key(self, name):
        return name

    def _point(self, view, x, y):
        require(view.contains(x, y), "bounds", "STALE_FRAME")

    def _move(self, x, y):
        self.position = (x, y)

    def _at(self, x, y):
        require((x, y) == self.position)

    def _idle(self):
        pass


@pytest.fixture
def desktop():
    instance = Harness()
    _, metadata = instance.observe("display-1")
    assert metadata["session"] == "3" and metadata["origin"] == [-640, 0] and metadata["editable"]
    return instance


@pytest.mark.parametrize("button,count", [("left", 2), ("middle", 1), ("right", 1)])
def test_pointer_and_stale_replay(desktop, button, count):
    args = {"x": -500, "y": 50, "button": button, "count": count}
    result = desktop.act("pointer_click", args, noop)
    assert result == {"dispatched": True, "verified": False}
    assert desktop.events == [("button", button, True), ("button", button, False)] * count
    with pytest.raises(Fault, match="fresh"):
        desktop.act("pointer_click", args, noop)


def test_drag_bounds_checked_before_press(desktop):
    with pytest.raises(Fault, match="bounds"):
        desktop.act("pointer_drag", {"x": -600, "y": 50, "to_x": 1, "to_y": 10, "duration_ms": 50}, noop)
    assert not desktop.events and desktop.position is None


def test_drag_cancel(desktop):
    def stop():
        if desktop.held:
            raise Fault("TIMEOUT", "Stop")

    with pytest.raises(Fault, match="Stop"):
        desktop.act(
            "pointer_drag", {"x": -600, "y": 50, "to_x": -200, "to_y": 20, "duration_ms": 200}, stop
        )
    assert desktop.events == [("button", "left", True), ("button", "left", False)]


def test_chord_cancel_reverse_release(desktop):
    def stop():
        if len(desktop.held) == 2:
            raise Fault("TIMEOUT", "Stop")

    with pytest.raises(Fault, match="Stop"):
        desktop.act("keyboard_chord", {"keys": ["Ctrl", "shift", "right"]}, stop)
    assert desktop.events == [
        ("key", "ctrl", True),
        ("key", "shift", True),
        ("key", "shift", False),
        ("key", "ctrl", False),
    ]


def test_lock_during_chord_quarantines(desktop):
    def stop():
        if desktop.held:
            desktop.locked = True
            raise Fault("TIMEOUT", "Stop")

    with pytest.raises(Fault) as err:
        desktop.act("keyboard_chord", {"keys": ["ctrl", "a"]}, stop)
    assert err.value.code == "OUTCOME_UNKNOWN" and desktop.held == [("key", "ctrl")]
    desktop.locked = False
    desktop.release()
    assert not desktop.held and desktop.events[-1] == ("key", "ctrl", False)


def test_focus_dpi_and_session_changes_block_input(desktop):
    for attr, value in (("revision", "changed"), ("rect", (-640, 0, 800, 600)), ("locked", True)):
        desktop.observe("display-1")
        setattr(desktop, attr, value)
        with pytest.raises(Fault):
            desktop.act("keyboard_press", {"key": "A"}, noop)
    assert not desktop.events


def test_missing_or_ambiguous_reference(desktop):
    view = desktop._view("display-1")
    with pytest.raises(Fault, match="Duplicate"):
        view.add(None, "edit1", "edit", "Note", (-600, 50, 100, 100), True, True)
    with pytest.raises(Fault, match="accessible"):
        desktop.act("ui_set_value", {"element_id": "foreign", "value": "Missing"}, noop)
    assert not desktop.events


def test_read_only_field(desktop):
    desktop.editable = False
    desktop.observe("display-1")
    with pytest.raises(Fault, match="editable"):
        desktop.act("keyboard_type", {"text": "abc"}, noop)
    assert not desktop.events


@pytest.mark.parametrize(
    "label",
    [
        "MFA required",
        "Enter PIN",
        "password",
        "Şifre",
        "Mot de passe",
        "Smart card",
        "One-time verification code",
    ],
)
def test_prompt_blocker(label):
    with pytest.raises(Fault) as err:
        sensitive(label)
    assert err.value.code == "GUEST_LOCKED"


def test_reject_implicit_session():
    with pytest.raises(Fault, match="Enroll"):
        open_desktop({})


@pytest.mark.parametrize(
    "modified",
    [
        {"DISPLAY": "localhost:10"},
        {"XDG_SESSION_TYPE": "wayland"},
        {"WAYLAND_DISPLAY": "wayland-0"},
        {"XDG_SESSION_ID": "other"},
        {"SSH_CONNECTION": "present"},
    ],
)
def test_local_x11_only(modified):
    env = {"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11", "XDG_SESSION_ID": "2"}
    cfg = {"display": ":0", "session": "2"}
    assert local_display(cfg, env) == "unix/:0"
    with pytest.raises(Fault, match="local X11"):
        local_display(cfg, env | modified)


def test_portal_support_is_not_consent(monkeypatch):
    props = Mock(return_value={"AvailableDeviceTypes": 3, "AvailableSourceTypes": 1})
    monkeypatch.setattr("guest_drivers.linux.properties", props)
    assert "No consented" in wayland_blocker()
    assert props.call_count == 2
    props.side_effect = TimeoutError
    assert "No active" in wayland_blocker()


@pytest.mark.parametrize(
    "layout,text",
    [
        ("en-US", "İstanbul ığüşöç € @ \\ / :"),
        ("tr-TR Q", "İstanbul ığüşöç € @ \\ / : ~ Î"),
        ("fr-BE AZERTY", "İstanbul ığüşöç € @ \\ / : ê é ^ 😀"),
    ],
)
def test_layout_independent_payloads_with_doubles(layout, text):
    # Exercise exact production encoders, no keyboard layout or OS API is touched.
    fake = object.__new__(Windows)
    Desktop.__init__(fake, {"session": "1", "apps": ["test"]})
    fake.local = SimpleNamespace(module=None)
    fake._automation = Mock(return_value=Mock(CompareElements=Mock(return_value=True)))
    fake._safe_session = noop
    fake._event = Mock()
    field = SimpleNamespace(CurrentIsEnabled=True, CurrentIsPassword=False)
    fake._semantic("keyboard_type", field, text, noop)
    packets = [c.args for c in fake._event.call_args_list]
    assert packets == [("unicode", u, d) for u in unicode_units(text) for d in (True, False)]
    assert b"".join(u.to_bytes(2, "little") for u in unicode_units(text)).decode("utf-16-le") == text, (
        layout
    )

    field = Mock()
    field.get_n_selections.return_value = 0
    field.get_caret_offset.return_value = 2
    Linux._semantic(Mock(), "keyboard_type", field, text, noop)
    field.insert_text.assert_called_once_with(2, text, len(text.encode("utf-8")))


def test_physical_altgr_and_dead_keys_with_doubles():
    linux = Mock()
    mapping = {
        0xFE03: 108,
        0xFE50: 47,
        0xFE51: 48,
        0xFE52: 49,
        0xFE53: 50,
        0xFE57: 51,
        0xFF1B: 9,
    }
    reverse = {v: k for k, v in mapping.items()}
    linux.XK.string_to_keysym.side_effect = lambda s: {"Escape": 0xFF1B}.get(s, 0)
    linux.x.keysym_to_keycode.side_effect = lambda value: mapping.get(value, 0)
    linux.x.keycode_to_keysym.side_effect = lambda code, idx: reverse.get(code, 0)
    assert Linux._key(linux, "altgr") == 108
    assert Linux._key(linux, "dead_grave") == 47
    assert Linux._key(linux, "dead_acute") == 48
    assert Linux._key(linux, "dead_circumflex") == 49
    assert Linux._key(linux, "dead_tilde") == 50
    assert Linux._key(linux, "dead_diaeresis") == 51
    assert Linux._key(linux, "esc") == 9
    # Non-level-0 keysym (requires Shift/AltGr on layout) must fail closed rather than mistranslating.
    linux.x.keycode_to_keysym.side_effect = lambda code, idx: 0x0061
    with pytest.raises(Fault, match="modifier"):
        Linux._key(linux, "dead_acute")
    # Missing keysym in guest layout raises UNSUPPORTED_CAPABILITY.
    linux.x.keysym_to_keycode.side_effect = lambda value: 0
    with pytest.raises(Fault) as err:
        Linux._key(linux, "altgr")
    assert err.value.code == "UNSUPPORTED_CAPABILITY"

    windows = Mock()
    windows.u.MapVirtualKeyExW.return_value = 0xE038
    assert Windows._key(windows, "altgr") == 0xE038
    windows.u.MapVirtualKeyExW.assert_called_once_with(0xA5, 4, windows.layout)
    windows.u.MapVirtualKeyExW.return_value = 0
    with pytest.raises(Fault) as err:
        Windows._key(windows, "altgr")
    assert err.value.code == "UNSUPPORTED_CAPABILITY"
    with pytest.raises(Fault, match="Unicode"):
        Windows._key(windows, "dead_acute")


def test_windows_session_zero_and_inactive_console():
    guest = Mock()

    def session_zero(pid, out):
        out._obj.value = 0
        return True

    guest.session = "0"
    guest.k.ProcessIdToSessionId.side_effect = session_zero
    with pytest.raises(Fault) as err:
        Windows._safe_session(guest)
    assert err.value.code == "SESSION_MISMATCH"
    guest.u.OpenInputDesktop.assert_not_called()


def test_windows_secure_desktop_with_doubles():
    guest = Mock()

    def session(pid, out):
        out._obj.value = 4
        return True

    guest.session = "4"
    guest.k.ProcessIdToSessionId.side_effect = session
    guest.k.WTSGetActiveConsoleSessionId.return_value = 4
    guest.u.GetSystemMetrics.return_value = 0
    guest.u.OpenInputDesktop.return_value = None
    with pytest.raises(Fault) as err:
        Windows._safe_session(guest)
    assert err.value.code == "GUEST_LOCKED"
    guest.u.GetUserObjectInformationW.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [{"LockedHint": True}, {"Remote": True}, {"Active": False}, {"Display": ":2"}, {"User": [43]}],
)
def test_logind_couples_session_and_display(monkeypatch, change):
    guest = SimpleNamespace(session="5", display=":0", path="/session")
    base = {
        "Id": "5",
        "User": [42],
        "Active": True,
        "LockedHint": False,
        "Remote": False,
        "Display": ":0.0",
        "Type": "x11",
    }
    monkeypatch.setattr("guest_drivers.linux.os", SimpleNamespace(geteuid=lambda: 42))
    monkeypatch.setattr("guest_drivers.linux.properties", Mock(return_value=base))
    Linux._safe_session(guest)
    monkeypatch.setattr("guest_drivers.linux.properties", Mock(return_value=base | change))
    with pytest.raises(Fault) as err:
        Linux._safe_session(guest)
    assert err.value.code == "GUEST_LOCKED"


def test_drag_detects_human_pointer_change(desktop):
    def takeover():
        if desktop.held:
            desktop.position = (-10, 100)

    with pytest.raises(Fault):
        desktop.act(
            "pointer_drag", {"x": -500, "y": 50, "to_x": -10, "to_y": 20, "duration_ms": 50}, takeover
        )
    assert desktop.position == (-10, 100) and not desktop.held
    assert desktop.events[-1] == ("button", "left", False)


def test_altgr_chord_and_toolbar_signin_button_handling(desktop):
    desktop.observe("display-1")
    desktop.act("keyboard_chord", {"keys": ["altgr", "e"]}, noop)
    assert desktop.events == [
        ("key", "altgr", True),
        ("key", "e", True),
        ("key", "e", False),
        ("key", "altgr", False),
    ]
    view = View(10, "editor", (0, 0, 800, 600), "rev")
    view.add(None, "tb-signin", "button", "Sign in", (10, 10, 60, 20), False, False)
    assert len(view.elements) == 1
    with pytest.raises(Fault) as err:
        view.add(None, "tb-focused", "button", "Sign in", (10, 40, 60, 20), False, True)
    assert err.value.code == "GUEST_LOCKED"
    for label in ("code pin", "sifre"):
        with pytest.raises(Fault) as err:
            sensitive(label)
        assert err.value.code == "GUEST_LOCKED"


def test_linux_non_root_product_uuid_permission_error_diagnostic(monkeypatch):
    class FakeDmiPath:
        def __init__(self, name):
            self.name = name

        def __truediv__(self, part):
            return FakeDmiPath(part)

        def read_text(self):
            if self.name == "sys_vendor":
                return "VMware, Inc.\n"
            raise PermissionError("denied")

    monkeypatch.setattr(service, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(service, "Path", FakeDmiPath)
    with pytest.raises(Fault) as err:
        service.identity()
    assert err.value.code == "VM_NOT_ALLOWED"
    assert "0440" in err.value.message and "udev" in err.value.message


def test_linux_driver_error_conversion_xtest_isolation_and_mocks():
    guest = object.__new__(Linux)
    Desktop.__init__(guest, {"session": "2", "apps": ["mousepad"]})
    guest.X = SimpleNamespace(
        AnyPropertyType=0,
        ZPixmap=2,
        LSBFirst=0,
        MotionNotify=6,
        ButtonPress=4,
        ButtonRelease=5,
        KeyPress=2,
        KeyRelease=3,
    )
    guest.spi = SimpleNamespace(
        StateType=SimpleNamespace(ENABLED=1, FOCUSED=2),
    )
    guest.error = False
    guest.xtest_error = False
    guest._dispatching = False
    guest.x = Mock()
    guest.root = Mock()

    # Read-only X11 error must NOT wedge xtest_error / _idle().
    guest._error("read-only")
    assert guest.error is True and guest.xtest_error is False
    guest.x.query_keymap.return_value = [0] * 32
    guest.root.query_pointer.return_value = SimpleNamespace(mask=0, root_x=10, root_y=20)
    guest._idle()

    # Dispatch error sets xtest_error and turns unexpected Xlib error into OUTCOME_UNKNOWN.
    guest.x.xtest_fake_input.side_effect = RuntimeError("XError")
    with pytest.raises(Fault) as err:
        guest._send(guest.X.KeyPress, 38)
    assert err.value.code == "OUTCOME_UNKNOWN" and guest.xtest_error is True
    with pytest.raises(Fault) as err:
        guest._idle()
    assert err.value.code == "OUTCOME_UNKNOWN"

    # Unexpected error in _displays and _capture converts to UNSUPPORTED_CAPABILITY.
    guest.root.xrandr_get_monitors.side_effect = RuntimeError("BadWindow")
    with pytest.raises(Fault) as err:
        guest._displays()
    assert err.value.code == "UNSUPPORTED_CAPABILITY"

    guest.x.screen.return_value = SimpleNamespace(root_depth=24)
    guest.x.display = SimpleNamespace(info=SimpleNamespace(image_byte_order=0))
    guest.root.get_image.side_effect = RuntimeError("BadMatch")
    with pytest.raises(Fault) as err:
        guest._capture((0, 0, 16, 16))
    assert err.value.code == "UNSUPPORTED_CAPABILITY"

    # AT-SPI GLib/runtime error in _semantic converts cleanly pre- vs post-dispatch.
    node = Mock()
    node.get_state_set.return_value = SimpleNamespace(contains=lambda s: True)
    node.is_action.return_value = True
    node.get_n_actions.return_value = 1
    node.do_action.side_effect = RuntimeError("GLib.Error")
    with pytest.raises(Fault) as err:
        guest._semantic("ui_invoke", node, "", noop)
    assert err.value.code == "OUTCOME_UNKNOWN"

    node.do_action.side_effect = None
    node.do_action.return_value = True
    guest._semantic("ui_invoke", node, "", noop)
    node.set_text_contents.return_value = True
    guest._semantic("ui_set_value", node, "hello", noop)
    node.set_text_contents.assert_called_once_with("hello")


def test_windows_driver_semantic_com_error_and_idle_and_displays():
    guest = object.__new__(Windows)
    Desktop.__init__(guest, {"session": "1", "apps": ["notepad.exe"]})
    guest.local = SimpleNamespace(
        module=SimpleNamespace(
            IUIAutomationInvokePattern="Invoke",
            IUIAutomationValuePattern="Value",
        )
    )
    guest._automation = Mock(return_value=Mock())
    guest.u = Mock()
    guest.u.GetAsyncKeyState.return_value = 0
    guest._idle()
    guest.u.GetAsyncKeyState.side_effect = lambda vk: 0x8000 if vk == 65 else 0
    with pytest.raises(Fault) as err:
        guest._idle()
    assert err.value.code == "OUTCOME_UNKNOWN"

    # COMError during ui_invoke / ui_set_value converts cleanly to Fault.
    obj = Mock(CurrentIsEnabled=True, CurrentIsPassword=False)
    action = Mock()
    action.Invoke.side_effect = RuntimeError("COMError")
    obj.GetCurrentPattern.return_value = Mock(QueryInterface=Mock(return_value=action))
    with pytest.raises(Fault) as err:
        guest._semantic("ui_invoke", obj, "", noop)
    assert err.value.code == "OUTCOME_UNKNOWN"

    val = Mock(CurrentIsReadOnly=False)
    obj.GetCurrentPattern.return_value = Mock(QueryInterface=Mock(return_value=val))
    guest._semantic("ui_set_value", obj, "safe text", noop)
    val.SetValue.assert_called_once_with("safe text")
