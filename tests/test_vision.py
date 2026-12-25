"""All pixels in this module are generated in memory."""

import io
import subprocess
from copy import deepcopy
from random import Random

import pytest
from PIL import Image, ImageDraw

from vmcontrol.errors import Fault
from vmcontrol.vision import Frame

BASE = {"display_id": "display-0", "vm_id": "vm-one", "session_id": "session-one", "image": True}
POINT = {"x": 40, "y": 50, "coordinate_space": "returned_image_pixels"}
SHARE = {"share_images": True, "share_text": True}


@pytest.fixture
def view():
    image = Image.new("RGB", (200, 120), "white")
    control = {
        "id": "internal-token",
        "name": "Editor",
        "role": "edit",
        "bounds": [10, 20, 80, 40],
        "editable": True,
        "focused": True,
    }
    meta = {
        "app": "editor",
        "display_id": "display-0",
        "origin": [0, 0],
        "orientation": 0,
        "focus": "test",
        "session": "user",
        "generation": "helper-1",
        "protected": False,
        "modal": False,
        "editable": True,
        "elements": [control],
    }
    return image, meta


def test_spec_crop_and_drag(view):
    _, meta = view
    image = Image.new("RGB", (1920, 1080), "white")
    crop = {"x": 200, "y": 100, "width": 1600, "height": 900}
    frame = Frame(image, meta, {**BASE, "scale": 0.5, "crop": crop}, SHARE)
    out = frame.result()
    assert out["frame_id"] == frame.id
    assert out["display_id"] == "display-0"
    assert out["crop"] == crop and out["scale"] == {"x": 0.5, "y": 0.5}
    assert (out["image_width"], out["image_height"]) == (800, 450)
    assert (out["native_width"], out["native_height"]) == (1920, 1080)
    with Image.open(io.BytesIO(out["_png"])) as pixels:
        assert pixels.size == (800, 450)
    drag = frame.convert("pointer_drag", {**POINT, "x": 410, "y": 282, "to_x": 799, "to_y": 449})
    assert (drag["x"], drag["y"]) == (1020, 664)
    assert (drag["to_x"], drag["to_y"]) == (1798, 998)
    assert drag["coordinate_space"] == "native_guest_pixels"
    assert not out["elements"]
    with pytest.raises(Fault):
        frame.convert("keyboard_type", {"text": "blind"})


def test_signed_origin_and_fractional_scaling(view):
    image, meta = view
    meta["origin"] = [-200, -100]
    meta["elements"][0]["bounds"] = [-190, -80, 80, 40]
    frame = Frame(image, meta, {**BASE, "scale": 0.337}, SHARE)
    out = frame.result()
    elem = out["elements"][0]
    assert out["origin"] == [-200, -100]
    assert elem["bounds"] == [-190, -80, 80, 40]
    x, y, w, h = elem["image_bounds"]
    for i, j in [(x, y), (x + w - 1, y + h - 1)]:
        action = frame.convert("pointer_move", {**POINT, "x": i, "y": j})
        assert -190 <= action["x"] < -110 and -80 <= action["y"] < -40


@pytest.mark.parametrize(
    "change",
    [{"x": -1}, {"x": 200}, {"y": 120}, {"to_x": 200}, {"to_y": -1}, {"coordinate_space": "absolute"}],
)
def test_bad_input_coordinates(view, change):
    f = Frame(*view, BASE, SHARE)
    with pytest.raises(Fault) as err:
        f.convert("pointer_drag", {**POINT, "to_x": 150, "to_y": 115, **change})
    assert err.value.code == "INVALID_ARGUMENT"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("scale", 0.0),
        ("scale", 1.01),
        ("crop", {"x": 1, "y": 0, "width": 200, "height": 1}),
        ("crop", {"x": 2, "y": 3, "width": 0, "height": 10}),
    ],
)
def test_bad_crop(view, key, value):
    with pytest.raises(Fault) as err:
        Frame(*view, {**BASE, key: value}, SHARE)
    assert err.value.code == "INVALID_ARGUMENT"


def test_bytes_and_pixels_balance(view):
    _, meta = view
    image = Image.frombytes("RGB", (500, 300), Random(44).randbytes(500 * 300 * 3))
    image.info["exif"] = b"private metadata"
    out = Frame(image, meta, BASE, {**SHARE, "max_pixels": 10000, "max_bytes": 4096}).result()
    w, h = out["image_width"], out["image_height"]
    assert w * h <= 10000 and len(out["_png"]) <= 4096
    with Image.open(io.BytesIO(out["_png"])) as data:
        assert not data.info and data.size == (w, h)


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("session", "new", "SESSION_MISMATCH"),
        ("display_id", "display-2", "SESSION_MISMATCH"),
        ("generation", "other", "SESSION_MISMATCH"),
        ("focus", "new", "STALE_FRAME"),
        ("app", "other", "STALE_FRAME"),
        ("origin", [100, 0], "STALE_FRAME"),
        ("modal", True, "GUEST_LOCKED"),
        ("protected", True, "GUEST_LOCKED"),
        ("editable", False, "STALE_FRAME"),
        ("orientation", 90, "UNSUPPORTED_CAPABILITY"),
    ],
)
def test_dispatch_scopes(view, field, value, code):
    image, meta = view
    f = Frame(*view, BASE, SHARE)
    meta[field] = value
    with pytest.raises(Fault) as err:
        f.validate(image, meta)
    assert err.value.code == code


def test_age_and_geometry(view, monkeypatch):
    image, meta = view
    f = Frame(*view, BASE, {**SHARE, "frame_seconds": 3})
    f.validate(image, meta)
    with pytest.raises(Fault):
        f.validate(image.resize((201, 120)), meta)
    monkeypatch.setattr("vmcontrol.vision.time.monotonic", lambda: f.created + 3)
    with pytest.raises(Fault):
        f.validate(image, meta)
    with pytest.raises(Fault):
        f.convert("pointer_click", POINT)


def test_region_excludes_clock_and_tolerates_caret(view):
    image, meta = view
    crop = {"x": 10, "y": 20, "width": 80, "height": 40}
    f = Frame(*view, {**BASE, "crop": crop}, SHARE)
    drawing = ImageDraw.Draw(image)
    drawing.rectangle((132, 65, 136, 82), fill="black")
    drawing.rectangle((22, 25, 23, 42), fill="black")
    assert not f.changed(image)
    f.validate(image, meta)
    drawing.rectangle((35, 27, 42, 37), fill="blue")
    assert f.changed(image)
    with pytest.raises(Fault) as err:
        f.validate(image, meta)
    assert err.value.code == "STALE_FRAME"


def test_element_identity_and_disclosure(view):
    image, meta = view
    meta["elements"][0]["value"] = "untrusted"
    meta["evidence"] = {"value": "spoof", "selection": "spoof"}
    f = Frame(*view, BASE, SHARE)
    out = f.result()
    assert "evidence" not in out
    element = out["elements"][0]
    assert "value" not in element and element["name"] == "Editor"
    assert element["element_id"] != "internal-token"
    act = {"element_id": element["element_id"]}
    assert f.convert("ui_set_value", act)["element_id"] == "internal-token"
    other = Frame(image, meta, BASE, SHARE)
    with pytest.raises(Fault):
        other.convert("ui_invoke", act)
    meta["elements"][0]["bounds"][0] += 1
    with pytest.raises(Fault):
        f.validate(image, meta)


def test_coordinate_guess_blocked_with_text_only(view):
    _, meta = view
    meta["evidence"] = {"value": "spoof", "selection": "spoof"}
    frame = Frame(*view, BASE, {})
    out = frame.result()
    assert not out["image_returned"] and "image_blocker" in out and "_png" not in out
    assert "name" not in out["elements"][0] and "evidence" not in out
    assert frame.convert("pointer_click", POINT)["x"] == 40
    with pytest.raises(Fault):
        frame.convert("pointer_move", {**POINT, "x": 155})
    meta["elements"].append({**meta["elements"][0], "id": "other"})
    frame = Frame(*view, BASE, {})
    with pytest.raises(Fault):
        frame.convert("keyboard_type", {"text": "x"})
    with pytest.raises(Fault):
        frame.convert("pointer_move", POINT)


@pytest.mark.parametrize(
    "field", [{"password": True}, {"role": "password_text"}, {"protected": True}, {"name": "MFA"}]
)
def test_protected_never_returned(view, field):
    image, meta = view
    sensitive = deepcopy(meta)
    sensitive["elements"][0].update(field)
    baseline = Frame(image, meta, BASE, SHARE)
    with pytest.raises(Fault) as err:
        baseline.validate(image, sensitive)
    assert err.value.code == "GUEST_LOCKED"
    with pytest.raises(Fault) as err:
        Frame(image, sensitive, BASE, SHARE)
    assert err.value.code == "GUEST_LOCKED"


def test_ocr_requires_policy_and_fixed_executable(view):
    with pytest.raises(Fault) as err:
        Frame(*view, {**BASE, "ocr": True}, {})
    assert err.value.code == "POLICY_DENIED"
    with pytest.raises(Fault) as err:
        Frame(*view, {**BASE, "ocr": True}, {**SHARE, "ocr_binary": "tesseract"})
    assert err.value.code == "UNSUPPORTED_CAPABILITY"


def test_ocr_mocked_tsv_no_image(view, tmp_path, monkeypatch):
    image, meta = view
    meta["elements"] = []
    binary = tmp_path / "tesseract"
    binary.touch(mode=0o700)

    def simulate(argv, **kwargs):
        assert argv == [str(binary), "stdin", "stdout", "-l", "eng", "tsv"]
        assert kwargs["shell"] is False and kwargs["timeout"] == 4
        assert kwargs["input"].startswith(b"\x89PNG")
        assert "VMCONTROL_SECRET" not in kwargs["env"]
        assert "DISPLAY" not in kwargs["env"] and "WAYLAND_DISPLAY" not in kwargs["env"]
        tsv = (
            b"level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n"
            b"5\t1\t1\t1\t1\t1\t35\t45\t11\t8\t94.22\tOpen\n"
            b"5\t1\t1\t1\t1\t2\t75\t45\t15\t8\t51\tOther\n"
        )
        return subprocess.CompletedProcess(argv, 0, stdout=tsv)

    monkeypatch.setenv("VMCONTROL_SECRET", "abc")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setattr("vmcontrol.vision.subprocess.run", simulate)
    f = Frame(
        image,
        meta,
        {**BASE, "image": False, "ocr": True},
        {"share_text": True, "ocr_binary": str(binary)},
    )
    result = f.result()
    assert "_png" not in result
    assert result["ocr"][0] == {
        "text": "Open",
        "image_bounds": [35, 45, 11, 8],
        "confidence": 94.22,
        "approximate": True,
    }
    assert f.convert("pointer_click", POINT)["x"] == 40
    with pytest.raises(Fault):
        f.convert("pointer_click", {**POINT, "x": 82})


def test_ambiguous_element_and_opaque_role(view):
    _, meta = view
    meta["elements"].append({**meta["elements"][0], "id": "other", "focused": False})
    frame = Frame(*view, BASE, SHARE)
    ref = frame.result()["elements"][0]["element_id"]
    with pytest.raises(Fault) as err:
        frame.convert("ui_invoke", {"element_id": ref})
    assert err.value.code == "STALE_FRAME"
    meta["elements"][0]["role"] = "print_host_secrets"
    out = Frame(*view, BASE, {}).result()
    assert out["elements"][0]["role"] == "control"


@pytest.mark.parametrize("bounds", [[1, 2, -1, 4], [1, 2, "3", 4], None, [1, 2]])
def test_invalid_accessible_bounds(view, bounds):
    _, meta = view
    meta["elements"][0]["bounds"] = bounds
    with pytest.raises(Fault) as err:
        Frame(*view, BASE, SHARE)
    assert err.value.code == "STALE_FRAME"


def test_ocr_timeout_is_sanitized(view, tmp_path, monkeypatch):
    binary = tmp_path / "tesseract"
    binary.touch(mode=0o700)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(str(binary), 4, output=b"private")

    monkeypatch.setattr("vmcontrol.vision.subprocess.run", timeout)
    with pytest.raises(Fault) as err:
        Frame(*view, {**BASE, "ocr": True}, {**SHARE, "ocr_binary": str(binary)})
    assert err.value.code == "TIMEOUT"
    assert "private" not in repr(err.value.result()) and str(binary) not in repr(err.value.result())


@pytest.mark.parametrize(
    "words",
    [
        ["Mot", "de", "passe"],
        ["Smart", "card"],
        ["Sign", "in"],
        ["Confirm", "signature"],
        ["Code", "PIN"],
        ["Şifre"],
    ],
)
def test_ocr_multiword_line_lock_and_language_param(view, tmp_path, monkeypatch, words):
    image, meta = view
    meta["elements"] = []
    binary = tmp_path / "tesseract"
    binary.touch(mode=0o700)

    def simulate(argv, **kwargs):
        assert argv == [str(binary), "stdin", "stdout", "-l", "eng+tur+fra", "tsv"]
        rows = [
            "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext"
        ]
        for idx, word in enumerate(words, 1):
            rows.append(f"5\t1\t1\t1\t1\t{idx}\t{10 * idx}\t20\t8\t8\t95\t{word}")
        return subprocess.CompletedProcess(argv, 0, stdout=("\n".join(rows) + "\n").encode("utf-8"))

    monkeypatch.setattr("vmcontrol.vision.subprocess.run", simulate)
    with pytest.raises(Fault) as err:
        Frame(
            image,
            meta,
            {**BASE, "image": False, "ocr": True},
            {"share_text": True, "ocr_binary": str(binary), "ocr_lang": "eng+tur+fra"},
        )
    assert err.value.code == "GUEST_LOCKED"


def test_secret_text_redaction_and_sensitive_focus_vs_benign_signin_button(view):
    image, meta = view
    meta["elements"][0]["name"] = "Status sk-1234567890abcdefghij Bearer AbCdEfGhIjKlMnOpQr"
    out = Frame(image, meta, BASE, SHARE).result()
    assert "sk-1234567890" not in out["elements"][0]["name"]
    assert "AbCdEfGhIjKlMnOpQr" not in out["elements"][0]["name"]
    assert "[REDACTED]" in out["elements"][0]["name"]

    # Unfocused non-editable toolbar Sign in button does not lock an allowed editor capture.
    meta_btn = deepcopy(meta)
    meta_btn["elements"][0]["name"] = "Editor"
    meta_btn["elements"].append(
        {
            "id": "signin-btn",
            "name": "Sign in",
            "role": "button",
            "bounds": [120, 5, 50, 18],
            "editable": False,
            "focused": False,
        }
    )
    ok_frame = Frame(image, meta_btn, BASE, SHARE).result()
    assert len(ok_frame["elements"]) == 2

    # Focused Sign in button or sensitive window focus title MUST lock.
    meta_focused = deepcopy(meta_btn)
    meta_focused["elements"][1]["focused"] = True
    with pytest.raises(Fault) as err:
        Frame(image, meta_focused, BASE, SHARE)
    assert err.value.code == "GUEST_LOCKED"

    meta_title = deepcopy(meta)
    meta_title["elements"][0]["name"] = "Editor"
    meta_title["focus"] = "Sign in - Enterprise Account"
    with pytest.raises(Fault) as err:
        Frame(image, meta_title, BASE, SHARE)
    assert err.value.code == "GUEST_LOCKED"


def test_elementless_console_share_images_fail_closed_without_ocr(view, tmp_path, monkeypatch):
    image, meta = view
    meta["elements"] = []
    target = {**SHARE, "backend": "console"}
    with pytest.raises(Fault) as err:
        Frame(image, meta, BASE, target)
    assert err.value.code == "POLICY_DENIED"
    # image=False succeeds without OCR binary.
    assert not Frame(image, meta, {**BASE, "image": False}, target).result()["image_returned"]

    binary = tmp_path / "tesseract"
    binary.touch(mode=0o700)
    safe_tsv = (
        b"level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n"
        b"5\t1\t1\t1\t1\t1\t10\t10\t20\t10\t95\tReady\n"
    )
    monkeypatch.setattr(
        "vmcontrol.vision.subprocess.run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout=safe_tsv),
    )
    screened = Frame(image, meta, BASE, {**target, "ocr_binary": str(binary)}).result()
    assert screened["image_returned"] and screened["_png"].startswith(b"\x89PNG")


def test_changed_explicit_box_hidpi_caret_and_fullscreen_clock(view):
    _, meta = view
    image = Image.new("RGB", (640, 480), "white")
    meta["elements"][0]["bounds"] = [80, 100, 300, 200]
    frame = Frame(image, meta, BASE, SHARE)

    # HiDPI blinking caret (5x80) tolerated.
    caret = image.copy()
    ImageDraw.Draw(caret).rectangle((100, 120, 104, 195), fill="black")
    assert not frame.changed(caret)

    # Full-screen bottom taskbar clock tick outside elements tolerated.
    clock = image.copy()
    ImageDraw.Draw(clock).rectangle((550, 445, 625, 470), fill="black")
    assert not frame.changed(clock)

    # Explicit comparison box ignores changes outside the box and catches changes inside.
    outside = image.copy()
    ImageDraw.Draw(outside).rectangle((420, 120, 480, 180), fill="blue")
    assert not frame.changed(outside, box=(80, 100, 380, 300))
    assert frame.changed(outside, box=(400, 100, 500, 200))

    with pytest.raises(Fault) as err:
        frame.changed(outside, box=(0, 0, 999, 100))
    assert err.value.code == "INVALID_ARGUMENT"


def test_wall_clock_sleep_expires_frame(view, monkeypatch):
    image, meta = view
    f = Frame(image, meta, BASE, {**SHARE, "frame_seconds": 5})
    monkeypatch.setattr("vmcontrol.vision.time.time", lambda: f.wall_expiry + 1)
    with pytest.raises(Fault) as err:
        f.validate(image, meta)
    assert err.value.code == "STALE_FRAME"
    with pytest.raises(Fault) as err:
        f.convert("pointer_click", POINT)
    assert err.value.code == "STALE_FRAME"
