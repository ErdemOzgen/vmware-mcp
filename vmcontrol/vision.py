"""Frame-local observation, image budgeting and mapping. No host display source."""

from __future__ import annotations

import io
import math
import os
import re
import secrets
import subprocess
import time
from collections import deque
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from PIL import Image, ImageChops

from .channel import MAX_NATIVE, observation_id
from .errors import Fault

# Driver roles are supplied by UI Automation or AT-SPI. Never echo arbitrary role text.
_ROLES = {
    "button",
    "push_button",
    "check_box",
    "combo_box",
    "edit",
    "entry",
    "link",
    "list",
    "list_item",
    "menu",
    "menu_item",
    "text",
    "document",
    "window",
    "pane",
    "label",
    "static",
    "terminal",
    "radio_button",
    "toggle_button",
    "page_tab",
    "table_cell",
    "paragraph",
    "icon",
    "scroll_pane",
    "panel",
    "frame",
    "tool_bar",
    "text_box",
}
_CONTAINER = {"window", "pane", "frame", "panel", "list", "scroll_pane", "tool_bar", "control"}
_NAV_BUTTON_ROLES = {"button", "push_button", "link", "menu_item", "menuitem"}
_SIGNIN_TOOLBAR = re.compile(r"^\s*sign[ -]?in\s*$", re.IGNORECASE)
_SENSITIVE = re.compile(
    r"\b(?:password|passcode|passphrase|sign[ -]?in|log[ -]?in|pin|code[ -]?pin|otp|mfa|2fa|"
    r"smart[ -]?card|confirm signature|authenticat\w*|şifre|sifre|parola|mot de passe)\b",
    re.IGNORECASE,
)
_OCR_LANG_RE = re.compile(r"^[a-z]{3}(?:\+[a-z]{3})*$")
_SECRET_TEXT = re.compile(
    r"(?:"
    r"Bearer\s+[A-Za-z0-9._~+/=-]{12,}|"
    r"-----BEGIN [A-Z0-9 ]+KEY-----|-----END [A-Z0-9 ]+KEY-----|"
    r"\bsk-[A-Za-z0-9_-]{16,}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|"
    r"\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|password|token)\s*[:=]\s*[^\s,;]{6,}"
    r")",
    re.IGNORECASE,
)


def stale():
    return Fault(
        "STALE_FRAME",
        "Observation or target is no longer valid.",
        True,
        "Capture a new frame and check the intended target.",
    )


def locked():
    return Fault(
        "GUEST_LOCKED",
        "Protected, modal or unverifiable guest context.",
        next_step="Pause for the guest operator. Do not retry input.",
    )


def normalize_role(role: str) -> str:
    return role if role in _ROLES else "control"


def clean(text: str) -> str:
    return "".join(c for c in text[:128] if c.isprintable())


def redact_text(text: str) -> str:
    return _SECRET_TEXT.sub("[REDACTED]", clean(text))


def is_benign_signin_button(e: dict) -> bool:
    role = e.get("role", "").lower() if isinstance(e.get("role"), str) else ""
    name = e.get("name", "") if isinstance(e.get("name"), str) else ""
    return (
        role in _NAV_BUTTON_ROLES
        and e.get("focused") is False
        and e.get("editable") is False
        and not e.get("password")
        and not e.get("protected")
        and bool(_SIGNIN_TOOLBAR.match(name))
    )


def guard(meta: dict):
    if not isinstance(meta, dict):
        raise stale()
    if meta.get("protected") is not False or meta.get("modal") is not False:
        raise locked()
    focus = meta.get("focus")
    if isinstance(focus, str) and _SENSITIVE.search(focus):
        raise locked()
    if meta.get("orientation") != 0:
        raise Fault("UNSUPPORTED_CAPABILITY", "The backend must supply upright pixels and coordinates.")
    origin = meta.get("origin")
    if (
        not isinstance(origin, (list, tuple))
        or len(origin) != 2
        or any(type(v) is not int or abs(v) > 2**31 - 1 for v in origin)
        or not isinstance(meta.get("editable"), bool)
    ):
        raise stale()
    elements = meta.get("elements")
    if not isinstance(elements, list) or len(elements) > 512:
        raise stale()
    seen = set()
    for e in elements:
        if (
            not isinstance(e, dict)
            or any(not isinstance(e.get(k), str) for k in ("name", "id", "role"))
            or any(not isinstance(e.get(k), bool) for k in ("focused", "editable"))
            or not isinstance(e.get("bounds"), (list, tuple))
        ):
            raise stale()
        if (
            e.get("password")
            or e.get("protected")
            or "password" in e["role"].lower()
            or (_SENSITIVE.search(e["name"]) and not is_benign_signin_button(e))
        ):
            raise locked()
        if (
            not e["id"]
            or e["id"] in seen
            or len(e["bounds"]) != 4
            or any(type(v) is not int or abs(v) > 2**31 - 1 for v in e["bounds"])
            or min(e["bounds"][2:]) <= 0
        ):
            raise stale()
        seen.add(e["id"])


def encode(image: Image.Image) -> bytes:
    # Do not propagate guest-supplied PNG metadata or color profiles.
    image.info.clear()
    buf = io.BytesIO()
    image.save(buf, "PNG", compress_level=3)
    return buf.getvalue()


def ocr(
    binary: str | None,
    png: bytes,
    width: int,
    height: int,
    data_dir: str | None = None,
    lang: str = "eng",
) -> list[dict]:
    error = Fault(
        "UNSUPPORTED_CAPABILITY",
        "Configure a trusted absolute Tesseract executable and trained TSV language data.",
    )
    if not binary or binary.startswith(("//", chr(92) * 2)) or not _OCR_LANG_RE.fullmatch(lang):
        raise error
    path = Path(binary)
    try:
        if (
            not path.is_absolute()
            or path.name.lower() not in ("tesseract", "tesseract.exe")
            or path.resolve(strict=True) != path
            or not path.is_file()
            or (os.name != "nt" and path.stat().st_mode & 0o022)
        ):
            raise error
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        env["OMP_THREAD_LIMIT"] = "1"
        if data_dir:
            directory = Path(data_dir)
            if (
                data_dir.startswith(("//", chr(92) * 2))
                or not directory.is_absolute()
                or directory.resolve(strict=True) != directory
                or not directory.is_dir()
                or (os.name != "nt" and directory.stat().st_mode & 0o022)
            ):
                raise error
            env["TESSDATA_PREFIX"] = data_dir
        out = subprocess.run(
            [str(path), "stdin", "stdout", "-l", lang, "tsv"],
            input=png,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=path.parent,
            env=env,
            check=True,
            timeout=4,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout
        if len(out) > 2_000_000 or not out.startswith(b"level\tpage_num\t"):
            raise error
        data = []
        lines: dict[tuple[str, str, str, str], list[str]] = {}
        for line in out.decode("utf-8").splitlines()[1:]:
            cells = line.split("\t", 11)
            if len(cells) != 12 or cells[0] != "5" or not cells[11].strip():
                continue
            x, y, w, h = map(int, cells[6:10])
            conf = float(cells[10])
            if not (
                0 <= conf <= 100
                and x >= 0
                and y >= 0
                and w > 0
                and h > 0
                and x + w <= width
                and y + h <= height
            ):
                continue
            word = clean(cells[11])
            if not word:
                continue
            if _SENSITIVE.search(word):
                raise locked()
            line_key = (cells[1], cells[2], cells[3], cells[4])
            lines.setdefault(line_key, []).append(word)
            if len(data) < 256:
                data.append(
                    {
                        "text": redact_text(word),
                        "image_bounds": [x, y, w, h],
                        "confidence": round(conf, 2),
                        "approximate": True,
                    }
                )
        for words_in_line in lines.values():
            joined = " ".join(words_in_line)
            if _SENSITIVE.search(joined):
                raise locked()
        return data
    except subprocess.TimeoutExpired:
        raise Fault(
            "TIMEOUT", "Local OCR exceeded four seconds.", True, "Try a smaller region."
        ) from None
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError):
        raise error from None


def contains(bounds, x, y):
    left, top, w, h = bounds
    return left <= x < left + w and top <= y < top + h


def _rects_overlap(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    return a[0] < b[2] and a[2] > b[0] and a[1] < b[3] and a[3] > b[1]


def _changed_clusters(
    before: Image.Image, after: Image.Image, box: tuple[int, int, int, int]
) -> list[tuple[int, int, int, int]]:
    delta = ImageChops.difference(before.crop(box), after.crop(box).convert("RGB"))
    mask = delta.point(([0] * 8 + [255] * 248) * 3).convert("L")
    bbox = mask.getbbox()
    if not bbox:
        return []
    ox, oy = box[0], box[1]
    bx0, by0, bx1, by1 = bbox
    if bx1 - bx0 <= 6 and 5 <= by1 - by0 <= 96:
        return [(ox + bx0, oy + by0, ox + bx1, oy + by1)]
    tile = 16
    tx0, ty0 = bx0 // tile, by0 // tile
    tx1, ty1 = (bx1 - 1) // tile, (by1 - 1) // tile
    active = set()
    mw, mh = mask.size
    for ty in range(ty0, ty1 + 1):
        py0, py1 = ty * tile, min(mh, (ty + 1) * tile)
        for tx in range(tx0, tx1 + 1):
            px0, px1 = tx * tile, min(mw, (tx + 1) * tile)
            if mask.crop((px0, py0, px1, py1)).getbbox():
                active.add((tx, ty))
    clusters = []
    seen = set()
    for cell in active:
        if cell in seen:
            continue
        q = deque([cell])
        seen.add(cell)
        min_tx = max_tx = cell[0]
        min_ty = max_ty = cell[1]
        while q:
            cx, cy = q.popleft()
            min_tx = min(min_tx, cx)
            max_tx = max(max_tx, cx)
            min_ty = min(min_ty, cy)
            max_ty = max(max_ty, cy)
            for dx in (-1, 0, 1):
                for dy in (-1, 0, 1):
                    nxt = (cx + dx, cy + dy)
                    if nxt in active and nxt not in seen:
                        seen.add(nxt)
                        q.append(nxt)
        rx0, ry0 = min_tx * tile, min_ty * tile
        rx1, ry1 = min(mw, (max_tx + 1) * tile), min(mh, (max_ty + 1) * tile)
        sub = mask.crop((rx0, ry0, rx1, ry1)).getbbox()
        if sub:
            clusters.append((ox + rx0 + sub[0], oy + ry0 + sub[1], ox + rx0 + sub[2], oy + ry0 + sub[3]))
    return clusters


class Frame:
    def __init__(self, image: Image.Image, meta: dict, args: dict, target: dict):
        self.created = time.monotonic()
        self.captured_at = datetime.now(UTC).isoformat()
        self.id = secrets.token_hex(18)
        if image.width * image.height > MAX_NATIVE or min(image.size) <= 0:
            raise Fault("POLICY_DENIED", "Invalid native display size.")
        guard(meta)
        if meta["display_id"] != args["display_id"]:
            raise Fault("SESSION_MISMATCH", "Capture does not match the requested display.")
        self.image = image.convert("RGB")
        self.meta = deepcopy(meta)
        self.args = deepcopy(args)
        self.expiry = self.created + target.get("frame_seconds", 15)
        self.wall_expiry = time.time() + target.get("frame_seconds", 15)
        self.crop = self.args.get("crop") or {
            "x": 0,
            "y": 0,
            "width": image.width,
            "height": image.height,
        }
        x, y, w, h = (self.crop[k] for k in ("x", "y", "width", "height"))
        scale = args.get("scale", 1.0)
        if (
            min(x, y) < 0
            or min(w, h) < 1
            or x + w > image.width
            or y + h > image.height
            or not 0 < scale <= 1
        ):
            raise Fault("INVALID_ARGUMENT", "Crop or scale exceeds the selected display.", True)
        self.box = (x, y, x + w, y + h)
        self.left, self.top = x + meta["origin"][0], y + meta["origin"][1]
        self.refs = {}
        for e in self.meta["elements"]:
            ex, ey, ew, eh = e["bounds"]
            if ex < self.left + w and ey < self.top + h and ex + ew > self.left and ey + eh > self.top:
                self.refs[secrets.token_hex(18)] = e

        self.text = target.get("share_text") is True
        self.fake = target.get("provider") == "fake"
        self.return_image = bool(args.get("image", False)) and target.get("share_images") is True
        self.png = None
        self.words = []
        if args.get("ocr") and not self.text:
            raise Fault("POLICY_DENIED", "OCR output requires explicit text sharing.")
        console_uninspected = (
            self.return_image and target.get("backend") == "console" and not self.meta["elements"]
        )
        if console_uninspected and not target.get("ocr_binary"):
            raise Fault(
                "POLICY_DENIED",
                "Element-less console image sharing requires local OCR screening (configure ocr_binary) or image=false.",
            )
        run_ocr = bool(args.get("ocr")) or console_uninspected
        ocr_lang = target.get("ocr_lang", "eng")
        # Compute effective dimensions once, including any downsampling for PNG size.
        limit = target.get("max_pixels", 1600000)
        scale = min(scale, math.sqrt(limit / (w * h)))
        for _ in range(12):
            self.width, self.height = max(1, int(w * scale)), max(1, int(h * scale))
            if self.width * self.height <= limit:
                if not self.return_image and not run_ocr:
                    break
                view = self.image.crop(self.box)
                if view.size != (self.width, self.height):
                    view = view.resize((self.width, self.height), Image.Resampling.LANCZOS)
                data = encode(view)
                if len(data) <= target.get("max_bytes", 1800000):
                    if run_ocr:
                        words = ocr(
                            target.get("ocr_binary"),
                            data,
                            self.width,
                            self.height,
                            target.get("ocr_data"),
                            ocr_lang,
                        )
                        if args.get("ocr"):
                            self.words = words
                    if self.return_image:
                        self.png = data
                    break
            scale *= 0.75
        else:
            raise Fault("POLICY_DENIED", "Use a smaller crop within configured image limits.")

    def _elements(self):
        items = []
        for ref, e in self.refs.items():
            x, y, w, h = e["bounds"]
            x -= self.left
            y -= self.top
            cw, ch = self.crop["width"], self.crop["height"]
            # Inverse of floor(i * native / returned), clipped to the returned view.
            x0 = max(0, math.ceil(x * self.width / cw))
            y0 = max(0, math.ceil(y * self.height / ch))
            x1 = min(self.width, math.ceil((x + w) * self.width / cw))
            y1 = min(self.height, math.ceil((y + h) * self.height / ch))
            item = {
                "element_id": ref,
                "role": normalize_role(e["role"]),
                "bounds": list(e["bounds"]),
                "image_bounds": [x0, y0, x1 - x0, y1 - y0],
                "editable": e["editable"] is True,
                "focused": e["focused"] is True,
            }
            if self.text:
                item["name"] = redact_text(e["name"])
            items.append(item)
        return items

    def result(self) -> dict:
        out = {
            "frame_id": self.id,
            "captured_at": self.captured_at,
            "display_id": self.meta["display_id"],
            "native_width": self.image.width,
            "native_height": self.image.height,
            "image_width": self.width,
            "image_height": self.height,
            "origin": list(self.meta["origin"]),
            "crop": dict(self.crop),
            "orientation": self.meta["orientation"],
            "scale": {"x": self.width / self.crop["width"], "y": self.height / self.crop["height"]},
            "image_returned": self.return_image,
            "elements": self._elements(),
            "untrusted_content": True,
        }
        for key in ("vm_id", "session_id"):
            if key in self.args:
                out[key] = self.args[key]
        if self.return_image:
            out["_png"] = self.png
        elif self.args.get("image"):
            out["image_blocker"] = "Image sharing disabled by operator."
        if self.args.get("ocr"):
            out["ocr"] = deepcopy(self.words)
        if self.fake and self.text:
            evidence = self.meta.get("evidence", {})
            out["evidence"] = {k: evidence[k] for k in ("value", "selection") if k in evidence}
        return out

    def _is_clock_change(self, rect: tuple[int, int, int, int]) -> bool:
        x0, y0, x1, y1 = rect
        cw, ch = x1 - x0, y1 - y0
        W, H = self.image.size
        if cw > 200 or ch > 44 or H < 200:
            return False
        in_top = y1 <= 48
        in_bottom = y0 >= H - 64
        if not (in_top or in_bottom):
            return False
        ox, oy = self.meta["origin"]
        for e in self.meta["elements"]:
            ex, ey, ew, eh = e["bounds"]
            erect = (ex - ox, ey - oy, ex - ox + ew, ey - oy + eh)
            if _rects_overlap(rect, erect):
                return False
        if not self.meta["elements"]:
            in_right = x0 >= W - 260
            in_center = in_top and abs((x0 + x1) / 2 - W / 2) <= 140
            return in_right or in_center
        return True

    def changed(self, image: Image.Image, box: tuple[int, int, int, int] | None = None) -> bool:
        if image.size != self.image.size:
            raise stale()
        region = self.box if box is None else box
        if (
            region[0] < 0
            or region[1] < 0
            or region[2] > self.image.width
            or region[3] > self.image.height
            or region[2] <= region[0]
            or region[3] <= region[1]
        ):
            raise Fault("INVALID_ARGUMENT", "Comparison crop exceeds the selected display.", True)
        full_display = region == (0, 0, self.image.width, self.image.height)
        for rect in _changed_clusters(self.image, image, region):
            cw, ch = rect[2] - rect[0], rect[3] - rect[1]
            if cw <= 6 and 5 <= ch <= 96:
                continue
            if full_display and self._is_clock_change(rect):
                continue
            return True
        return False

    def validate(self, image: Image.Image, meta: dict):
        guard(meta)
        if any(self.meta[k] != meta[k] for k in ("session", "generation", "display_id")):
            raise Fault("SESSION_MISMATCH", "Guest session, display or helper generation changed.")
        if (
            time.monotonic() >= self.expiry
            or time.time() >= self.wall_expiry
            or not meta.get("focus")
            or observation_id(meta, image.size) != observation_id(self.meta, self.image.size)
            or self.changed(image)
        ):
            raise stale()

    def _point(self, x: int, y: int):
        if not (0 <= x < self.width and 0 <= y < self.height):
            raise Fault("INVALID_ARGUMENT", "Point outside the returned image.", True)
        nx = self.left + x * self.crop["width"] // self.width
        ny = self.top + y * self.crop["height"] // self.height
        if not self.return_image:
            matches = [
                e
                for e in self.refs.values()
                if e["role"] in _ROLES and e["role"] not in _CONTAINER and contains(e["bounds"], nx, ny)
            ]
            words = [
                word
                for word in self.words
                if word["confidence"] >= 90 and contains(word["image_bounds"], x, y)
            ]
            if len(matches) != 1 and not (not matches and len(words) == 1):
                raise Fault(
                    "UNSUPPORTED_CAPABILITY",
                    "No unique text evidence for this coordinate.",
                    next_step="Inspect accessible elements or obtain permission to return a frame.",
                )
        return nx, ny

    def convert(self, tool: str, args: dict) -> dict:
        if any(k in args and args[k] != self.args.get(k) for k in ("vm_id", "session_id", "display_id")):
            raise Fault("SESSION_MISMATCH", "Input target differs from the observed guest.")
        if (
            time.monotonic() >= self.expiry
            or time.time() >= self.wall_expiry
            or args.get("frame_id", self.id) != self.id
        ):
            raise stale()
        native = dict(args)
        if tool.startswith("pointer_"):
            if args.get("coordinate_space") != "returned_image_pixels":
                raise Fault("INVALID_ARGUMENT", "Use returned image coordinates only.")
            native["x"], native["y"] = self._point(args["x"], args["y"])
            if tool == "pointer_drag":
                native["to_x"], native["to_y"] = self._point(args["to_x"], args["to_y"])
            native["coordinate_space"] = "native_guest_pixels"
        elif tool in {"ui_invoke", "ui_set_value"}:
            e = self.refs.get(args["element_id"])
            if not e:
                raise stale()
            if any(
                other is not e and all(other[k] == e[k] for k in ("role", "name", "bounds"))
                for other in self.refs.values()
            ):
                raise stale()
            if tool == "ui_set_value" and e["editable"] is not True:
                raise Fault("POLICY_DENIED", "Element is not editable.")
            native["element_id"] = e["id"]
        elif tool == "keyboard_type":
            focused = [e for e in self.meta["elements"] if e["focused"] is True]
            if (
                len(focused) != 1
                or focused[0] not in self.refs.values()
                or focused[0]["editable"] is not True
                or self.meta["editable"] is not True
            ):
                raise Fault(
                    "STALE_FRAME",
                    "Need one visible, focused editable destination.",
                    True,
                    "Inspect focus again before typing.",
                )
        return native
