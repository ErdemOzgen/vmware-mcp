"""Conservative GUI scope checks. Guest application isolation remains essential."""

import re

from .errors import Fault
from .schema import LIFECYCLE, normalize_key, normalize_shortcut, shortcut
from .vision import _SENSITIVE, is_benign_signin_button

RISK = re.compile(
    r"\b(delete|remove|install|overwrite|reset|reboot|shutdown|connect|disconnect|"
    r"save|submit|apply|enroll|format|restore|attach|mount|eject|sign|approve)\b",
    re.IGNORECASE,
)
PROTECTED = re.compile(
    r"\b(pin|code[ -]?pin|password|passcode|passphrase|mfa|2fa|otp|smart[ -]?card|"
    r"authenticat\w*|signature|sign[ -]?in|log[ -]?in|consent|signing|şifre|sifre|parola|mot de passe)\b",
    re.IGNORECASE,
)
_NAV_KEYS = {
    "left",
    "right",
    "up",
    "down",
    "home",
    "end",
    "page_up",
    "page_down",
    "pageup",
    "pagedown",
    "tab",
    "escape",
    "shift",
    "altgr",
}
_ROUTINE_EDITOR_KEYS = _NAV_KEYS | {"backspace", "delete", "space", "return", "enter"}
_EDIT_ONLY_KEYS = {"backspace", "delete", "space"}


def isolation(status, target):
    if not status["isolation"] or not target["isolation_verified"]:
        raise Fault(
            "HOST_INTERFERENCE_RISK",
            "Verify VMware isolation before input. Disable copy, paste, drag-and-drop, shared folders and device capture. Cold boot and attest isolation_verified.",
            next_step="Read vm_status blockers. Only the operator can change VM configuration.",
        )
    if status["state"] != "running":
        raise Fault("UNSUPPORTED_CAPABILITY", "A running guest is required.")


def safe_view(meta, target):
    if meta["protected"] or meta["modal"]:
        raise Fault("GUEST_LOCKED", "Protected or unexpected dialog. Hand over to the operator.")
    focus = meta.get("focus")
    if isinstance(focus, str) and (PROTECTED.search(focus) or _SENSITIVE.search(focus)):
        raise Fault("GUEST_LOCKED", "Possible authentication prompt. Hand over to the operator.")
    if meta["app"] not in target["apps"] and not (
        target.get("backend") == "console" and not meta["editable"] and not meta["elements"]
    ):
        raise Fault("GUEST_LOCKED", "Open an approved guest application in the enrolled session.")
    if any(
        (PROTECTED.search(e.get("name", "")) or _SENSITIVE.search(e.get("name", "")))
        and not is_benign_signin_button(e)
        for e in meta["elements"]
    ):
        raise Fault("GUEST_LOCKED", "Possible authentication prompt. Hand over to the operator.")


def requires_grant(target, tool, args, meta=None):
    if tool in LIFECYCLE:
        return True
    if tool.startswith("guest_"):
        if tool == "guest_run_profile":
            if args["profile"] not in target["profiles"]:
                raise Fault("POLICY_DENIED", "Enable this diagnostic profile in both enrollments.")
        elif args["file_id"] not in target["files"]:
            raise Fault("POLICY_DENIED", "Staging name not approved.")
        return args.get("overwrite", False)
    safe_view(meta, target)
    if args["effect"] == "unknown":
        raise Fault("POLICY_DENIED", "Effect unclear. Pause for operator review.")
    disruptive = args["effect"] == "disruptive"
    if tool.startswith("keyboard_"):
        focused = [e for e in meta["elements"] if e.get("focused")]
        focused_editable = [e for e in focused if e.get("editable")]
        editable_ok = bool(meta.get("editable")) and len(focused_editable) == 1
        if tool == "keyboard_type":
            if not editable_ok:
                raise Fault("STALE_FRAME", "Need one verified focused editable field.")
            return disruptive
        if len(focused) != 1:
            raise Fault("STALE_FRAME", "Need one verified focused control.")
        if tool == "keyboard_chord":
            if not editable_ok:
                return True
            allowed = {normalize_shortcut(s) for s in target.get("shortcuts", [])}
            keys = "+".join(shortcut(args["keys"]))
            return disruptive or keys not in allowed
        if tool == "keyboard_press":
            k = normalize_key(args["key"])
            is_char = len(k) == 1 and k.isalnum()
            if editable_ok:
                return disruptive or not (is_char or k in _ROUTINE_EDITOR_KEYS)
            if is_char or k in _EDIT_ONLY_KEYS:
                raise Fault("STALE_FRAME", "Need one verified focused editable field.")
            return True
    if tool.startswith("ui_"):
        matches = [e for e in meta["elements"] if e["id"] == args["element_id"]]
        if len(matches) != 1:
            raise Fault("STALE_FRAME", "Accessible target changed.")
        e = matches[0]
        if tool == "ui_set_value" and not e["editable"]:
            raise Fault("POLICY_DENIED", "Only editable accessible fields are eligible.")
        return disruptive or bool(
            RISK.search(e["name"])
            or PROTECTED.search(e["name"])
            or (tool == "ui_invoke" and e["name"] not in target.get("invokes", []))
        )
    if tool == "pointer_move":
        return disruptive

    def routine(x, y):
        hits = []
        for e in meta["elements"]:
            l, t, w, h = e["bounds"]
            if l <= x < l + w and t <= y < t + h:
                if RISK.search(e["name"]) or PROTECTED.search(e["name"]):
                    return False
                if e["editable"] or e["name"] in target.get("invokes", []):
                    hits.append(e)
        if len(hits) <= 1:
            return len(hits) == 1
        if all(h["editable"] for h in hits):
            innermost = [
                h
                for h in hits
                if not any(
                    o is not h
                    and o["bounds"][0] >= h["bounds"][0]
                    and o["bounds"][1] >= h["bounds"][1]
                    and o["bounds"][0] + o["bounds"][2] <= h["bounds"][0] + h["bounds"][2]
                    and o["bounds"][1] + o["bounds"][3] <= h["bounds"][1] + h["bounds"][3]
                    for o in hits
                )
            ]
            return len(innermost) == 1
        return False

    return disruptive or (
        args.get("button", "left") != "left"
        or not routine(args["x"], args["y"])
        or (tool == "pointer_drag" and not routine(args["to_x"], args["to_y"]))
    )


def guest_result(tool, args, r, session):
    """Limit data leaving the guest to the specific profile's output vocabulary."""
    bad = Fault("OUTCOME_UNKNOWN", "Guest returned an unexpected result. Inspect the guest locally.")
    if tool.startswith("guest_file"):
        length = r.get("bytes")
        if r.get("transferred") is not True or type(length) is not int or not 0 <= length <= 1048576:
            raise bad
        return {"transferred": True, "bytes": length}
    profile = args["profile"]
    stamp = r.get("timestamp", "")
    scope = session if profile == "editor" else "guest-user"
    if (
        r.get("profile") != profile
        or r.get("session") != scope
        or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", stamp)
    ):
        raise bad
    base = {"profile": profile, "session": scope, "timestamp": stamp}
    if profile == "system" and all(
        re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", r.get(k, "")) for k in ("system", "architecture")
    ):
        return dict(base, system=r["system"], architecture=r["architecture"])
    if profile == "editor" and r.get("dispatched") is True:
        return dict(base, dispatched=True, verified=False)
    if profile == "pki_status" and re.fullmatch(r"PKI-[0-9]{3,6}", r.get("code", "")):
        return dict(base, code=r["code"])
    if (
        profile == "ldap_status"
        and r.get("service") == args["parameters"]["service"]
        and r.get("status") in {"active", "inactive", "activating", "failed", "unknown"}
    ):
        return dict(base, service=r["service"], status=r["status"])
    raise bad
