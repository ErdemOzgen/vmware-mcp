"""Explicit enrollment only. No fallback from live providers to simulation."""

from ..channel import Helper
from ..errors import Fault


def management(target, live):
    provider = target["provider"]
    if not live and provider == "fake":
        from .fake import Fake

        return Fake(target)
    if provider in ("workstation", "fusion"):
        from .local import Local

        return Local(target)
    if provider in ("esxi", "vcenter"):
        from .vsphere import VSphere

        return VSphere(target)
    raise Fault("VM_NOT_ALLOWED", "Unsupported provider in this operating mode.")


class Disabled:
    def __init__(self, reason):
        self.reason = reason

    def health(self):
        raise self.reason

    def release(self):
        pass


def paths(target, manager, version):
    if target["provider"] == "fake":
        desktop = manager if target["backend"] == "fake" else None
        helper = None if (target.get("helper_disabled") or target.get("helper") is False) else manager
        return desktop, helper
    helper = Helper(target) if target.get("helper") else None
    if target["backend"] == "console":
        from .rfb import RFB

        try:
            console = RFB(target, helper)
            console.bind(version)
        except Fault as e:
            console = Disabled(e)
        return console, helper
    return (helper if target["backend"] == "helper" else None), helper


def probe(desktop, helper):
    data = {"desktop": False, "displays": [], "input": False}
    guest = {}
    blockers = []
    if helper:
        try:
            guest = helper.health()
        except Fault as e:
            blockers.append(e.message)
    if desktop:
        try:
            data = (guest or data) if desktop is helper else desktop.health()
            if data.get("blocker"):
                blockers.append(data["blocker"])
        except Fault as e:
            blockers.append(e.message)
    else:
        blockers.append(
            "No console or interactive helper selected. Enroll a VM-specific desktop backend."
        )
    return data, guest, blockers


def _reason_from(*checks, fallback):
    for condition, message in checks:
        if not condition:
            return message
    return fallback


def report(target, status, desktop, guest, grant, coord, live):
    backend = target["backend"]
    session = desktop.get("session", "unavailable")
    displays = list(desktop.get("displays") or [])
    scoped = f"{session} ({', '.join(displays)})" if session != "unavailable" and displays else session
    available = status["capabilities"]
    is_running = status["state"] == "running"
    not_paused = not coord["paused"]
    not_quarantined = not coord["quarantine"]
    ready = bool(desktop.get("desktop") and displays and is_running)
    isolated = bool(status["isolation"] and target["isolation_verified"])
    authority = grant == "control" and not_paused and not_quarantined
    apps = guest.get("apps", target["apps"])
    control = ready and desktop.get("input", True) and isolated and authority and bool(apps)

    helper_provider = "fake" if target["provider"] == "fake" else "helper"
    visual_helper = helper_provider if (backend == "console" and desktop.get("input")) else backend
    desktop_blocker = desktop.get("blocker")
    mgmt_blocker = status["blockers"][0] if status.get("blockers") else None
    profiles = guest.get("profiles", target["profiles"]) if guest else []
    files = guest.get("files", target["files"]) if guest else []
    editor_only = bool(profiles) and set(profiles) == {"editor"}

    def cap(ok, provider, scope, prereq, reason=None, probed=True):
        if not live:
            evidence = "simulated"
        elif ok or probed:
            evidence = "detected"
        else:
            evidence = "documented"
        return {
            "available": bool(ok),
            "provider": provider,
            "scope": scope,
            "prerequisites": prereq,
            "reason": None if ok else (reason or prereq),
            "evidence": evidence,
        }

    def visual(ok, provider, required, reason, probed=True):
        return cap(ok, provider, scoped, required, reason, probed=probed)

    def managed(ok, scope, needed, reason, probed=True):
        return cap(ok, target["provider"], scope, needed, reason, probed=probed)

    interaction = "Requires approved VM isolation, control grant, active unlocked enrolled desktop and fresh frame."
    control_reason = _reason_from(
        (not_paused, "Operator stop or VM pause is latched."),
        (not_quarantined, "VM input is quarantined pending operator reset."),
        (grant == "control", f"Client grant is {grant}; control grant required."),
        (is_running, f"VM power state is {status['state']}; running VM required."),
        (backend != "none", "No desktop backend enrolled (backend is none)."),
        (
            bool(desktop.get("desktop") and displays),
            desktop_blocker or "Enrolled interactive desktop or display is unavailable.",
        ),
        (
            desktop.get("input", True),
            desktop_blocker or "Console backend is configured for observation only.",
        ),
        (
            status["isolation"],
            mgmt_blocker or "VMware guest isolation blockers remain unresolved.",
        ),
        (target["isolation_verified"], "Operator has not attested cold-boot isolation_verified."),
        (bool(apps), "No approved foreground guest applications are enrolled."),
        fallback=interaction,
    )
    if (
        not control
        and target["provider"] in ("vcenter", "esxi")
        and status.get("native_console_note")
        and backend == "none"
    ):
        control_reason = f"{control_reason} {status['native_console_note']}"

    screenshot_reason = _reason_from(
        (not_paused, "Operator stop or VM pause is latched."),
        (is_running, f"VM power state is {status['state']}; running VM required."),
        (backend != "none", "No desktop backend enrolled (backend is none)."),
        (
            bool(desktop.get("desktop") and displays),
            desktop_blocker or "Enrolled display is unavailable.",
        ),
        (target["share_images"], "Image sharing is disabled in operator policy (share_images=false)."),
        fallback="Enroll active display and explicitly permit image sharing.",
    )
    a11y_reason = _reason_from(
        (not_paused, "Operator stop or VM pause is latched."),
        (is_running, f"VM power state is {status['state']}; running VM required."),
        (backend != "none", "No desktop backend enrolled (backend is none)."),
        (
            bool(desktop.get("desktop") and displays),
            desktop_blocker or "Enrolled interactive desktop is unavailable.",
        ),
        (bool(desktop.get("accessibility")), "Selected backend does not expose UIA or AT-SPI."),
        fallback="Accessible guest application and UIA or AT-SPI.",
    )
    unicode_reason = (
        control_reason
        if not control
        else "Selected backend does not support verified guest Unicode text entry."
    )

    guest_ops_ok = bool(guest and profiles and authority and is_running) and (
        not editor_only or (ready and isolated)
    )
    guest_ops_reason = _reason_from(
        (not_paused, "Operator stop or VM pause is latched."),
        (not_quarantined, "VM input is quarantined pending operator reset."),
        (grant == "control", f"Client grant is {grant}; control grant required."),
        (is_running, f"VM power state is {status['state']}; running VM required."),
        (bool(guest), "Authenticated guest helper is not enrolled or unreachable."),
        (bool(profiles), "No diagnostic profiles are enabled in both host policy and guest enrollment."),
        (
            not editor_only or (ready and isolated),
            "Editor profile requires verified isolation and an active interactive desktop.",
        ),
        fallback="Enable an authenticated guest profile and control grant.",
    )
    guest_ops_scope = session if editor_only and session != "unavailable" else "guest-user"

    file_ok = bool(guest and files and authority and is_running)
    file_reason = _reason_from(
        (not_paused, "Operator stop or VM pause is latched."),
        (not_quarantined, "VM input is quarantined pending operator reset."),
        (grant == "control", f"Client grant is {grant}; control grant required."),
        (is_running, f"VM power state is {status['state']}; running VM required."),
        (bool(guest), "Authenticated guest helper is not enrolled or unreachable."),
        (bool(files), "No staging files are allowlisted in both host policy and guest enrollment."),
        fallback="Allowlisted files and authenticated staging roots.",
    )

    mgmt_ok = status["state"] != "unknown"
    mgmt_reason = mgmt_blocker or "Management provider could not verify VM state."

    snap_mutable = (
        any(t in available for t in ("snapshot_create", "snapshot_restore", "snapshot_delete"))
        and authority
    )
    snap_ok = "snapshot_list" in available and mgmt_ok
    snap_scope = "VM (read-write with approval)" if snap_mutable else "VM (read-only)"
    snap_reason = _reason_from(
        (mgmt_ok, mgmt_reason),
        (
            "snapshot_list" in available,
            mgmt_blocker or "Snapshot listing is unavailable on this provider.",
        ),
        fallback="Provider snapshot privileges. Changes need approval.",
    )

    dev_mutable = (
        any(t in available for t in ("device_connect", "device_disconnect", "iso_mount", "iso_eject"))
        and authority
    )
    dev_ok = "device_list" in available and mgmt_ok
    dev_scope = "VM (virtual NIC/ISO control with approval)" if dev_mutable else "VM (inventory only)"
    dev_reason = _reason_from(
        (mgmt_ok, mgmt_reason),
        ("device_list" in available, mgmt_blocker or "Virtual device inventory is unavailable."),
        fallback="Approved virtual devices only. Changes need approval.",
    )

    desktop_probed = backend != "none" or bool(desktop_blocker)
    return {
        "management": managed(
            mgmt_ok,
            "VM",
            "Verified provider identity, build and permissions.",
            mgmt_reason,
        ),
        "guest_operations": cap(
            guest_ops_ok,
            helper_provider,
            guest_ops_scope,
            "Enable an authenticated guest profile and control grant.",
            guest_ops_reason,
            probed=bool(guest) or bool(target.get("helper")) or not is_running or not authority,
        ),
        "screenshots": visual(
            ready and target["share_images"] and not_paused,
            backend,
            "Enroll active display and explicitly permit image sharing.",
            screenshot_reason,
            probed=desktop_probed or not_paused is False or not target["share_images"],
        ),
        "pointer": visual(
            control,
            backend,
            interaction,
            control_reason,
            probed=desktop_probed or not authority or not is_running or not isolated,
        ),
        "keyboard": visual(
            control,
            backend,
            interaction,
            control_reason,
            probed=desktop_probed or not authority or not is_running or not isolated,
        ),
        "unicode": visual(
            control and bool(desktop.get("unicode")),
            visual_helper,
            "Verified guest Unicode entry and focused editable field.",
            unicode_reason,
            probed=desktop_probed or not authority or not is_running or not isolated,
        ),
        "accessibility": visual(
            ready and bool(desktop.get("accessibility")) and not_paused,
            visual_helper,
            "Accessible guest application and UIA or AT-SPI.",
            a11y_reason,
            probed=desktop_probed or not_paused is False,
        ),
        "file_transfer": cap(
            file_ok,
            helper_provider,
            "private staging",
            "Allowlisted files and authenticated staging roots.",
            file_reason,
            probed=bool(guest) or bool(target.get("helper")) or not is_running or not authority,
        ),
        "snapshots": managed(
            snap_ok,
            snap_scope,
            "Provider snapshot privileges. Changes need approval.",
            snap_reason,
        ),
        "virtual_devices": managed(
            dev_ok,
            dev_scope,
            "Approved virtual devices only. Changes need approval.",
            dev_reason,
        ),
        "pre_login": visual(
            False,
            backend,
            "No authenticated focus proof for protected boot or login prompts. Human takeover required.",
            "No authenticated focus proof for protected boot or login prompts. Human takeover required.",
            probed=False,
        ),
    }
