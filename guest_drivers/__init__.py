"""Private guest-only driver entry point. The caller must attest the VM first."""

import sys

from vmcontrol.errors import Fault


def open_desktop(config: dict):
    if not config.get("session") or not isinstance(config.get("apps"), list) or not config["apps"]:
        raise Fault(
            "SESSION_MISMATCH", "Enroll the exact guest session and approved application basenames."
        )
    from .service import identity

    if not config.get("uuid") or identity() != config["uuid"]:
        raise Fault("VM_NOT_ALLOWED", "No matching guest enrollment.")
    if sys.platform == "win32":
        from .windows import Windows

        return Windows(config)
    if sys.platform == "linux":
        from .linux import Linux

        return Linux(config)
    raise Fault("UNSUPPORTED_CAPABILITY", "This helper requires an interactive Windows or X11 guest.")
