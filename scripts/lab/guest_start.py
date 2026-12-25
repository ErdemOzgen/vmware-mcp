"""Start the enrolled helper interactively in the disposable guest. No startup hook."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from guest_drivers.service import identity, serve
from vmcontrol.config import private


def windows_session():
    import ctypes
    from ctypes import wintypes

    import win32api
    import win32security

    session = wintypes.DWORD()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        raise RuntimeError("Cannot establish Windows console session.")
    is_remote = ctypes.windll.user32.GetSystemMetrics(0x1000) != 0
    active_console = ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()
    if (
        ctypes.windll.shell32.IsUserAnAdmin()
        or session.value < 1
        or is_remote
        or active_console != session.value
    ):
        raise RuntimeError("Use the normal interactive unelevated local console account.")
    path = Path(tempfile.mkdtemp(prefix="vmcontrol-"))
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    try:
        owner = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        win32api.CloseHandle(token)
    acl = win32security.ACL()
    acl.AddAccessAllowedAceEx(win32security.ACL_REVISION, 3, 0x1F01FF, owner)
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        acl,
        None,
    )
    private(path, True)
    return path, str(session.value)


def default_linux_editor(apps: list[str]) -> str:
    for candidate in apps:
        found = shutil.which(candidate)
        if found:
            resolved = Path(found).resolve()
            if resolved.is_file():
                return str(resolved)
    return "/usr/bin/mousepad"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--editor", help="Absolute path to the enrolled guest editor")
    args = parser.parse_args(argv)
    if os.name != "nt":
        os.umask(0o077)
    source = Path(__file__).resolve().parent / "pair"
    cfg = json.loads((source / "enrollment.json").read_text())
    if identity() != cfg["uuid"]:
        raise RuntimeError("Wrong VM. Check disposable pairing.")
    if sys.platform == "win32":
        path, cfg["session"] = windows_session()
        cfg["editor"] = args.editor or str(Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe")
    else:
        if (
            os.geteuid() == 0
            or os.environ.get("XDG_SESSION_TYPE") != "x11"
            or os.environ.get("WAYLAND_DISPLAY")
            or os.environ.get("SSH_CONNECTION")
            or not os.environ.get("DISPLAY")
            or not os.environ.get("XDG_SESSION_ID")
        ):
            raise RuntimeError("Use the normal local X11 desktop account.")
        runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
        path = Path(tempfile.mkdtemp(prefix="vmcontrol-", dir=runtime_dir or None))
        path.chmod(0o700)
        cfg.update(
            display=os.environ["DISPLAY"],
            session=os.environ["XDG_SESSION_ID"],
            editor=args.editor or default_linux_editor(cfg.get("apps", [])),
        )
    try:
        for field, name in (("ca", "ca.pem"), ("cert", "identity.pem"), ("key", "identity.key")):
            dest = path / name
            shutil.copyfile(source / name, dest)
            if os.name != "nt":
                dest.chmod(0o600)
            cfg[field] = str(dest)
        cfg["profiles"] = ["editor"]
        enrollment = path / "enrollment.json"
        enrollment.write_text(json.dumps(cfg))
        if os.name != "nt":
            enrollment.chmod(0o600)
        private(enrollment)
        print("VM identity verified. Starting the guest helper on the host-only network.", flush=True)
        print("Keep this window open. Press Ctrl+C here to stop.", flush=True)
        serve(enrollment)
    except KeyboardInterrupt:
        pass
    finally:
        for name in ("ca.pem", "identity.pem", "identity.key", "enrollment.json"):
            (path / name).unlink(missing_ok=True)
        path.rmdir()


if __name__ == "__main__":
    main()
