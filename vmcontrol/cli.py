"""Operator-only CLI and explicit MCP process launcher."""

import argparse
import json
import os
import platform
import plistlib
import sys
import time
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from pydantic import TypeAdapter

from .config import Settings, enroll, root_path
from .coord import Authority
from .errors import Fault
from .schema import Id


def _optional_version(pkg: str) -> str | None:
    try:
        return version(pkg)
    except PackageNotFoundError:
        return None


def doctor(vmx=None):
    info = {
        "python": platform.python_version(),
        "architecture": platform.machine(),
        "host": f"{platform.system()} {platform.release()}",
        "mcp": version("mcp"),
        "pillow": version("pillow"),
        "optional_dependencies": {
            "pyvmomi": _optional_version("pyvmomi"),
            "uvicorn": _optional_version("uvicorn"),
            "keyring": _optional_version("keyring"),
            **({"pywin32": _optional_version("pywin32")} if os.name == "nt" else {}),
        },
        "vmrun": [],
        "live_connections": False,
    }
    candidates = [
        "/usr/bin/vmrun",
        "/Applications/VMware Fusion.app/Contents/Library/vmrun",
        r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
        r"C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    ]
    info["vmrun"] = [p for p in candidates if Path(p).is_file()]
    from .providers.local import _help, bios_uuid, isolation_blockers, read_vmx

    if sys.platform == "linux":
        info["vmmon"] = Path("/dev/vmmon").exists()
        config = Path("/etc/vmware/config")
        if config.is_file():
            from .providers.local import _settings

            try:
                product, _ = _settings(config)
                info["product"] = {
                    k: product.get("product." + k) for k in ("name", "version", "buildnumber")
                }
            except Fault:
                info["product"] = "unavailable"
    elif sys.platform == "darwin":
        plist = Path("/Applications/VMware Fusion.app/Contents/Info.plist")
        if plist.is_file():
            try:
                with plist.open("rb") as f:
                    meta = plistlib.load(f)
                info["product"] = {
                    "name": meta.get("CFBundleName"),
                    "version": meta.get("CFBundleShortVersionString"),
                    "buildnumber": meta.get("CFBundleVersion"),
                }
            except (OSError, plistlib.InvalidFileException):
                info["product"] = "unavailable"
    elif sys.platform == "win32":
        try:
            import winreg

            for key_path in (
                r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation",
                r"SOFTWARE\VMware, Inc.\VMware Workstation",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
                        info["product"] = {
                            "name": "VMware Workstation",
                            "version": winreg.QueryValueEx(k, "ProductVersion")[0],
                            "buildnumber": winreg.QueryValueEx(k, "BuildNumber")[0],
                        }
                        break
                except OSError:
                    continue
        except ImportError:
            pass
    if info["vmrun"]:
        path = info["vmrun"][0]
        try:
            build, usage = _help(path, Path(path).stat().st_mtime_ns)
            info.update(vmrun_version=build, nogui="nogui" in usage)
        except Fault as e:
            info["vmrun_blocker"] = e.message
    if vmx:
        data = read_vmx(vmx)
        info.update(guest_uuid=bios_uuid(data), isolation_blockers=isolation_blockers(data))
    return info


def parse():
    cli = argparse.ArgumentParser(prog="vmcontrol")
    commands = cli.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    mode = serve.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--live", action="store_true")
    serve.add_argument("--client", required=True)
    serve.add_argument("--credential", type=Path)
    serve.add_argument("--http", action="store_true", help="Private TLS only, opt in via live policy")
    commands.add_parser("init").add_argument("--client", required=True)
    check = commands.add_parser("doctor")
    check.add_argument("--vmx", type=Path)
    check.add_argument(
        "--client", help="Validate local live policy and credentials, without network probes"
    )
    for name in ("stop", "pause", "resume", "reset", "pending", "approve", "evidence"):
        p = commands.add_parser(name)
        p.add_argument("--demo", action="store_true", help="Operate on simulated state instead")
        if name in ("pause", "reset", "resume", "evidence"):
            p.add_argument("vm_id", nargs="?" if name == "resume" else None)
        if name == "approve":
            p.add_argument("request_id")
        if name == "reset":
            p.add_argument("--confirmed-released", action="store_true", required=True)
    return cli.parse_args()


def execute(args):
    command = args.command
    if command == "doctor":
        info = doctor(args.vmx)
        if args.client:
            cfg = Settings(args.client, True)
            auth = Authority(cfg.home)
            auth.bind(cfg.targets)
            info["policy_valid"] = True
            info["enrolled"] = cfg.grants
            info["coordinator"] = {
                "global_paused": auth.status("*")["paused"],
                "targets": {vm: auth.status(vm) for vm in cfg.grants},
            }
            info["ocr_binaries"] = {
                vm: bool(t.get("ocr_binary") and Path(t["ocr_binary"]).is_file())
                for vm, t in cfg.targets.items()
                if t.get("ocr_binary")
            }
        return info
    if command == "serve":
        from .engine import Engine
        from .server import run

        cfg = Settings(args.client, args.live, credential=args.credential)
        run(Engine(cfg), args.http)
        return
    if command == "init":
        home = root_path(True)
        enroll(home, args.client)
        return {"policy": str(home / "policy.json"), "client": args.client, "grants": []}
    start = time.monotonic()
    home = root_path(not args.demo)
    auth = Authority(home)
    vm = TypeAdapter(Id).validate_python(args.vm_id) if getattr(args, "vm_id", None) else "*"
    if command == "evidence":
        return auth.evidence(vm)
    if command == "pending":
        return auth.pending()
    audit_vm = vm
    if command == "approve":
        result = auth.approve(args.request_id)
        audit_vm = result["vm_id"]
    elif command == "reset":
        auth.reset(vm)
        result = {"quarantine_cleared": True, "paused": True}
    else:
        sent = auth.stop(vm, resume=command == "resume")
        result = {
            "command": command,
            "vm_id": vm,
            "submitted": sent,
            "warning": "Already submitted operations may still finish." if sent else None,
        }
    auth.audit("local-operator", audit_vm, command, start, "OK", None, decision="allow", prune=False)
    return result


def main():
    if os.name != "nt":
        os.umask(0o077)
    args = parse()
    try:
        result = execute(args)
        if result is not None:
            print(json.dumps(result, indent=2))
    except KeyboardInterrupt:
        return
    except Exception as e:  # noqa: BLE001 - sanitize all provider errors
        print(
            e.message
            if isinstance(e, Fault)
            else "Operation failed. Check private policy, enrollment, permissions and dependencies.",
            file=sys.stderr,
        )
        sys.exit(2)
