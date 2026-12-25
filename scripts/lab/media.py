"""Prepare VM-bound read-only optical media for a disposable lab copy.

Never mounts anything on the host. Dry-run by default; pass --apply to generate pairing and ISO.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from scripts.lab.copy_guests import need
from scripts.pair import generate
from vmcontrol.config import directory, private_address, root_path
from vmcontrol.providers.local import bios_uuid, isolation_blockers, read_vmx

FILES = Path(__file__).resolve().parent
PROJECT = FILES.parents[1]


def render(template: Path, replacements: dict[str, str]) -> str:
    text = template.read_text()
    for token, value in replacements.items():
        text = text.replace(token, value)
    return text


def fill(iso: Path, args, uuid: str, pair: Path):
    win = args.kind == "windows"
    staging = args.staging_dir
    runtime = directory(iso / "runtime")
    tokens = {
        "__UUID__": uuid,
        "__GUEST_IP__": args.guest_ip,
        "__HOST_IP__": args.host_ip,
        "__PORT__": str(args.port),
    }
    if win:
        archive = staging / "win" / "python.zip"
        need(
            archive.is_file(),
            "Provide staged Windows embeddable Python zip at <staging>/win/python.zip.",
        )
        if args.python_zip_sha256:
            actual = hashlib.sha256(archive.read_bytes()).hexdigest()
            need(actual == args.python_zip_sha256.lower(), "Staged Python zip SHA-256 mismatch.")
        with zipfile.ZipFile(archive) as z:
            z.extractall(runtime)
        (runtime / "python312._pth").write_text("python312.zip\n.\nLib\\site-packages\nimport site\n")
        shutil.copytree(staging / "win" / "lib", runtime / "Lib" / "site-packages")
        for dll in (staging / "win" / "lib" / "pywin32_system32").glob("*.dll"):
            shutil.copyfile(dll, runtime / dll.name)
        for out in ("Setup.cmd", "Network.cmd", "Teardown.cmd"):
            (iso / out).write_text(render(FILES / out.lower(), tokens), newline="\r\n")
    else:
        for rel in ("linux/lib", "linux/wheels", "rpms"):
            src = staging / rel
            if src.is_dir():
                dest = runtime / "lib" if rel == "linux/lib" else iso / Path(rel).name
                shutil.copytree(src, dest)
        seed_file = staging / "seed.txt"
        packages = seed_file.read_text().strip() if seed_file.is_file() else ""
        linux_tokens = {**tokens, "__PACKAGES__": packages}
        setup = iso / "setup.sh"
        setup.write_text(render(FILES / "rocky.sh", linux_tokens))
        setup.chmod(0o755)
        start = runtime / "start.sh"
        start.write_text(render(FILES / "start-rocky.sh", linux_tokens))
        start.chmod(0o755)
    shutil.copytree(pair / "guest", runtime / "pair")
    shutil.copyfile(FILES / "guest_start.py", runtime / "guest_start.py")
    directory(runtime / "guest_drivers")
    for module in ["__init__", "common", "service", "windows" if win else "linux"]:
        shutil.copyfile(PROJECT / f"guest_drivers/{module}.py", runtime / f"guest_drivers/{module}.py")
    directory(runtime / "vmcontrol")
    for module in ["__init__", "config", "errors", "schema", "staging", "channel"]:
        shutil.copyfile(PROJECT / f"vmcontrol/{module}.py", runtime / f"vmcontrol/{module}.py")
    need(not any(f.is_symlink() for f in iso.rglob("*")), "No linked files allowed.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=("windows", "linux"))
    parser.add_argument(
        "--lab-dir",
        required=True,
        type=Path,
        help="Absolute lab directory containing <kind>/<kind>.vmx",
    )
    parser.add_argument(
        "--staging-dir",
        required=True,
        type=Path,
        help="Absolute operator-prepared offline runtime staging directory",
    )
    parser.add_argument(
        "--guest-ip",
        help="Private host-only guest IP (default 192.168.233.11 for windows, 192.168.233.10 for linux)",
    )
    parser.add_argument(
        "--host-ip",
        default="192.168.233.1",
        help="Private host-only coordinator IP allowed by guest firewall (default 192.168.233.1)",
    )
    parser.add_argument("--port", type=int, default=45430)
    parser.add_argument(
        "--session", help="Guest interactive session ID (default 1 for windows, 2 for linux)"
    )
    parser.add_argument("--app", help="Allowed guest editor basename (default notepad.exe or mousepad)")
    parser.add_argument("--display", help="Linux X11 display (default :0 on linux; omitted on windows)")
    parser.add_argument(
        "--guest-dir",
        help="Absolute credential directory inside the guest",
    )
    parser.add_argument(
        "--python-zip-sha256",
        help="Optional expected lowercase SHA-256 of <staging-dir>/win/python.zip",
    )
    parser.add_argument(
        "--xorriso",
        default=Path("/usr/bin/xorriso"),
        type=Path,
        help="Absolute path to xorriso executable",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Generate pairing (if absent) and build guest-setup.iso (default is dry-run validation)",
    )
    args = parser.parse_args(argv)
    win = args.kind == "windows"
    args.guest_ip = private_address(args.guest_ip or ("192.168.233.11" if win else "192.168.233.10"))
    args.host_ip = private_address(args.host_ip)
    args.session = args.session or ("1" if win else "2")
    args.app = args.app or ("notepad.exe" if win else "mousepad")
    args.display = None if win else (args.display or ":0")
    args.guest_dir = args.guest_dir or (
        r"C:\Users\lab\.vmcontrol-guest" if win else "/home/lab/.vmcontrol-guest"
    )
    return args


def build(args):
    if os.name != "nt":
        os.umask(0o077)
    need(
        args.lab_dir.is_absolute() and args.lab_dir.resolve() == args.lab_dir, "Use absolute --lab-dir."
    )
    need(
        args.staging_dir.is_absolute() and args.staging_dir.is_dir(),
        "Provide an existing absolute --staging-dir.",
    )
    need(
        args.xorriso.is_absolute()
        and args.xorriso.resolve(strict=True) == args.xorriso
        and args.xorriso.is_file(),
        "Provide a resolved absolute xorriso executable path.",
    )
    folder = args.lab_dir / args.kind
    out = folder / "guest-setup.iso"
    need(
        not out.exists() and not list(folder.glob("*.vmx.lck")),
        "Build fresh media only before first boot.",
    )
    vmx = read_vmx(folder / (args.kind + ".vmx"))
    need(
        not isolation_blockers(vmx) and vmx.get("ethernet0.connectiontype") == "hostonly",
        "Verify disposable isolation and host-only networking.",
    )
    uuid = bios_uuid(vmx)
    if not args.apply:
        print(
            f"[dry-run] Validated {args.kind} ({uuid}) at {folder}. "
            f"Pass --apply to create pairing and {out}."
        )
        return
    pair = directory(root_path(True)) / ("pair-" + args.kind)
    if not pair.exists():
        generate(
            uuid=uuid,
            host=args.guest_ip,
            port=args.port,
            session=args.session,
            app=args.app,
            out=pair,
            guest_dir=args.guest_dir,
            display=args.display,
        )
    need(json.loads((pair / "guest/enrollment.json").read_text())["uuid"] == uuid, "Wrong pairing.")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        iso = Path(temp)
        fill(iso, args, uuid, pair)
        subprocess.run(
            [
                str(args.xorriso),
                "-as",
                "mkisofs",
                "-quiet",
                "-iso-level",
                "3",
                "-R",
                "-J",
                "-joliet-long",
                "-V",
                "VMCONTROL",
                "-o",
                str(out),
                str(iso),
            ],
            shell=False,
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            env={"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"},
        )
    print("New read-only installation media prepared for", args.kind, out.stat().st_size, "bytes")


if __name__ == "__main__":
    build(parse_args())
