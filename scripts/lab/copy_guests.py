"""Make independent powered-off Workstation copies without opening either original in VMware.

Dry-run by default. Pass --apply with explicit source and destination directories to copy.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from uuid import UUID

from vmcontrol.config import create_file, directory
from vmcontrol.providers.local import bios_uuid, isolation_blockers, read_vmx


def need(test, message):
    if not test:
        raise RuntimeError(message)


def stamp(file: Path):
    s = file.lstat()
    need(stat.S_ISREG(s.st_mode) and file.resolve() == file, "Only direct regular source files allowed.")
    return [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def inspect_source(parent: Path, name: str, os_id: str):
    folder = parent / name
    vmx = folder / (name + ".vmx")
    data = read_vmx(vmx)
    need(data["guestos"] == os_id and data.get("softpoweroff") == "TRUE", "Require clean power off.")
    need(not data.get("checkpoint.vmstate") and not list(folder.glob("*.vmdk.lck")), "Disk in use.")
    need(data.get("nvme0:0.filename") == name + ".vmdk", "Unexpected disk mapping.")
    desc = folder / data["nvme0:0.filename"]
    stamp(desc)
    descriptor = desc.read_text()
    need(
        "parentCID=ffffffff" in descriptor and "parentFileNameHint" not in descriptor,
        "Unexpected parent.",
    )
    extents = [i for i in descriptor.splitlines() if i and i[0].isupper() and not i.startswith("CID=")]
    pattern = r'RW [0-9]+ SPARSE "(' + re.escape(name) + r'-s[0-9]{3}\.vmdk)"'
    parts = [re.fullmatch(pattern, line) for line in extents]
    need(parts and all(parts), "Unexpected disk descriptor.")
    files = [desc, *(folder / p[1] for p in parts), folder / (name + ".nvram")]
    return {f.name: stamp(f) for f in [vmx, *files]}, data, files


def make_config(kind: str, name: str, osid: str, data: dict[str, str], raw: bytes) -> bytes:
    p = {
        ".encoding": "UTF-8",
        "config.version": "8",
        "virtualHW.version": data.get("virtualhw.version", "22"),
        "virtualHW.productCompatibility": "hosted",
        "displayName": "VMControl disposable " + kind,
        "guestOS": osid,
        "nvram": name + ".nvram",
        "firmware": data.get("firmware", "efi" if kind == "windows" else "bios"),
        "uuid.bios": raw[:8].hex(" ") + "-" + raw[8:].hex(" "),
        "uuid.action": "keep",
        "memsize": "4096",
        "numvcpus": "2",
        "cpuid.coresPerSocket": "2",
        "mks.enable3d": "FALSE",
        "hpet0.present": "TRUE",
        "svga.vramSize": "134217728",
        "nvme0.present": "TRUE",
        "nvme0.pciSlotNumber": data["nvme0.pcislotnumber"],
        "nvme0:0.present": "TRUE",
        "nvme0:0.fileName": name + ".vmdk",
        "ethernet0.present": "TRUE",
        "ethernet0.virtualDev": data["ethernet0.virtualdev"],
        "ethernet0.connectionType": "hostonly",
        "ethernet0.addressType": "generated",
        "ethernet0.startConnected": "TRUE",
        "ethernet0.pciSlotNumber": "160",
        "sata0.present": "TRUE",
        "sata0:1.present": "TRUE",
        "sata0:1.deviceType": "cdrom-image",
        "sata0:1.fileName": "guest-setup.iso",
        "sata0:1.startConnected": "TRUE",
        "sata0:1.autodetect": "FALSE",
        "sata0:1.clientDevice": "FALSE",
        "tools.remindInstall": "FALSE",
        "tools.syncTime": "FALSE",
        "isolation.tools.setGUIOptions.enable": "FALSE",
        "isolation.tools.unity.disable": "TRUE",
        "sharedFolder.maxNum": "0",
        "usb.generic.allowHID": "FALSE",
        "usb.generic.allowCCID": "FALSE",
        "usb.generic.autoconnect": "FALSE",
        "RemoteDisplay.vnc.enabled": "FALSE",
        "powerType.powerOff": "soft",
        "powerType.reset": "soft",
        "powerType.suspend": "soft",
    }
    for dev in [
        "usb",
        "usb_xhci",
        "usb_ccid",
        "ehci",
        "floppy0",
        "sound",
        "serial0",
        "parallel0",
        "vmci0",
    ]:
        p[dev + ".present"] = "FALSE"
    for key in ["copy", "paste", "dnd", "hgfs", "hgfsServerSet"]:
        p[f"isolation.tools.{key}.disable"] = "TRUE"
    p.update(
        {
            k: v
            for k, v in data.items()
            if re.fullmatch(r"pcibridge[04567]\.(present|pcislotnumber|virtualdev|functions)", k)
        }
    )
    return "".join(f'{k} = "{v}"\n' for k, v in p.items()).encode()


def check_no_running(vmrun: Path):
    need(vmrun.is_absolute() and vmrun.is_file(), "Provide an absolute vmrun executable path.")
    data = subprocess.run(
        [str(vmrun), "-T", "ws", "list"],
        shell=False,
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=10,
        env={"HOME": str(Path.home()), "PATH": os.defpath, "LANG": "C", "LC_ALL": "C"},
    ).stdout.splitlines()
    need(data == [b"Total running VMs: 0"], "Need a quiet host with no active VM during copy.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-dir",
        required=True,
        type=Path,
        help="Absolute directory containing powered-off source VM folders",
    )
    parser.add_argument(
        "--dest-dir",
        required=True,
        type=Path,
        help="Fresh absolute directory where isolated disposable copies will be created",
    )
    parser.add_argument(
        "--win-source",
        default="example-win-template",
        help="Source Windows VM folder and base VMX name",
    )
    parser.add_argument("--win-guestos", default="windows9-64", help="Expected Windows guestOS value")
    parser.add_argument(
        "--linux-source",
        default="example-linux-template",
        help="Source Linux VM folder and base VMX name",
    )
    parser.add_argument("--linux-guestos", default="rockylinux-64", help="Expected Linux guestOS value")
    parser.add_argument("--vmrun", default=Path("/usr/bin/vmrun"), type=Path, help="Absolute vmrun path")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually copy disks and write isolated VMX files (default is dry-run validation)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if os.name != "nt":
        os.umask(0o077)
    parent = args.source_dir
    root = args.dest_dir
    need(parent.is_absolute() and parent.resolve() == parent, "Use a direct absolute --source-dir.")
    need(root.is_absolute() and root.resolve() == root, "Use a direct absolute --dest-dir.")
    need(not root.exists(), "--dest-dir must not already exist.")
    sources_spec = {
        "windows": (args.win_source, args.win_guestos),
        "linux": (args.linux_source, args.linux_guestos),
    }
    check_no_running(args.vmrun)
    sources = {k: inspect_source(parent, *params) for k, params in sources_spec.items()}
    size = sum(i[2] for record, _, _ in sources.values() for i in record.values())
    need(shutil.disk_usage(parent).free > size + 20 * 1024**3, "Insufficient free space.")
    if not args.apply:
        for k, (_, _, files) in sources.items():
            print(f"[dry-run] Verified {k} source ({len(files)} files). Pass --apply to copy to {root}.")
        return
    root.mkdir(mode=0o700, exist_ok=False)
    for k in ("linux", "windows"):
        name, osid = sources_spec[k]
        record, data, files = sources[k]
        dest = directory(root / k)
        raw = b"\x56\x4d" + os.urandom(14)
        expected = str(UUID(bytes_le=raw))
        need(expected != bios_uuid(data), "Duplicate identity.")
        print("Copying", k, len(files), "independent files", flush=True)
        for f in files:
            need(stamp(f) == record[f.name], "Source changed. Stop.")
            target = dest / f.name
            with f.open("rb") as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst, 4 * 1024**2)
                dst.flush()
                os.fsync(dst.fileno())
            need(
                stamp(target)[:2] != record[f.name][:2] and target.stat().st_size == record[f.name][2],
                "Incomplete disk.",
            )
        check_no_running(args.vmrun)
        need(record == inspect_source(parent, name, osid)[0], "Source changed during copy. Stop.")
        vmx = dest / (k + ".vmx")
        create_file(vmx, make_config(k, name, osid, data, raw))
        new = read_vmx(vmx)
        need(bios_uuid(new) == expected and not isolation_blockers(new), "Unsafe copy.")
        create_file(
            dest / "source.json",
            json.dumps(
                {
                    "stat": record,
                    "vmx_sha256": hashlib.sha256(
                        (parent / name / (name + ".vmx")).read_bytes()
                    ).hexdigest(),
                }
            ).encode(),
        )
        print("Verified", k, "copy, new BIOS UUID, separate disk files and isolation flags.", flush=True)


if __name__ == "__main__":
    main()
