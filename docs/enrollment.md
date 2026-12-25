# Pair one interactive guest

This is an operator procedure for a disposable VM. The helper is an ordinary foreground process in the dedicated **guest** account. It may send input with that account's authority. Approve its installation, network rule and selected profiles separately. Keep the host desktop, credential paths and trusted operator CLI outside the AI client's unrelated tool permissions.

## Establish identity

1. Confirm VMware clipboard copy and paste, drag-and-drop, shared folders and physical-device redirection are disabled. Cold boot and check the new settings before attesting isolation in host policy. Use an isolated private network. Restrict the helper port in the guest firewall to the coordinator IP. Do not publish, forward to the Internet or expose a VMware console.
2. Enroll a unique, disposable guest. Verify the canonical BIOS UUID in VMware management and independently inside the guest. For local VMX files use `vmcontrol doctor --vmx /absolute/path/test.vmx`. For vSphere see [UUID order](vsphere.md). Reject duplicates. Match the precise interactive session and display using [driver prerequisites](drivers.md).
3. On Linux, compare `cat /sys/class/dmi/id/sys_vendor` and `cat /sys/class/dmi/id/product_uuid` inside the guest. The Linux kernel exposes `product_uuid` as `0400 root:root` by default, so the required non-root helper cannot read it without an explicit read-only grant. For a single boot, a guest administrator can run `chgrp <guest-group> /sys/class/dmi/id/product_uuid && chmod 0440 /sys/class/dmi/id/product_uuid`. To persist across reboots on a dedicated disposable VM only, add `/etc/udev/rules.d/99-vmcontrol-dmi.rules` containing:

```udev
SUBSYSTEM=="dmi", KERNEL=="id", RUN+="/bin/chgrp lab /sys/class/dmi/id/product_uuid", RUN+="/bin/chmod 0440 /sys/class/dmi/id/product_uuid"
```

Replace `lab` with the dedicated guest user's primary group, reload with `udevadm control --reload-rules && udevadm trigger --subsystem-match=dmi`, and verify readability under the unprivileged account. Do not run the helper as root. If access remains blocked, stop here.
4. On Windows, run `Get-CimInstance Win32_ComputerSystemProduct | Select-Object Vendor, UUID` and `(Get-Process -Id $PID).SessionId` in a normal PowerShell in the guest console session. Use the lowercase canonical UUID. Avoid Session 0 and RDP.
5. Keep clocks synchronized and choose a fixed private guest address. The same address serves as the guest's bind address and the host's destination. There is no network discovery. The helper is unavailable when these identities cannot be established.

## Create the pairing on the trusted operator machine

Run from the checkout with the installed virtual environment. First create the private host policy directory using `vmcontrol init --client codex` if needed. The new output path must be directly under an existing private directory. Use one fresh path per pairing. All addresses, UUIDs, names and session IDs below are fictitious.

For an X11 guest, run from a Unix host shell.

```sh
.venv/bin/python scripts/pair.py \
  --uuid 48cba3be-f1cf-4de5-b610-81f65464f123 \
  --host 192.168.233.10 --port 45430 --session 2 --app mousepad --display :0 \
  --out "$HOME/.vmcontrol/pair-linux" --guest-dir /home/lab/.vmcontrol-guest
```

For a Windows guest, this example uses PowerShell on the host.

```powershell
& .\.venv\Scripts\python.exe .\scripts\pair.py `
  --uuid 579b2ba2-832a-4af3-b411-cdb79f4c778c `
  --host 192.168.233.11 --port 45430 --session 1 --app notepad.exe `
  --out "$HOME\.vmcontrol\pair-win" --guest-dir 'C:\Users\lab\.vmcontrol-guest'
```

Host and guest OS choices are independent. Use the host shell's syntax with the **guest's** absolute credential destination. The generated hostname ending in `.invalid` is a TLS server name, verified without a DNS lookup. The private IP supplies the socket destination.

The pairing tool creates a dedicated certificate authority and two 30-day leaves with distinct client and server purposes. The CA private key stays in process memory. Each peer verifies its CA, certificate validity, SHA-256 leaf pin and exact `urn:uuid:` identity in TLS 1.3. The host checks the TLS server name. Every guest request rechecks the VMware vendor and UUID. A changed helper generation invalidates the session. A clone that copied the same UUID **and** credentials could impersonate its source. Exclude credentials from templates and snapshots when possible. Revoke and re-pair both guests whenever duplication is suspected.

- Keep `host/` private on the operator machine. Copy the contents of `host/helper.json` into the target's `helper` object in the private policy. Set `backend` to `helper`, check the target UUID, and match the guest's `apps`. Grant only observation until validated.
- Transfer only the contents of `guest/` over an independently authenticated, confidential operator channel to the exact guest directory. Never use host clipboard, VMware sharing or AI tool calls. Remove the transfer copy from the host after verification. Both identity keys are unencrypted PKCS#8 files protected by account permissions. Use this file-based secret provider only on an approved, encrypted local volume. Never store either bundle in the project or client configuration.
- On Unix, use mode `0700` for directories and `0600` for files with ownership by the intended account. On Windows, before copying, create a private directory owned by the account. In Properties → Security → Advanced disable inherited entries, grant this user control over the folder and descendants and remove access for other users. Only SYSTEM and Administrators may also have access. Verify child ACLs. Avoid shared, linked and synced paths.
- Guest profiles and filenames default to empty. Edit the private `enrollment.json` only after review. [Linux](../examples/guest/linux.json) and [Windows](../examples/guest/windows.json) examples illustrate optional fields. Preserve the generated identity values. The zero pins in those examples cannot be used. Enable the same profile or file IDs on the host. A changed session ID requires matching updates on both sides, a helper restart and a fresh control session.

## Start and verify inside the guest

Install the checkout and guest dependencies only inside the VM. Use a matching system Python 3.12 X11 environment with PyGObject as described in [drivers](drivers.md). Run one of the following from the guest checkout with the appropriate BIOS UUID after the operator has authorized installation. Both installers compare the BIOS UUID case-insensitively, require a verified VMware guest, reject root/elevated accounts, and refuse Wayland, SSH, Session 0 and RDP sessions. The Linux installer expects `/usr/bin/python3.12` with the GI packages, verifies `--system-site-packages` on `.venv`, and checks `import gi, Xlib`; the Windows installer verifies `import comtypes, win32api`. Neither installer creates a persistent service.

```sh
./scripts/install-guest.sh 48cba3be-f1cf-4de5-b610-81f65464f123
```

```powershell
& .\scripts\install-guest.ps1 -GuestUuid '579b2ba2-832a-4af3-b411-cdb79f4c778c'
```

In a guest terminal at the checkout root launch with an absolute enrollment path.

```sh
.venv/bin/python -m guest_drivers --enrolled-guest /home/lab/.vmcontrol-guest/enrollment.json
```

```powershell
& .\.venv\Scripts\python.exe -m guest_drivers --enrolled-guest 'C:\Users\lab\.vmcontrol-guest\enrollment.json'
```

Open an approved clean editor inside that guest and leave it active there. From the host check `guest_health`, `vm_capabilities` and an observe session's `ui_inspect` on `display-0`. Verify the application and display before a separate control test. Keep image and text sharing off unless separately approved. The process opens no host viewer or clipboard connection. A transport success confirms dispatch only. Use fresh guest evidence to verify effects.

### Optional guest operations

| Profile | Guest execution | Return data |
| --- | --- | --- |
| `system` | Helper account, independent of desktop | OS family, architecture and UTC timestamp |
| `editor` | Approved absolute editor path without arguments in the verified guest user session | Dispatch status. Verify the editor in a new observation |
| `ldap_status` | Fixed Linux `systemctl is-active` query, one allowed service such as `slapd` | A small status enum and timestamp. This checks service state only |
| `pki_status` | Read a designated sanitized local status export, at most 128 bytes | Code and timestamp such as `PKI-451 2026-03-05T06:07:08Z`. No interactive authentication or key access |

File jobs exchange one exact, allowlisted name between the host's `~/.vmcontrol/staging/<vm_id>/` and guest `staging` directory. Create both private roots before use. Transfers are limited to 1 MiB per file. Use a dedicated inert directory outside executable, startup, configuration and secret locations. Only explicit transfer requests copy data. No synchronization occurs. Existing destinations require an exact overwrite grant.

## Stop, revoke and remove

1. On the host, pause or stop automation first and check any reported in-flight operation:

```sh
vmcontrol pause <vm_id>
```

Inside the guest, stop the foreground helper terminal with `Ctrl+C`, verify no helper process remains and confirm keys and mouse buttons are released before manual takeover.
2. Inside the guest, preview and then remove the guest-only virtual environment, enrolled guest certificate bundle and staging directory using the opt-in removal script (dry-run by default; pass `--yes` or `-Yes` to delete):

```sh
./scripts/uninstall-guest.sh --guest-dir "$HOME/.vmcontrol-guest" --staging-dir "$HOME/.vmcontrol-stage"
./scripts/uninstall-guest.sh --guest-dir "$HOME/.vmcontrol-guest" --staging-dir "$HOME/.vmcontrol-stage" --yes
```

```powershell
& .\scripts\uninstall-guest.ps1 -GuestDir "$HOME\.vmcontrol-guest" -StagingDir "$HOME\.vmcontrol-stage"
& .\scripts\uninstall-guest.ps1 -GuestDir "$HOME\.vmcontrol-guest" -StagingDir "$HOME\.vmcontrol-stage" -Yes
```

Also remove any guest firewall rule (for example `Remove-NetFirewallRule -Name 'VMControl-Lab-Win'` or `Teardown.cmd` on Windows, or the guest `nft`/`ufw`/`firewall-cmd` rule on Linux), delete `/etc/udev/rules.d/99-vmcontrol-dmi.rules` followed by `udevadm control --reload-rules` if created on Linux, and delete the guest-only checkout when no longer needed. No persistent helper service is installed.
3. On the host, revoke the target's helper pairing and client access: remove the target's `helper` object and client grants from `~/.vmcontrol/policy.json`, delete the host pairing directory (`rm -rf ~/.vmcontrol/pair-<name>` or `Remove-Item -Recurse -Force "$HOME\.vmcontrol\pair-<name>"`), retire any transfer copies and backups, delete any retired client's `<client>.key` and `clients.<client>` policy record, and restart remaining MCP processes so the updated policy takes effect.
4. Before expiry or after a clone, restore, ownership change or suspected key exposure, issue an entirely new pairing in a fresh directory and update both peers. Certificates from the previous pairing fail validation against the new CA and SHA-256 leaf pins. Verify identity and isolation, restart and inspect before local resume.

## Verification record

Checked 2026-12-24 UTC against Python 3.12.16 and cryptography 49.0.0. See the [Python TLS reference](https://docs.python.org/3.12/library/ssl.html), [X.509 API](https://cryptography.io/en/49.0.0/x509/reference/), [Microsoft product identity](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct) and [comtypes client reference](https://comtypes.readthedocs.io/en/stable/client.html).

Run `.venv/bin/python -m pytest -q tests/test_channel.py` for real TLS and protocol traffic over memory buffers using synthetic guest identity and desktop drivers. On a host permitting local socket pairs, `VMCONTROL_TEST_SOCKETPAIR=1 .venv/bin/python -m pytest -q tests/test_channel.py` exercises native SSL sockets. Neither test launches an OS desktop driver or contacts an actual VM. Live identity, OS permissions, firewall and active-host independence require separate disposable-guest validation.
