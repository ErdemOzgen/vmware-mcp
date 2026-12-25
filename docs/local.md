# Workstation Pro and Fusion Pro

Use the local provider for management on the computer that runs VMware. Desktop control is a separate, explicitly enrolled guest helper or verified private console. The local adapter never opens VMware, displays a console, configures a listener, edits a VMX, invokes a guest command, or requests a host screen, keyboard, mouse or clipboard. A running VMware Tools service alone does not grant desktop control.

## Enroll one disposable guest

1. Confirm the product and installed `vmrun` version. On Linux, run `/usr/bin/vmrun` without arguments. On Windows use PowerShell with a quoted absolute path, for example `& 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'`. On macOS check the installed Fusion bundle, for example `'/Applications/VMware Fusion.app/Contents/Library/vmrun'`. Use the actual installed path. On Linux preserve the final `vmrun` symlink name so the vendor loader selects the correct program. Executable and VM configuration directories must be operator controlled. Use no network shares.
2. Select a dedicated low-privilege lab machine. Its unsigned local metadata is trusted only within this machine owner's security boundary. Use an absolute, canonical, non-symlink path to a UTF-8 VMX. The parser refuses duplicate keys, malformed values or metadata over 2 MiB. Its identity must match the pinned UUID on every request. Use a single opaque VM ID per provider instance and BIOS UUID. Re-enroll a moved VM at its new path. Regenerate duplicate UUIDs and helper certificates for clones before enrollment.
3. While powered off, use VMware settings to disable guest isolation copy/paste and drag-and-drop integrations, shared folders and physical-device redirection. Confirm the resulting flags below are explicitly set. Disable any guest override and remove USB auto-connect rules. Do this yourself with separate change authorization. Never edit a live VMX. Cold boot and verify the effective runtime settings. The VMX alone cannot establish that changes took effect. Set `isolation_verified` in the operator policy only after the check.
4. To allow managed power changes, snapshots or virtual device changes, separately test the installed build and disposable guest with local consoles closed. Resolve license, first-run, keychain, encryption, moved/copied, host device, pending question, remount and other prompt risks. Check all snapshots allowed for restore in the same way, since reverting can restore settings and power on. Put only individually reviewed local snapshot names in `reviewed_snapshots`. Set `headless_verified` only if the workflow cannot interact with the host. Clear both attestations after changes until rechecked. Leave management read-only when uncertain. Each mutation also needs an operation-specific approval.
5. Check status and capabilities. The version is the detected `vmrun` version and architecture describes the host process. Check VMware Tools and desktop readiness separately. When guest tools are absent, graceful power actions are disabled. Re-observe with a new session after a reboot, resume, restore, helper reconnect or VMX change.

The isolation prerequisites in a VMware configuration look like this.

```ini
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.dnd.disable = "TRUE"
```

The following example is a single **unverified** target record, with invented paths and an illustrative UUID from [Broadcom's UUID byte-order example](https://knowledge.broadcom.com/external/article/344089). The provider converts the bytes in `uuid.bios` with `UUID(bytes_le=...)` before comparing against the canonical guest UUID. Check the actual guest hardware identity during enrollment. A byte-order disagreement blocks enrollment and should be investigated separately.

```json
{
  "provider": "workstation",
  "instance": "lab-host-a",
  "label": "Offline example",
  "uuid": "33221100-5544-7766-8899-aabbccddeeff",
  "vmx": "/srv/lab/Example/Example.vmx",
  "vmrun": "/usr/bin/vmrun",
  "isolation_verified": false,
  "headless_verified": false,
  "approved_nics": ["ethernet0"],
  "isos": {"lab-media": "/srv/lab/media/lab.iso"},
  "backend": "none"
}
```

For Fusion use `"provider": "fusion"` and the absolute path to the VMX inside the actual bundle. On Apple silicon verify that Fusion, the guest and the selected helper support the actual guest architecture. No x86 emulation assumption is made. On Windows double each backslash in a JSON path, for example `"D:\\Lab\\Example\\Example.vmx"`.

## Management semantics and limits

| Request | Execution and evidence |
| --- | --- |
| Status | `vmrun -T ws list` or `-T fusion` matches only the enrolled path. When absent, a `.vmss` value of `checkpoint.vmState` is a suspension hint. Otherwise the adapter infers stopped. Use the REST check for an independent readback. A paused VM may be indistinguishable from a running one through `list` alone. Only `checkToolsState` returning `running` counts as Tools ready. |
| Start, resume | Only `start <vmx> nogui`, on a verified isolated target in the expected initial state. No default GUI start, fallback, store unlock or encryption prompt. |
| Shutdown, restart, suspend | Explicit `stop`, `reset` or `suspend` with `soft`. A separate explicit force operation uses `hard`. The client must check guest boot identity for a restart or reset. A running state alone leaves `verified=false`. |
| Snapshots | `listSnapshots`, `snapshot`, `deleteSnapshot` and `revertToSnapshot` use a unique simple name. The adapter verifies presence or absence by re-listing. For restore it additionally matches `snapshot.current` to a unique UID and display name in the adjacent VMSD. Missing, stale or nonstandard metadata can produce `OUTCOME_UNKNOWN`. Check with the operator before retrying. Snapshot names are untrusted metadata. |
| Devices | VMX inventory describes configuration. Device IDs map a colon to an underscore, e.g. `sata0:1` becomes `sata0_1`. Only explicitly approved virtual NICs and already configured ISO-backed drives may use `connectNamedDevice` or `disconnectNamedDevice`. A NIC change may cut off the helper. ISO mount only reconnects the approved absolute path already on that drive. Switching backing files is unsupported. No physical media, USB or card commands are sent. The installed CLI offers no authoritative runtime device link readback, so check the guest after dispatch. |
| Encrypted VM | The adapter skips all VM-specific `vmrun` commands when it detects encrypted metadata. No password is passed on the command line. |
| Timeout or stop | Reads have a five-second process deadline. A mutation has a sixty-second process deadline and power readback can poll for a further twenty seconds plus the final bounded status check. Cancellation after submission cannot reliably recall VMware work. Check provider state before a new action. No mutation is replayed. |

The VM generation includes the metadata hash, power state, lock creation/change hint, snapshot metadata modification time and CLI version. These hints do not reliably identify guest reboots. Use the separate authenticated helper session generation to detect guest-session changes.

## Optional read-only REST corroboration

If a compatible, operator-managed HTTPS loopback service already exists, add this example `rest` object to the target after replacing all values. Do not start a listener for discovery. The reference `VMCONTROL_REST_PASSWORD` names a process environment value injected by the operator's secret provider. Never put its value in the policy, MCP config or a command line.

```json
{
  "url": "https://127.0.0.1:23456",
  "ca": "/srv/lab/trust/local-rest-ca.pem",
  "user": "example-operator",
  "password_env": "VMCONTROL_REST_PASSWORD"
}
```

The TLS certificate must cover the loopback IP. The client disables redirects and environment proxies, uses Basic authentication over verified TLS and requests the documented REST v1 media type. It requires a unique path and unique ID in `GET /api/vms` before `GET /api/vms/{id}/power`. A missing local CLI can still yield REST power state. Disagreement or a failed configured cross-check blocks power dispatch. No REST power mutation is used because the documented operation does not guarantee a headless start.

## Compatibility evidence

Checked on 2026-12-24 UTC. On Ubuntu 26.04.1 x86_64, local product metadata reported Workstation 26.5.0 build 25993741. Installed help showed `vmrun` 1.17.0.25993741 and `vmrest` 2.0.0 build 25993741. With this vmrun, no arguments show help and `--help` prints usage after an invalid-argument warning. The published REST references for [Workstation](https://developer.broadcom.com/xapis/vmware-workstation-pro-api/latest/operation-index/) and [Fusion](https://developer.broadcom.com/xapis/vmware-fusion-api/latest/operation-index/) identify version 1.2.1. The [authentication](https://developer.broadcom.com/xapis/vmware-workstation-pro-api/latest/api-security-schema/), [path inventory](https://developer.broadcom.com/xapis/vmware-workstation-pro-api/latest/api/vms/get/), [Workstation power](https://developer.broadcom.com/xapis/vmware-workstation-pro-api/latest/api/vms/id/power/get/) and [Fusion power](https://developer.broadcom.com/xapis/vmware-fusion-api/latest/api/vms/id/power/get/) references guided the wire format. Test the actual server response before depending on it. No listener was started for these checks.

The installed VMware VIX reference under `/usr/share/doc/vmware-vix/lang/c/functions/` documents GUI power flags, guest-assisted shutdown and snapshot power behavior in `VixVM_PowerOn.html`, `VixVM_PowerOff.html`, `VixVM_Reset.html` and `VixVM_RevertToSnapshot.html`. The [snapshot metadata example](https://knowledge.broadcom.com/external/article/405520) describes a format used by VMware products. Local desktop metadata is checked conditionally. [Broadcom's smart-card note](https://knowledge.broadcom.com/external/article/341460/unable-to-passthrough-usb-smart-card-rea.html) explains why passthrough can take ownership from the host. No VMware executable, SDK, license or documentation is redistributed. Use an appropriately licensed installation.

Run `python -m pytest -q tests/test_local.py` for fixture-based tests. Only the installed version and CLI help were detected locally. Actual VM operations, authenticated REST requests, Windows Workstation and Intel/Arm Fusion remain unverified. Next, run the disposable-VM acceptance checks on each approved build, including a manual active-host observation and an independent guest state check.
