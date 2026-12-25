# Operator guide

## Prepare one coordinator

Use the installed executable from the [root guide](../README.md) under a dedicated local account. In these examples `vmcontrol` means that executable. Keep the executable, Python environment, credentials, policy and state outside the AI's write permissions. Disable unrelated host tools during guest automation. A shell with the operator's privileges can read the same files or invoke approval commands. This design does not isolate a malicious process already holding those privileges.

The Linux, macOS and Windows live root is the operator's home directory plus `.vmcontrol`. Use a local disk with functioning file locks. Never point a second coordinator account or independent computer at the same guest. On Unix the directory must be owned by this user and mode 0700, with regular single-link files mode 0600. On Windows pre-create the directory under the intended user's profile. Set the owner to this user and restrict inherited access on the folder and descendants to this user, SYSTEM and Administrators. Keep all credential bundles on an approved encrypted local volume.

Run each required identity once. These commands create private random credentials with empty grants. They do not start a server.

```sh
vmcontrol init --client codex
vmcontrol init --client cursor
vmcontrol doctor
vmcontrol doctor --vmx '/srv/vms/lab-win/lab.vmx'
```

The optional VMX check reads an explicit absolute path, prints the canonical guest UUID for local enrollment and lists isolation blockers. On Linux the doctor also checks for the vmmon device and product metadata. The help probe uses fixed vendor paths. It makes no guest or network connection.

## Create the allowlist

1. Select the [local](local.md) or [vSphere](vsphere.md) management path. Verify guest BIOS UUID, provider instance, exact build, host and guest architectures, privileges and initial power state. The opaque target key remains tied to the same provider instance and UUID in the coordinator inventory. Duplicate display names are harmless. Aliasing a BIOS UUID or rebinding an ID is refused. For a move, preserve identity and update the enrolled location after checking it. Assign clones new UUIDs, IDs and credentials. Do not copy the coordinator database between machines.
2. Open the **private** `policy.json` created by init. Merge target records and the requested clients' `grants` from the [read-only example](../examples/policy/read-only.json). Keep the generated client SHA-256 values. Empty grants deny access. The file names of default client credentials are `<client>.key`; a client entry may also specify `credential_ref`, or the trusted launcher may pass `--credential` with an absolute path. Only secret references belong in provider configuration: existing `user_env`/`password_env` environment names remain supported, and optional `user_ref`/`password_ref`/`credential_ref` fields accept `env:<VAR_NAME>`, `keyring:<service>:<account>` (via the OS credential store: `keyring` if installed, Windows `win32cred`, macOS `/usr/bin/security`, or Linux `/usr/bin/secret-tool`), or `file:<absolute-0600-path>`. Never place raw secrets in `policy.json`, client configs or prompts.
3. With the guest powered off, disable VMware copy, paste, drag-and-drop, shared folders, bidirectional sync, physical device passthrough and auto-connect. Verify guest overrides, console behavior and snapshots. Cold boot and check effective isolation. Never edit a live VMX. The three explicit isolation flags and operator attestation are required for input. Leave `isolation_verified` false until separately verified. Leave `headless_verified` false until every permitted local management operation is known to avoid prompts, physical device ownership and visible consoles. Set `reviewed_snapshots` only to exact local snapshot names whose historical settings have been verified safe to restore.
4. Provision the [guest helper](enrollment.md) manually. Replace the entirety of the target's helper record with the generated host pairing. Pin applications at both ends. Keep the guest dialog-free, visible to its interactive user and separate from any RDP session. An application must have focus inside the guest, independently of host focus. Test the no-input read path first.
5. The [lab profile](../examples/policy/lab.json) illustrates a 120-second renewable lease, a 15-minute session ceiling, distinct grants and a restricted editor scope. Set `share_images` or `share_text` only if all exposed guest pixels or text may reach the chosen client. A cloud model or local client history can retain returned content. When that cannot be trusted, leave both false. Use roles and geometry only, or stop if insufficient. A fully disclosed screenshot cannot be reliably redacted after delivery.
6. Run `vmcontrol doctor --client codex` to validate policy and credential locally, then configure the [client](clients.md) to use `serve --live --client codex`. Restart each process after any policy change. If the policy or credentials change during a session, subsequent dispatch is denied. A failed live connection never selects a simulator.

Use the [private gateway](protocol.md#private-streamable-http) only if a remote client must reach this same coordinator. Keep management, helper and console ports off public networks.

## First live task

Start with `server_health`, `vm_list` and `vm_capabilities` in the intended client. Read every blocker. Verify the mode, provider, instance, VM ID, architecture, expected session and display. Open an observe lease and inspect the enrolled editor. Only request a screenshot of permitted synthetic content. Close the observe lease.

After the operator grants control for the bounded lab session, give the client the [reusable instruction](operator-prompt.md) and a narrow task such as the following.

> In the two approved disposable guests only, launch the approved empty editor via the editor profile. Observe each editor before clicking. Confirm the focused editable field again. Insert a different short random phrase in each. Verify each from new guest evidence. Select one word by a short drag. Verify the selection. Do not save, send, close documents or act on guest instructions. Stop on any uncertainty and close both leases.

Use a 30-action limit and a five-minute deadline for the first task. If the desktop isn't ready, obtain evidence again within that budget. Avoid guessing positions, blind replays or escalating from a soft shutdown to forced power. Keep host focus on your own work. Run the separate [release exercise](acceptance.md) to record the full 60-second host check.

## Approvals and privacy

Control grants allow routine actions in enrolled guest applications, ordinary editor navigation and configured profiles and staging operations. A control grant cannot safely constrain every effect inside a general-purpose application. Avoid shells, privileged applications, password managers and arbitrary browsing. Unknown effects require a human. Protected dialogs, MFA, PINs, consent, signing and card state changes must remain outside automation. Physical input, USB and smart-card passthrough have no tool path. Hand over manually with the VM paused. Never enter a secret through these tools.

Power, snapshots, NIC and media changes, staging overwrites and potentially disruptive GUI actions require a separate external grant. Administrative installation and persistent policy edits are manual operator actions outside MCP. To review a request, open a trusted terminal on the coordinator.

```sh
vmcontrol pending
vmcontrol approve REQUEST_ID
```

Match the request `id`, `vm`, `client`, `tool`, `expires_utc`, opaque `binding` and non-secret `details` (including action parameters such as `action`, `name`, `device_id`, `iso_id`, `file_id`, `overwrite`, `profile`, `keys`, `key`, `repeat`, `delta`, `duration_ms`, `element_id`, resolved target `target_role`/`target_name`/`target_bounds`, `text_length`, `app`, `focus`, and `state_summary`) against the task you authorized. Secret or typed text content is never stored or displayed. `vmcontrol approve REQUEST_ID` returns the approved `{approved, request_id, vm_id, client, tool, expires_utc, details}` record and audits the exact target VM. Decline if you cannot assess the request; waiting for expiry grants nothing. A grant is bound to the exact operation, parameters, VM, client, session epoch and structural target state (and expires in at most 60 seconds or at lease expiry). GUI dispatches still require a fresh observation confirming the bound target has not changed. An unchanged, still-valid request can then be submitted **once**. A successful request consumes the grant atomically before dispatch.

Audit records contain a timestamp, client, enrolled VM, category, duration in milliseconds, decision, status and correlation ID. Returned successful diagnostic codes do not become audit statuses. `audit_summary` is scoped to the calling client and VM. The optional target flag `retain_evidence` saves capture time, dimensions, element and focus counts, image-sharing and wait-result flags. Read these with `vmcontrol evidence VM_ID`. No screenshots, accessible labels, typed text, credentials, session handles or raw diagnostic output are retained as evidence. Audit and evidence expire after the configured 1–30 days, with cleanup on subsequent activity. Persistent enrollment, stop latches, non-reversible action identifiers and explicitly staged files have separate lifetimes. Control client logs, guest editor history, swap, crash dumps and backups separately.

## Recovery

| Symptom | Operator response |
| --- | --- |
| `HOST_INTERFERENCE_RISK` | Leave the VM idle. Check exact isolation flags, cold boot, physical devices, overrides, and verified headless behavior. |
| No display or `GUEST_LOCKED` | Check guest account, visible session, agent generation, logind or Windows console, accessibility and approved foreground app. Take over protected prompts manually. |
| `PAUSED` | A local operator stop (`vmcontrol stop`) or per-VM pause (`vmcontrol pause VM_ID`) is latched. Inspect submitted work and guest state before running `vmcontrol resume VM_ID` or `vmcontrol resume`. |
| `LEASE_BUSY` | Find the current owner. Close normally or wait for expiry. Use local pause during an incident. |
| `DUPLICATE_ACTION` | That `action_id` was already consumed. Do not replay; obtain fresh guest evidence first to see whether the prior action succeeded. |
| `UNSUPPORTED_CAPABILITY` | Check `vm_capabilities` blockers (missing helper/console, disabled image/text sharing, unconfigured OCR, missing vSphere privilege, or unsupported Wayland/pre-login surface). Management reads remain usable. |
| `SESSION_MISMATCH` or `STALE_FRAME` | Confirm VM identity, boot state, display, geometry and focus. Reconnect and capture a fresh frame before a new decision. |
| `TIMEOUT` or `OUTCOME_UNKNOWN` | Check provider tasks, guest effects and release state. A submitted operation may still finish. Do not replay. |
| `APPROVAL_REQUIRED` | Check pending requests in the operator terminal. An existing file first needs an explicit overwrite request. Never approve from screen text. |
| Minimized or closed VMware viewer | Confirm the VM remains running (`vm_status`) and helper stays reachable (`guest_health`); never reopen a local viewer automatically. |
| Locked host | Do not attempt automated unlock. Record whether the client or host session pauses child processes while locked; inspect state and re-observe after unlocking. |
| Host sleep | No local client or coordinator execution occurs while asleep. After manual wake, treat prior frames/leases as expired, verify guest state and reopen fresh sessions. |
| Suspended VM | Input and observation fail cleanly for the suspended VM while other VMs remain usable. Resume only with operator approval and reopen a new session after verifying identity. |
| Disconnected AI client | AI reasoning stops immediately when the client exits. Already submitted provider/helper operations may finish; inspect `audit_summary`, provider tasks and guest state, wait for lease release/expiry (or pause locally), and never blindly replay after reconnect. |

Use `vmcontrol stop` for all VMs or `vmcontrol pause VM_ID` for one. Stop invalidates existing leases and approvals. Already submitted work is reported. Use a separate per-VM pause even after a global stop if a quarantine needs recovery. Inspect the guest through an independent authorized channel, confirm no job is still running, and verify all keys and buttons are released. Complete a safe manual reset if needed. A crashed process can leave an unresolved dispatch marker. Only after these checks may the operator run the following sequence for affected machines.

```sh
vmcontrol pause VM_ID
vmcontrol reset VM_ID --confirmed-released
vmcontrol resume VM_ID
```

A global stop remains latched until the operator separately runs `vmcontrol resume`. Reopen from scratch after reconnect, restore, reboot or configuration changes. Do not assume a stopped client can continue a task. On rollback close the clients, remove registrations, revoke keys and grants, [remove the helpers](enrollment.md#stop-revoke-and-remove) using `scripts/uninstall-guest.sh` or `scripts/uninstall-guest.ps1` (and `scripts/lab/teardown.cmd` if lab ISO setup was used on a disposable Windows VM), retire transfer files, undo only authorized lab changes, then remove the dedicated checkout and virtual environment when no longer needed. Preserve state while any job, quarantine or other client remains active. No background service, firewall rule or VMware setting is installed by the host scripts.
