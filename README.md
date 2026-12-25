# VMware background control over MCP

Control an enrolled VMware guest from an AI client while keeping the host's window focus, pointer, keyboard and clipboard out of the automation path. The default transport is local stdio. No service is installed in the background.

**Live isolation is unverified.** Two simulated desktops completed the editor scenario through independent MCP processes. The available VMware configurations permit clipboard and drag-and-drop coupling. They were left untouched. A human must verify uninterrupted host use with two isolated, disposable guests before release. See the [completion report](docs/completion.md) and [live checklist](docs/acceptance.md).

## Try it without VMware

Use a trusted checkout and [uv](https://docs.astral.sh/uv/getting-started/installation/). The installer syncs the locked Python 3.12 environment, including the vSphere extra, and runs local diagnostics. The demo operates on synthetic pixels in a temporary home. It does not enroll or connect to a VM.

On Linux or macOS run from the checkout root.

```sh
./scripts/install-host.sh
.venv/bin/python scripts/demo.py
.venv/bin/python scripts/pki_example.py
.venv/bin/python -m pytest -q
```

On Windows use PowerShell in the checkout.

```powershell
& .\scripts\install-host.ps1
& .\.venv\Scripts\python.exe .\scripts\demo.py
& .\.venv\Scripts\python.exe .\scripts\pki_example.py
& .\.venv\Scripts\python.exe -m pytest -q
```

The first demo launches two real MCP subprocesses. It checks guest-only PNGs, a scaled click, Unicode readback, Ctrl+A, a word selection by drag, refusal of a conflicting writer and refusal of delayed input after transfer. Each simulated desktop is local to its process. The cross-process lease and stop state are shared. The [PKI example](docs/pki-example.md) inspects a simulated Windows enrollment status page, cross-checks the sanitized status code with `pki_status`, and compares its UTC timestamp against a separate Linux `ldap_status` session without crossing into authentication, enrollment submission, signing or persistent changes.

For a client configuration use the **absolute** server path and the four arguments shown here. The process waits for MCP protocol messages. Diagnostics from `doctor` use a separate invocation.

```sh
/home/operator/vmcontrol/.venv/bin/vmcontrol serve --demo --client codex
```

See [Claude Code, Claude Desktop, Codex CLI and IDE, and Cursor instructions](docs/clients.md) and [copyable client files](examples/clients/). Run `.venv/bin/python examples/clients/check.py` to validate all four launch recipes with the SDK.

## How background control works

1. The MCP process resolves an opaque VM ID against a private operator policy. The management adapter checks VMware identity and power state. A running VM and a usable interactive desktop are separate conditions.
2. A local SQLite coordinator and per-VM file locks serialize conflicting operations across client processes. Each control session owns an expiring writer lease. The server rechecks ownership, policy and the stop latch before sending input.
3. The usual desktop path is a mutually authenticated TLS connection to an interactive helper inside Windows or Linux X11. The helper verifies guest identity and session. Capture and input use that guest's selected display. A separately attested [RFB console](docs/rfb.md) can provide a private framebuffer. Console input additionally needs matching helper evidence for focus and protected prompts.
4. The client observes, chooses one bounded action, then verifies its effect from fresh guest evidence. There is no embedded model, local viewer, host input simulation, host capture, clipboard synchronization, port scanning or automatic switch to a different guest or backend.

The machine running the client and coordinator must stay awake. An explicitly submitted operation may finish after disconnection. The server does not continue AI reasoning after the client exits.

## Enroll a real lab

**Use disposable, isolated guests and a low-privilege account.** GUI access can carry all authority of the logged-in user. Start with `observe`. Keep unrelated host shell, file, credential, desktop and browser tools away from the model. Review the [isolation boundary](docs/isolation.md), especially client storage and cloud transmission of images.

- Follow the [operator guide](docs/operator.md) for private policy, human approvals, the first live task, emergency recovery and cleanup.
- Verify [Workstation or Fusion](docs/local.md) or [vCenter or standalone ESXi](docs/vsphere.md) management. Use a single authorized coordinator for all clients.
- Follow [guest pairing and revocation](docs/enrollment.md) (including `scripts/install-guest.*` and `scripts/uninstall-guest.*`) and the [interactive driver requirements](docs/drivers.md). Install helpers only inside the enrolled VMs.
- Review [typed tools and gateway](docs/protocol.md), [vision and coordinate conventions](docs/vision.md), the [compatibility matrix](docs/compatibility.md) and [AI operating prompt](docs/operator-prompt.md).
- Use [read-only](examples/policy/read-only.json) and [two-editor lab](examples/policy/lab.json) templates as review aids. All values are illustrative. No model-editable project file is loaded as live policy.

**Emergency stop** runs under the trusted operator account on the coordinator machine. It is independent of any model tool. Use the installed executable even when no MCP process responds.

```sh
.venv/bin/vmcontrol stop
.venv/bin/vmcontrol pause lab-349b
```

On Windows use `& .\.venv\Scripts\vmcontrol.exe stop`. Check the reported in-flight operations before taking over. Only the local operator can clear a pause or quarantine. Append `--demo` for the separate demo state. Read the [recovery sequence](docs/operator.md#recovery) before resuming.
