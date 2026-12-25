# Completion report

Checked 2026-12-25 UTC. **Offline verification passed. Live host isolation is BLOCKED.** The checkout is ready for the [offline demo](../README.md#try-it-without-vmware). In this workspace run `.venv/bin/python scripts/demo.py` from the repository root.

## What ran in the background

Two independent MCP SDK clients launched two real stdio server processes. Each controlled a separate **simulated** editor in memory. Both returned PNGs, accepted a scaled click and Unicode text, and showed the expected text, Ctrl+A selection and word selection by drag. The shared coordinator denied a conflicting writer and delayed input after transfer. No local viewer was opened. Simulated desktops are process-local. Only coordination state is shared.

The Workstation, vSphere, RFB and interactive driver test suites used the production provider, session, policy, vision and mutually authenticated TLS helper code with synthetic responses, guest identities and desktop doubles (plus real OS socket pairs in `VMCONTROL_TEST_SOCKETPAIR=1` runs). **No VMware guest received input.** No host desktop or clipboard checks were automated. Active-host isolation is **not** claimed from simulated tests.

## Files delivered

| Paths | Contents |
| --- | --- |
| [vmcontrol](../vmcontrol/), [providers](../vmcontrol/providers/) | 38 typed MCP tools, CLI, stdio and optional private HTTPS, SQLite and per-VM locks, leases, stop, approvals, secret references (`env:`, `keyring:`, `file:`), audit, staging, vision, TLS, Workstation, Fusion, vCenter, standalone ESXi, private RFB and explicit simulation |
| [guest_drivers](../guest_drivers/), [scripts](../scripts/) | Enrolled Windows and X11 interactive helpers, Wayland diagnostics, host and guest installers (`install-host.*`, `install-guest.*`), opt-in guest uninstallers (`uninstall-guest.*`), certificate pairing (`pair.py`), two examples (`demo.py`, `pki_example.py`), OCR check (`check_ocr.py`), and dry-run-by-default lab preparation templates (`scripts/lab/*`) |
| [examples](../examples/), [tests](../tests/) | Policy, guest and 12 platform client configurations (`examples/clients/*` + `check.py`), deterministic test doubles, failure injection, real multi-process stdio & in-process HTTP protocol suites, expanded static isolation checks, opt-in two-guest live acceptance (`tests/test_live.py`), and opt-in read-only single-VM Workstation probe (`tests/test_rocky_live.py`) |
| [pyproject.toml](../pyproject.toml), [uv.lock](../uv.lock), [.gitignore](../.gitignore) | Python 3.12 project, locked dependencies (including explicit Windows `pywin32==312` and isolated `guest`/`vsphere` extras), Ruff `.tools` exclusion, and local runtime/secret exclusions |
| [README](../README.md), [guides](./) | Setup, [operator guide](operator.md), [AI instructions](operator-prompt.md), [isolation review](isolation.md), client and provider evidence, [live checklist](acceptance.md), [PKI example](pki-example.md), and this report |

## Commands and outcomes

| Commands run from the checkout | Result |
| --- | --- |
| `.tools/uv lock --check --offline` | PASS. 47 packages resolved offline, including direct `pywin32==312; sys_platform == 'win32'`. |
| `HOME=$(mktemp -d) .venv/bin/vmcontrol doctor` | PASS. Python 3.12.16, `mcp 2.4.1`, `pillow 12.3.0`, `pyvmomi 9.1.2.0`, `uvicorn 0.58.0`, `keyring: null`, `/usr/bin/vmrun 1.17.0.25993741`, `nogui: true`, `vmmon: true`, `VMware Workstation 26.5.0 build 25993741`, `live_connections: false`. |
| `.venv/bin/ruff check .`, `.venv/bin/ruff format --check .`, `sh -n scripts/install-host.sh scripts/install-guest.sh scripts/uninstall-guest.sh scripts/lab/rocky.sh scripts/lab/start-rocky.sh` | PASS. `All checks passed!`, `63 files already formatted`, and all 5 POSIX shell scripts pass `sh -n`. PowerShell and `.cmd` scripts were reviewed statically. |
| `.venv/bin/pytest -v` | **309 passed, 3 skipped, 0 failed**. The 3 skips are opt-in `@pytest.mark.live` tests: 2 in `tests/test_live.py` (`VMCONTROL_RUN_DISPOSABLE=1`) and 1 in `tests/test_rocky_live.py` (`VMCONTROL_ROCKY_VMX`). Covers real multi-process stdio, in-process Streamable HTTP, TLS records over memory buffers, failure injection, layouts, PKI UI flow, and static isolation across `vmcontrol/`, `tests/`, `scripts/`, `examples/`, and `pyproject.toml`. |
| `VMCONTROL_TEST_SOCKETPAIR=1 .venv/bin/pytest tests/test_channel.py -v` | **32 passed** on native local TLS socket pairs (synthetic endpoints, no external listener). |
| `.venv/bin/python examples/clients/check.py` | PASS. All 4 client launch recipes × 3 OS templates (12 files total, validated cross-platform with `PurePosixPath`/`PureWindowsPath`) passed via the MCP SDK on simulated guests. |
| `.venv/bin/python scripts/demo.py` | PASS. Two-editor scenario across two real MCP stdio processes (`demo-win` + `demo-linux`, simulation only). |
| `.venv/bin/python scripts/pki_example.py` | PASS simulated. Opened separate `demo-win-pki` and `demo-linux` sessions, inspected `pki-enroll.exe`, invoked `Status`, verified `Enrollment status: PKI-407 2026-04-12T10:15:00Z` + PNG (`ui_verified: true`), cross-checked `pki_status`, compared against Linux `slapd: active` (`2026-04-12T10:15:08+00:00`, `+8.0s`), and stopped before authentication, enrollment submission, signing, certificate changes or persistent changes. |

The local Python and uv bootstrap lives in ignored `.tools/` and `.venv/`. A new checkout should use the [installer](../README.md) and its own [trusted OCR paths](vision.md). Neither `claude`, `codex` nor `cursor` is installed on `PATH` in this verification host (in a prior 2026-12-24 environment, `codex-cli 0.180.0-alpha.5.1` parsed the three TOML templates in temporary homes). No system Tesseract OCR binary is installed on this host (`scripts/check_ocr.py /usr/bin/tesseract` exits cleanly with code 2).

## Remaining live prerequisites

The read-only host inventory shows Ubuntu 26.04.1 LTS x86_64 (Linux 7.0.0-56-generic), Workstation 26.5.0 build 25993741, `vmrun 1.17.0.25993741` with `nogui`, `vmrest 2.0.0`, and `/dev/vmmon` present (`vmmon: true`). Inspected existing local VMX candidates permit clipboard copy/paste and drag-and-drop coupling and were left untouched. No VM, VMware setting, client registration or system service was changed.

Live-only items that remain **NOT RUN / BLOCKED** until an operator supplies the required environment:

- **Opt-in live tests (3 skipped)**: `tests/test_live.py` (2 tests) requires two operator-enrolled, isolated disposable VMs (`VMCONTROL_RUN_DISPOSABLE=1`, `~/.vmcontrol/disposable.json`, guest helpers, and a local trusted `tesseract` OCR binary); `tests/test_rocky_live.py` (1 test) requires `VMCONTROL_ROCKY_VMX`.
- **Optional host OCR binary**: `tesseract` with English data is not installed on this host.
- **Interactive AI clients & 60-second active-host isolation check**: Live end-to-end validation in Claude Code, Claude Desktop, OpenAI Codex CLI & IDE extension, and Cursor IDE, plus at least 60 seconds of human-observed physical host typing, window switching, mouse movement and manual clipboard-marker checking during concurrent two-guest work, must be performed and recorded in the [live checklist](acceptance.md) before release.

Use the [operator guide](operator.md) to isolate and cold-boot a disposable Windows and Linux X11 pair, enroll separate helpers (including Linux non-root `product_uuid` read permissions) and grant a bounded lab scope. See the [compatibility matrix](compatibility.md) for all unverified providers, OS builds, layouts, clients and gateway combinations. Wayland is detection-only. Protected desktops, pre-login input, physical devices and smart-card automation are refused.
