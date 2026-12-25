# Compatibility and evidence

Inventory and documentation were checked on 2026-12-25 UTC. **Detected** means local metadata, executable help or an authenticated provider report. **Simulated** means synthetic VM state, displays or provider responses. A passing protocol or TLS test proves the tested transport behavior only. **Live-tested** requires an identified VMware build and enrolled VM. No combination below has passed active-host acceptance.

## Management and console

| Management target and host | Build or interface evidence | Desktop path | Live outcome and next step |
| --- | --- | --- | --- |
| Workstation Pro, Linux x86_64 | **Detected** Ubuntu 26.04.1 LTS, Linux 7.0.0-56-generic, Workstation 26.5.0 build 25993741, vmrun 1.17.0.25993741 with nogui, vmrest 2.0.0 build 25993741, `/dev/vmmon` present (`vmmon: true`). VMX checks ran against local metadata. Management actions and REST were simulated. | Explicit Windows or X11 helper. Optional build-pinned RFB with external gateway. | **BLOCKED**. No enrolled disposable guest and inspected local VM candidates permit clipboard/drag-and-drop coupling. Isolate and cold-boot a disposable lab pair, enroll separate helpers, and run live acceptance. |
| Workstation Pro, Windows | Build and CPU unknown. Documented CLI family, simulated provider. | Helper. RFB only after independent build review. | **NOT RUN**. Check signed vendor path, CLI help, product build, ACLs and headless behavior on the actual host. |
| Fusion Pro, macOS Intel | Build unknown. Simulated vmrun Fusion argument path. Published REST reference 1.2.1. | Helper. No macOS host capture or accessibility permissions. | **NOT RUN**. Verify bundle path, installed help, applicable licensing and a non-prompting disposable start. |
| Fusion Pro, macOS Apple silicon | Build unknown. Architecture support needs a compatible guest OS and an independently supported Python and helper stack. | Windows or Linux guest helper if its architecture and guest APIs qualify. | **NOT RUN**. Test an Arm guest, Tools, session evidence, editor input and capture. No assumption of x86 feature parity. |
| vCenter | Server version and host architecture unknown. Installed pyVmomi 9.1.2.0, SOAP API 7.0 binding, VirtualCenter identity, permission and task doubles. | Enrolled guest helper. No browser viewer or native ticket exchange. | **NOT RUN**. Verify API negotiation, management UUID, vCenter trust, VM instance, licensing and per-VM privileges. |
| Standalone ESXi | Build and CPU unknown. Separate HostAgent check, same pinned SDK, direct-host fixtures. | Enrolled helper. A compatible private console would need its own binding proof. | **NOT RUN**. Verify direct host endpoint, privileges and API entitlement separately. A vCenter result cannot establish these. |
| Private console gateway | RFB 3.8, TLS 1.3, exact desktop name and guest certificate identity. Real TLS records with a synthetic peer. | Observation or matched static helper and console frames for input. | **NOT RUN** on VMware. Confirm build support and trusted gateway mapping. No universal VNC or WebMKS support is assumed. |

The provider records detail [local management and REST](local.md), [vSphere APIs, tickets and SDK lifecycle](vsphere.md) and [RFB negotiation](rfb.md). Native screenshot and scan-code APIs alone do not provide the required pointer and focus evidence.

## Guests and displays

| Guest | Driver or evidence | Live outcome and next step |
| --- | --- | --- |
| Windows interactive console | UI Automation, DPI-aware display capture and user-session input. comtypes 1.4.13 pinned. Guest build and architecture unknown. | **BLOCKED**. Verify UIA role, focused editor, integrity boundary, secure desktop refusal, Unicode packets and selection in a VM. |
| Linux native X11 | python-xlib 0.33 pinned. Guest system GI, logind, AT-SPI, RandR 1.5 and XTEST required. Guest versions and architectures unknown. | **BLOCKED**. Confirm DMI access under a non-root account, the exact X display and accessible editor. Validate signed monitor origin and text insertion. |
| Linux Wayland | Portal capability probe and explicit refusal. No paired PipeWire stream and compositor input session implemented. | **BLOCKED**. Use an authorized X11 session. Wayland would need compositor-specific consent and session matching validation. |
| Windows RDP, Session 0 or elevated and secure desktops | Intentionally refused. Remote sessions are distinct from the console. | **BLOCKED**. Use the enrolled local, unlocked guest desktop. A human handles protected prompts. |
| macOS guest | No driver. Only consider an independently authorized, licensed guest environment with suitable guest permissions. | **NOT RUN**. A macOS host running Fusion does not confer macOS guest access. |
| Firmware, installation, login, smart cards | No trusted pre-login input path. No physical peripheral redirection or card interaction. | **BLOCKED**. Use human intervention. |
| Simulated Windows and Linux | Deterministic Pillow buffers, two display origins, modeled editor focus, selection, input trace and fault injection. | **PASS simulated**. This does not exercise OS keyboard layouts, real VMware input or a user's physical desktop. |

US English, Turkish Q and Belgian French layout paths, AltGr, dead keys, punctuation, non-ASCII text, DPI, display and release behavior have offline tests. The [live checklist](acceptance.md) requires each layout separately. The [driver report](drivers.md) records OS restrictions and next validation steps. Tesseract 5.5.0 on a temporary local installation recognized the synthetic English test image. Non-English OCR accuracy is unverified.

## Client and server

The tested server uses CPython 3.12.16 on Linux x86_64, uv 0.14.0, MCP and mcp-types 2.4.1, Pydantic 2.14.4, Pillow 12.3.0, cryptography 49.0.0 and Portalocker 3.2.0. [uv.lock](../uv.lock) records the full graph. The SDK supports the 2026-07-28 request envelope and earlier initialize handshakes. The real stdio tests cover tool discovery, structured output, PNG blocks, cancellation, clean disconnect, multiple processes and separate operator approval. The HTTP tests use in-process ASGI requests, including host, origin and authentication checks. A deployed gateway has not been tested.

None of the four user-facing AI client binaries (`claude`, `codex`, `cursor`) are present on `PATH` in the current verification host (in a prior 2026-12-24 check, `codex-cli 0.180.0-alpha.5.1` parsed the three TOML samples in isolated temporary homes). All four configuration families and all twelve OS templates passed launch-argument tests using the SDK with simulated guest state (`examples/clients/check.py`). No actual user-facing AI client session was exercised. The [client matrix](clients.md#compatibility-evidence) distinguishes Codex CLI and IDE, Claude Code, Claude Desktop and Cursor, including discovery, structured data, image rendering, cancellation and approvals. Verify each on its actual supported OS with a fresh disposable guest before recording a live pass.
