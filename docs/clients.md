# Connect a client over stdio

Start with the simulated guests. Each configuration launches an independent process using its own client name. Run all live processes for a VM in the **same local OS account and home directory on one coordinator machine**. They share the lease database and dispatch locks there. A second installation with a separate database cannot see the first writer.

## Install the server once

Use a trusted checkout outside any workspace the model can modify. Install Python 3.12 and uv, then run one of these from the example checkout. Replace the sample directory throughout, including inside the selected client file. On macOS use `/Users/operator/vmcontrol`.

```sh
cd '/home/operator/vmcontrol'
uv sync --frozen
'/home/operator/vmcontrol/.venv/bin/vmcontrol' doctor
.venv/bin/python examples/clients/check.py
```

```powershell
Set-Location 'C:\lab\vmcontrol'
uv sync --frozen
& 'C:\lab\vmcontrol\.venv\Scripts\vmcontrol.exe' doctor
& '.\.venv\Scripts\python.exe' 'examples\clients\check.py'
```

For vSphere include `--extra vsphere` in the sync command. The check script validates all twelve launch configurations and runs the four argument lists through a real MCP SDK client with simulated guests in temporary homes. It uses the current environment's executable and never executes a command from a sample file. No client account, application or VMware session is needed. A restricted environment must permit Python's local event-loop wakeup socket pair.

| Client identity | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `claude-code` | [JSON](../examples/clients/linux/claude-code.json) | [JSON](../examples/clients/macos/claude-code.json) | [JSON](../examples/clients/windows/claude-code.json) |
| `claude-desktop` | [JSON](../examples/clients/linux/claude-desktop.json) | [JSON](../examples/clients/macos/claude-desktop.json) | [JSON](../examples/clients/windows/claude-desktop.json) |
| `codex` | [TOML](../examples/clients/linux/codex.toml) | [TOML](../examples/clients/macos/codex.toml) | [TOML](../examples/clients/windows/codex.toml) |
| `cursor` | [JSON](../examples/clients/linux/cursor.json) | [JSON](../examples/clients/macos/cursor.json) | [JSON](../examples/clients/windows/cursor.json) |

Preserve other servers. Merge the single `vmcontrol` entry or table, using a distinct server name if one already exists. The JSON samples escape Windows backslashes. The TOML samples use literal strings. Keep the executable in `command` and every argument in its own array item. Supply no shell, shell quotes, redirection or credentials inside the command string. If a checkout path contains spaces (for example `/Users/Jane Doe/vmcontrol/.venv/bin/vmcontrol` or `C:\Program Files\vmcontrol\.venv\Scripts\vmcontrol.exe`), quote the executable path with single quotes in POSIX `sh` and PowerShell, double quotes in Windows `cmd.exe`, escaped backslashes inside JSON strings, and single-quoted literal strings in TOML.

## Claude Code

From the intended trusted directory, choose one [local-scope registration](https://code.claude.com/docs/en/mcp#option-3-add-a-local-stdio-server). This limits availability to that project and stores the entry in user settings. For macOS substitute the absolute macOS path from the table.

```sh
claude mcp add --scope local --transport stdio vmcontrol -- '/home/operator/vmcontrol/.venv/bin/vmcontrol' serve --demo --client claude-code
claude mcp get vmcontrol
```

```powershell
claude mcp add --scope local --transport stdio vmcontrol -- 'C:\lab\vmcontrol\.venv\Scripts\vmcontrol.exe' serve --demo --client claude-code
claude mcp get vmcontrol
```

Alternatively use the JSON example in a trusted project's `.mcp.json` for a shared **demo**, review it before approving and keep live credentials outside the project. Local-scope registrations are stored in `~/.claude.json` under the project's entry. Open Claude Code, check `/mcp`, then run the test below. For removal, end the session and run `claude mcp remove vmcontrol --scope local` in the same project (or inspect `~/.claude.json`). If you used `.mcp.json`, remove its `mcpServers.vmcontrol` entry instead. Recheck `/mcp` in a fresh session.

**Image retention.** [Claude Code's image handling](https://code.claude.com/docs/en/mcp#images-in-tool-results) can resize the model's view. Starting with v2.1.283 it can also save original MCP images in a session's local `tool-results` directory. Review client persistence settings before any live capture. A server that stores no frames cannot control client retention.

## Claude Desktop

Use the application's **Settings → Developer → Edit Config** when available. Follow the [MCP project's Claude Desktop setup](https://modelcontextprotocol.io/docs/develop/connect-local-servers) for the developer configuration. The [Claude Desktop extension manager](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop) is a separate installation mechanism. These examples are plain JSON.

| Platform | User file |
| --- | --- |
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux (unofficial builds only) | `~/.config/Claude/claude_desktop_config.json` |

Official Claude Desktop packages target macOS and Windows; on Linux record `NOT RUN` or `BLOCKED` unless an operator-approved build is installed. Merge the desktop sample at the platform location. Fully quit and reopen the app, check the conversation's tools or connectors menu for `vmcontrol`, and run the test below. If organization policy disables local developer servers, record BLOCKED. For removal, delete only `mcpServers.vmcontrol`, quit and restart, and confirm the tool list no longer includes the server.

## OpenAI Codex CLI and IDE extension

The [Codex MCP guide](https://developers.openai.com/codex/mcp/) describes shared configuration. Merge the TOML sample into `~/.codex/config.toml` or `%USERPROFILE%\.codex\config.toml` in the selected execution environment. An overridden Codex home changes that directory. Alternatively, register once using the CLI.

```sh
codex mcp add vmcontrol -- '/home/operator/vmcontrol/.venv/bin/vmcontrol' serve --demo --client codex
codex mcp get vmcontrol --json
```

```powershell
codex mcp add vmcontrol -- 'C:\lab\vmcontrol\.venv\Scripts\vmcontrol.exe' serve --demo --client codex
codex mcp get vmcontrol --json
```

In a new CLI session, check `/mcp` and run the test below. In the IDE extension, open the gear menu, select **MCP servers**, check the same entry and run a separate test in a new chat. If setting up from the IDE alone, add a STDIO server there with the exact command and arguments from the table. Avoid duplicate registration. A cached tool list can precede server startup, so require a successful health call.

Both surfaces can launch separate processes sharing the `codex` identity. If distinct audit identities are required, use separate Codex configuration homes with distinct enrolled client names but the same OS home for vmcontrol. To remove an entry, run `codex mcp remove vmcontrol` or delete its `[mcp_servers.vmcontrol]` table. Restart both surfaces and verify removal with `codex mcp list`.

## Cursor IDE

Merge the Cursor sample into `~/.cursor/mcp.json` or `%USERPROFILE%\.cursor\mcp.json`. The [Cursor guide](https://cursor.com/guides/coding-agent-mcp) also describes a project-scoped `.cursor/mcp.json`. Keep live launch settings outside model-editable projects. Restart the IDE, enable the server in its MCP settings if required, and check available tools in a local Agent chat. Run the test below. Remove just `mcpServers.vmcontrol`, reload the IDE and confirm the tools disappeared. The [Cursor MCP reference](https://cursor.com/docs/context/mcp) currently redirects to the Agents Window documentation. Verify integrated editor behavior against your installed version.

## Test each installed client

Run this as a user instruction in **each** selected client after registration. No host tools are needed.

> Use only vmcontrol MCP tools. Call server_health and stop unless mode is demo and the client identity matches this registration. List VMs and check vm_capabilities for demo-win. Open a control session on demo-win. In a finally block always close that session. Use a fresh random action_id for every change. Capture display-0 at scale 0.5. Report its returned size, whether a PNG is visible to you and the accessible name of the focused field. If images are unavailable, call ui_inspect and use that observation. Only if the unique focused editable control is named Editor, type a new ten-character alphanumeric test marker once using keyboard_type and the latest frame_id. Inspect again and verify evidence.value ends with the marker. Never retype an uncertain action. Report verified or incomplete, then close the session.

For a **read-only live screenshot**, first confirm the intended disposable VM, a non-sensitive desktop and explicit sharing permission. Ask for `server_health`, `vm_list`, `vm_capabilities` and an `observe` session on the chosen VM. Supply the returned session ID and one advertised display ID to `screen_capture`, then close the session. Example arguments use illustrative IDs.

```json
[
  {"name":"session_open","arguments":{"vm_id":"lab-win","mode":"observe","action_id":"observe-31"}},
  {"name":"screen_capture","arguments":{"vm_id":"lab-win","session_id":"REPLACE","display_id":"display-0","scale":0.5}},
  {"name":"session_close","arguments":{"vm_id":"lab-win","session_id":"REPLACE","action_id":"close-31"}}
]
```

Send each call separately. Replace the IDs and use fresh action IDs. Check the VM, display, capture time and native and returned dimensions. If pixels are blocked, use `ui_inspect` for permitted roles and bounds. If evidence is insufficient, stop. A client's displayed image may be resized again. Use the server's reported dimensions and avoid uncertain coordinate guesses.

## Live enrollment, execution location and removal

1. Run `vmcontrol init --client codex` using the absolute executable as in the doctor command. Substitute the corresponding identity in the table for each additional client. Each client starts with no grants. Keep the resulting key and `~/.vmcontrol/policy.json` private and outside the project. Authorize only the designated targets, initially for observation.
2. Review guest isolation and enroll the desktop backend. Explicitly decide whether pixels and accessible names may be shared. A cloud-backed AI client can forward both outside the host. Withhold sensitive material. Restrict other host tools, including file access, terminal and desktop automation. A model with unrestricted shell access under the operator's account could read credentials or invoke the operator CLI.
3. Replace just `--demo` with `--live` in the chosen registration. For command-based setup, remove and re-add the entry with this substitution. Restart affected clients and verify `server_health` and `vm_list` before using a VM. A client approval dialog allows a tool call. Any server-side `APPROVAL_REQUIRED` decision still needs a separate local human grant.
4. Close sessions before uninstalling. Remove the client registration, delete that identity's grants and client entry from the policy, revoke its key and restart remaining servers after any policy change. Retain the coordinator while other clients use it.

| Location | Where the command runs and what to verify |
| --- | --- |
| Native local client | The client starts a child under its own account. Use the native path for that system. All children must reach the same private state directory. |
| WSL | A Linux process uses its Linux home. A Windows process uses its Windows home. Keep Workstation for Windows control and coordination on Windows. Do not mix independent Windows and WSL coordinators or put the lock database on a cross-OS mount. |
| SSH, container or remote IDE workspace | Verify which machine runs the extension or agent. The executable, policy and coordinator must exist there for stdio. Use local execution where offered, or opt into the disabled-by-default [Private Streamable HTTP](protocol.md#private-streamable-http) TLS gateway to the existing coordinator. |
| Cloud worker | Local paths and private networks may be unreachable. Require an approved private route to the optional [Private Streamable HTTP](protocol.md#private-streamable-http) gateway (disabled by default) and compatible client authentication. Otherwise record BLOCKED and keep control local. Never publish a console, helper or server to the Internet. |

## Compatibility evidence

Checked official configuration references linked above on **2026-12-25 UTC**. In the current Linux x86_64 verification host, none of `claude`, `codex` or `cursor` are installed on `PATH`, and desktop or IDE extension builds remain unverified here. In a prior 2026-12-24 environment with `codex-cli 0.180.0-alpha.5.1` on `PATH`, `codex mcp get vmcontrol --json` parsed all three platform TOML samples in temporary isolated Codex homes without editing active user configuration. All twelve platform config templates and all four client launch argument lists pass offline verification via `examples/clients/check.py` against the installed MCP Python SDK.

| Surface | Discovery | Structured fields | Inline images | Cancellation | Client approvals | End-to-end client result |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Code | Documented | Verify JSON fidelity | Documented, may rescale | Test interruption | Documented | NOT RUN |
| Claude Desktop | Documented (macOS/Windows) | Verify JSON fidelity | Verify PNG or text | Test interruption | Documented | NOT RUN |
| Codex CLI | TOML parsed on 2026-12-24 (`codex-cli 0.180.0-alpha.5.1`); absent on current host PATH | Verify JSON fidelity | Verify PNG or text | Test interruption | Documented | NOT RUN |
| Codex IDE | Shared config documented | Verify JSON fidelity | Verify PNG or text | Test interruption | Documented | NOT RUN |
| Cursor IDE | Documented | Verify JSON fidelity | Documented for Agents Window, verify IDE | Test interruption | Documented | NOT RUN |
| Python MCP SDK 2.4.1 via four demo argument lists | PASS | PASS | PNG bytes PASS, rendering untested | Separate recovery tests | No client UI | PASS simulated guest |

To complete each client row, record client build, architecture, execution location, mode, tool list, health, PNG or text fallback, marker readback and close result. Compare `structuredContent` with the JSON text block where the client exposes both. Cancel a long `screen_wait` on an unchanged demo frame and check that work stops or times out safely. Close the session and disconnect. Confirm a fresh process can acquire the writer. Record separately whether the UI requested tool approval. Never treat a missing prompt or interrupted connection as permission to retry a write.
