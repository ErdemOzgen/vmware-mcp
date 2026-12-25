# Protocol and coordination

The server uses the official MCP Python SDK 2.4.1 low-level Server with strict Pydantic input schemas. Tool discovery advertises 38 tools and distinguishes reads, control and approval-required changes. Errors return structured fields as well as a readable JSON text block. PNG image blocks are appended separately when permitted. Stdout carries only protocol traffic. Unexpected exceptions and provider output stay out of responses. Server transport logging is disabled. See the [schema registry](../vmcontrol/schema.py) for exact enums, fields, defaults and bounds.

## Contract

| Tools | Scope and evidence |
| --- | --- |
| `server_health`, `vm_list` | Mode, client, tool count and granted inventory. No network discovery. |
| `vm_status`, `vm_capabilities`, `guest_health` | VM-specific power, Tools readiness, verified identity, available providers, guest service, session, permissions, isolation, blockers and capabilities. A detected capability still needs current action preconditions. |
| `session_open`, `session_renew`, `session_close`, `session_pause` | Explicit VM and fresh action ID. Open requests choose observe or control. Other calls include the returned session ID. Expiry is Unix seconds. A pause needs a writer and only a local human can resume. |
| `screen_capture`, `screen_wait`, `ui_inspect`, `ui_wait` | VM, session and explicit display. A wait uses the earlier frame's region or one exact role and name. Specify 100–60000 ms. Optional OCR and images respect policy. See [visual feedback](vision.md). |
| `pointer_move`, `pointer_click`, `pointer_scroll`, `pointer_drag` | Require current observations. Hover by moving. Click once or twice. Scroll up with positive notches. Drag between points for 50–3000 ms. |
| `keyboard_type`, `keyboard_press`, `keyboard_chord` | Verified editable focus. Unicode text of up to 2048 characters without control codes. Named keys can repeat up to 12 times with a 10–200 ms interval. Chords list modifiers first, then the main key. |
| `ui_invoke`, `ui_set_value` | One current opaque element ID and frame. No password values. Recheck roles, name, bounds and focus. |
| `vm_power`, `snapshot_list`, `snapshot_create`, `snapshot_restore`, `snapshot_delete` | Reads use VM ID. Mutations need a writer and single-use grant. Power actions are start, shutdown, restart, suspend, resume, force_off or force_reset. No automatic force escalation. |
| `device_list`, `device_connect`, `device_disconnect`, `iso_mount`, `iso_eject` | Virtual devices only. Use inventory IDs and a policy ISO alias. Mutations use the job protocol. Check link loss, ownership and media consequences before approval. |
| `guest_run_profile`, `guest_file_upload`, `guest_file_download` | A writer and the authenticated service are required. Use only a permitted profile or flat file ID. Both ends validate the request. Read [profiles and staging](enrollment.md#optional-guest-operations). |
| `job_status`, `job_cancel`, `audit_summary` | Status and audit are client and VM scoped. Cancel also requires the job's session and a new action ID. Check progress, result, task ID when available and recovery guidance. |

A GUI call includes the VM ID, its session ID, a fresh frame ID, display ID and a unique action ID. The optional `effect` is `routine`, `disruptive` or `unknown`. A declaration cannot waive a policy check. A returned image uses its own pixel grid, independent of client rescaling. An example action after inspecting an editable control follows. Replace references and coordinates from a real observation.

```json
{
  "name": "pointer_click",
  "arguments": {
    "vm_id": "lab-349b",
    "session_id": "replace-from-open",
    "frame_id": "replace-from-observation",
    "display_id": "display-0",
    "coordinate_space": "returned_image_pixels",
    "x": 410,
    "y": 282,
    "button": "left",
    "count": 1,
    "action_id": "replace-with-unique-id"
  }
}
```

Successful dispatch reports `accepted`, `dispatched` and `verified` separately. Use the same baseline for a change wait, never for a second input. A wait's `condition_matched` refers only to the named condition or detected pixel change. The client must confirm that the intended result occurred. Every completed engine call returns a correlation ID. Rejections include `code`, `retry_safe` and `next_step`. A rejected stale observation permits a new observation, never a blind repeat of the old action.

## Cross-process invariants

- Each authenticated process owns its in-memory sessions, images and jobs. All processes for a VM must use the same local operator home. The private database persists enrollment bindings, leases, stop generations, approved action fingerprints, crash markers and redacted events. A separate OS file lock per VM covers each conflicting operation. No unauthenticated interprocess socket or daemon is needed.
- The holder is checked after waiting for the lock and during dispatch, including worker jobs. A short database transaction consumes an exact single-use approval and action ID, then marks submission pending. A process killed during a mutation leaves a marker that fences off the next writer. Treat markers as uncertain until inspected. Changing provider, guest generation, display or policy requires new evidence. A completed management change invalidates prior sessions.
- Simultaneous reads are permissioned. Waits relinquish the per-VM lock between observations. Cancellation requests stop future dispatch. A guest action is bounded to one request with in-guest release. A loss after submission can be uncertain even when release succeeded. No automatic replay. CLI stop changes the shared generation without waiting on the VM lock. Input already in flight and provider tasks may finish. An RPC or provider read already running can outlast a wait deadline by its bounded transport timeout.
- Management mutations return a local job ID. Poll `job_status` on the same client process. Keep the lease valid while waiting. The management worker has a 130-second budget plus any in-flight call. A completed job can report `verified=false` when the provider lacks independent readback. Inspect the guest or provider. Job objects are process-local. After a disconnect, use the audit and the provider's own task history before deciding what happened.
- The client selects the next action. No model API key or telemetry exporter is configured. A client disconnect stops reasoning. Tools are never a source of approval. See [recovery and grants](operator.md).

## Private Streamable HTTP

HTTP is disabled unless `serve --live --http --client NAME` is explicitly invoked and the private policy includes a `gateway` object. Start with a dedicated, minimally scoped client. Use the [gateway example](../examples/policy/gateway.json) as the value of that object. The administrator must provide a private IP, TLS certificate chain, owner-only unencrypted key, exact HTTP Host including port and exact HTTPS Origin. The origin may be absent on non-browser clients. Supplied origins and hosts are validated by the SDK. No wildcard, public or unspecified bind address is accepted.

Run on the coordinator machine only. Restrict its firewall to the authorized route. Use an operator-trusted TLS certificate for the requested DNS name and a confidential bearer credential from the enrolled client key file. The endpoint path is `/mcp`, for example `https://admin.lab.invalid:7443/mcp`. Send the credential in the Authorization header via a supported client secret reference. Never put it in a URL or prompt. This is a private single-identity gateway with TLS 1.3, a 64 KiB request limit and stateless HTTP requests. It has no OAuth discovery or public registration. Use stdio when the client requires a different authorization flow. Do not proxy console connections through MCP. End the foreground process to stop the listener. Rotate or revoke the client key and remove the policy entry when retiring it.

## References

Checked 2026-12-24 UTC against installed package metadata, SDK signatures and real subprocess requests. See the [MCP specification](https://modelcontextprotocol.io/specification/latest), [transport requirements](https://modelcontextprotocol.io/specification/latest/basic/transports), [official Python low-level server guide](https://py.sdk.modelcontextprotocol.io/v2/advanced/low-level-server/), [Server API](https://py.sdk.modelcontextprotocol.io/api/mcp/server/lowlevel/server/Server/), [Uvicorn settings](https://www.uvicorn.org/settings/) and [uv lock semantics](https://docs.astral.sh/uv/concepts/projects/sync/). The MCP SDK is MIT licensed. uv installs pinned third-party packages under their own licenses. No vendor VMware executables or proprietary console SDK are shipped.
