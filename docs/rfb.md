# Optional private RFB console

Use the helper directly unless the operator has independently verified a compatible console for this exact VMware build. No VMware build is certified here. The adapter is a headless client. It opens no listener, changes no VM setting, requests no host permission and launches no viewer. A compatible private gateway and upstream console must already exist and be operated separately.

## Enroll and verify

1. Verify support, licensing, connection and disconnect behavior on a disposable VM. Record the VMware product, architecture and build, the exact version returned by `vm_status`, and the tested gateway release. Do not enable a public VNC port or use this mode if a console can steal host input or prompt on the host. A [guest can lock on remote console disconnect](https://knowledge.broadcom.com/external/article/386220). Test this behavior separately.
2. Require an authenticated RFB 3.8 upstream dedicated to precisely one VM, reachable only through the gateway's private transport. Have the gateway administrator confirm the upstream mapping against the canonical BIOS UUID and the unique RFB desktop name. Ensure only the matching VM is reachable on that connection. Isolate the upstream within the gateway's trusted local boundary. A bare VNC connection across a network is unsuitable.
3. The gateway must require and authorize the client certificate, terminate TLS 1.3, and relay the authenticated client's RFB stream byte for byte. It must use one certificate per VM with a DNS SAN matching `server_name` and exactly one URI SAN of the form `urn:uuid:<canonical guest UUID>`. Pin the lowercase SHA-256 digest of the DER leaf certificate from the trusted enrollment channel. The server verifies this in addition to CA and hostname verification. Its private client key needs owner-only permissions. Use a private IP literal for `host`. No DNS discovery, ticket exchange, redirects or public bind are involved.
4. The upstream must offer only security type 2 for VNC challenge-response and a distinct eight-character printable ASCII secret. Use the operator's secret provider to inject that reference into the MCP process. Never put its value in policy or client arguments. The legacy exchange is solely for interoperability inside the protected channel. If forbidden by local cryptography policy, use the direct helper path.
5. Add the following **illustrative fragment** to one target in the private policy after replacing all placeholders. The version must equal the provider's current `version` exactly. For Workstation or Fusion this is the detected vmrun version. Keep `binding_verified` false until the operator's entire mapping and build review is complete. Confirm single-monitor geometry, isolation, lack of clipboard/file synchronization, and a dedicated unattended guest account before authorizing a test. No server tool can grant this attestation.

```json
{
  "backend": "console",
  "console": {
    "host": "127.0.0.1",
    "port": 15901,
    "server_name": "example-gateway.invalid",
    "ca": "/srv/lab/console/ca.pem",
    "cert": "/srv/lab/console/client.pem",
    "key": "/srv/lab/console/client.key",
    "fingerprint": "0000000000000000000000000000000000000000000000000000000000000000",
    "password_env": "LAB_CONSOLE_PASSWORD",
    "desktop_name": "Disposable test VM",
    "verified_build": "replace-with-exact-provider-version",
    "session": "1",
    "displays": ["display-0"],
    "binding_verified": false,
    "input": false
  }
}
```

6. Start with an observe grant. Each session has a new connection generation. Check the management state and guest-only image with a unique, benign marker before permitting any input. The gateway certificate binds the operator's mapping. RFB itself cannot prove the identity of the upstream guest. A wrong administrator mapping can disclose another VM's screen. Keep `share_images` and `share_text` off until the screen is safe to disclose. Unpaired observation has no guest prompt detector. Treat the screen as potentially sensitive and halt before authentication or protected prompts.
7. For input, independently enroll the [guest helper](drivers.md) on this same target and set the approved application list. Confirm both paths see exactly the same dedicated guest session, one monitor, origin (0, 0), upright RGB pixels, foreground window and accessible controls. After operator review set `console.input` true and grant the bounded control scope. The helper is an explicit part of this mode. It is required for focus and protected-prompt evidence. A paired failure never switches to blind RFB. The paired path rejects mismatched pixels even when the cause is cursor rendering, compression, time or animation. Use a static editor, or release the session and separately enroll the direct helper path.
8. Test pointer, drag, shortcut and Unicode entry against fresh evidence. Record the manual 60-second active-host check separately. For recovery, close the session, inspect the guest and verify any held controls are released before a local reset. After a restore, clone, move, upgrade or routing change, revoke the gateway grant, rotate credentials and recheck all bindings before another session. To remove the integration, revoke both gateway and upstream credentials, remove the policy record and operator secret, and retire the dedicated gateway route through the operator's normal change process.

## Protocol scope

Each connection uses shared-client initialization and raw BGRX full-frame updates, with no clipboard or file extensions. A missing, overlapping, oversized or unexpected rectangle, server clipboard message or unrecognized framing ends the connection. Maximum native size is 12 million pixels. Each full update has a six-second read deadline. This mode favors integrity over throughput.

Pointer and shortcut input use RFB pointer and keysym events. Keysyms depend on the upstream keyboard mapping. Unsupported physical keys and arbitrary Unicode keysyms are refused. Text and accessibility actions go through the paired helper using the same just-verified display. Chord and drag release run in cleanup even when the lease or operation is cancelled. A post-release frame checks the stream. It cannot prove a particular application effect. Obtain fresh guest evidence. A disconnect after attempted input returns an uncertain outcome and requires operator recovery. No firmware, protected-login or unattended prompt input is supported. A guest application can change between checks. Never share a control session with a second operator.

## Evidence and sources

Checked 2026-12-24 UTC. [RFC 6143](https://www.rfc-editor.org/rfc/rfc6143.html) describes RFB negotiation, pixel formats, raw encoding, pointer and key events and legacy authentication. The [cryptography compatibility documentation](https://cryptography.io/en/latest/hazmat/decrepit/ciphers/) describes the legacy algorithm used by that exchange. [Broadcom's older VNC article](https://knowledge.broadcom.com/external/article/345239) covers specific historical ESXi versions. It establishes no general support on current products. [vSphere ticket types](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.VirtualMachine.TicketType.html) describe separate MKS and WebMKS mechanisms. This adapter does not accept or request those tickets. See [vSphere limitations](vsphere.md).

Run `.venv/bin/python -m pytest -q tests/test_rfb.py`. These tests use real TLS 1.3 client and server contexts with ephemeral certificates and in-memory records, a synthetic RFB peer, and a simulated guest witness. They exercise binding, mismatch, pixel mapping, dispatch, cancellation, release and lost-response handling. No VMware console, production gateway, real helper or active host desktop was tested. Live result **NOT RUN** on every product and build.
