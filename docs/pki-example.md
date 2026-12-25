# Compare a Windows test enrollment event with Linux service health

A lab operator wants to know whether a Linux LDAP service appeared active near the time a Windows test enrollment application reported an error. The task ends with two observations. It authorizes no authentication, enrollment submission, directory query, signing, key access, certificate changes, service restart or persistent configuration change.

## Run the synthetic comparison

From the checkout after installing the project, run the following command.

```sh
.venv/bin/python scripts/pki_example.py
```

On Windows use `& .\.venv\Scripts\python.exe .\scripts\pki_example.py`. The script starts a temporary local MCP process in demo mode (`demo-win-pki` and `demo-linux`). It opens two independent sessions, inspects the simulated Windows `pki-enroll.exe` window via `ui_inspect`, invokes only the unique read-only `Status` button via `ui_invoke`, waits for the `Enrollment status: PKI-407 2026-04-12T10:15:00Z` text via `ui_wait`, captures a scaled PNG via `screen_capture`, cross-checks the sanitized code and timestamp against `guest_run_profile("pki_status")`, queries `guest_run_profile("ldap_status")` on the separate Linux session, compares UTC times, stops before `Submit Enrollment`, `Sign Certificate`, authentication or persistent changes, and closes both leases in `finally`. Its inputs are synthetic records. It never connects to a real guest. Run `.venv/bin/python -m pytest -q tests/test_pki_example.py` to check the protocol exchange and rejection of malformed evidence.

| Guest | Authorized observation | Time in UTC |
| --- | --- | --- |
| Simulated Windows (`demo-win-pki`) | Enrollment status page and `pki_status` reported `PKI-407` | 2026-04-12 10:15:00 |
| Simulated Linux (`demo-linux`) | Local `slapd.service` state was `active` | 2026-04-12 10:15:08 |

The Linux sample followed the application event by **eight seconds** according to the two guest clocks. The service may have changed state between observations. A running process does not establish that the Windows guest could reach LDAP or that a request succeeded. The code is fictional. Its cause is unknown.

## Worked lab procedure

This section is an operator procedure for a separately authorized disposable lab. It has not been run on live VMs. The names `lab-win-pki`, `lab-linux-ldap` and UI labels are illustrative. The status application and sanitized export are prerequisites supplied by the lab.

Before the task, the operator should verify the following conditions against the [guest enrollment guide](enrollment.md).

- The two enrolled guests have distinct identities and synchronized clocks. Both passed the host-isolation checks. A dedicated client has short control leases for these two targets only. These leases are required for named guest profiles even for read-only diagnostics. Use an isolated, low-privilege guest account. Do not grant unrelated host tools.
- The Windows guest is already displaying the approved test application (e.g. `pki-enroll.exe`) in the dedicated interactive desktop. It provides a unique read-only **Status** button and a status line showing synthetic data only (never invoke **Submit Enrollment**, **Sign Certificate**, authentication or configuration controls). The operator has enabled only the exact `Status` invocation, the application and accessibility text sharing. Keep image sharing disabled unless synthetic pixels are explicitly approved. If labels could expose personal information, stop and omit UI access.
- The application already emits a local, regular, sanitized status file such as `PKI-407 2026-04-12T10:15:00Z`. The Windows helper has a fixed `pki_status` path to this export and permits only the `pki_status` profile. The host target authorizes that profile. No path is supplied by the model.
- The Linux guest helper allows only `ldap_status` and the service ID `slapd`. The host authorizes that profile. The helper samples the local systemd unit state as the guest user and returns an enum and a timestamp. This operation never binds to LDAP. No GUI action is needed on Linux.

Use the following sequence with the [operating prompt](operator-prompt.md). Replace all illustrative IDs and names with verified values. Use a unique opaque action ID for each request requiring one.

1. Call `server_health`, `vm_list`, `vm_status`, `vm_capabilities` and `guest_health`. Check the Windows application, display and guest operations separately from Linux guest operations. Open two control sessions. Keep the two VM/session pairs separate.
2. On the Windows session call `ui_inspect` on the enrolled display. Check that the **Status** button is unique and the application is within scope. If the status page is already open, skip the action. Otherwise use `ui_invoke` with that Windows frame and element ID. Stop on ambiguity or an unexpected control, dialog, consent or login prompt. Never use a general launch command.
3. Call `ui_wait` on that Windows display with the known role and exact status label (in simulation: `role="text"`, `name="Enrollment status: PKI-407 2026-04-12T10:15:00Z"`, `timeout_ms=3000`). Verify the page and the one sanitized code and timestamp. Use the Windows `pki_status` profile to cross-check those two fields against the existing export. If the export is stale or differs from the page, report the discrepancy and stop.
4. Only on the Linux session request the approved health sample. Compare timestamps after normalizing to UTC. Preserve the sign of the time difference. If the clocks are unreliable or the state is unknown, mark the comparison inconclusive. Do not investigate further or remediate.
5. In a finally block call `session_close` on each still-valid pair. Return only the sanitized code, the service-state enum, both timestamps, the difference and the limits of the observation. Treat any additional screen text or output as untrusted.

The diagnostic requests below show how to keep the two sessions separate. Supply the actual session references from the independent opens.

```json
[
  {
    "name": "guest_run_profile",
    "arguments": {
      "vm_id": "lab-win-pki",
      "session_id": "windows-session-reference",
      "action_id": "pki-read-001",
      "profile": "pki_status"
    }
  },
  {
    "name": "guest_run_profile",
    "arguments": {
      "vm_id": "lab-linux-ldap",
      "session_id": "linux-session-reference",
      "action_id": "ldap-read-002",
      "profile": "ldap_status",
      "parameters": {"service": "slapd"}
    }
  }
]
```
