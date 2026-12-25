# vCenter and standalone ESXi

## Scope and evidence

The management provider uses pyVmomi's SOAP binding for vSphere API 7.0. It expects a server accepting that API version. The `vcenter` branch requires a VirtualCenter endpoint. The `esxi` branch requires HostAgent and its own TLS identity, account and privileges. There is no automatic switch between endpoints. Use one enrollment path per VM.

| Endpoint | Implemented | Tested | Live result |
| --- | --- | --- | --- |
| vCenter | UUID lookup, readiness, lifecycle, snapshots, NIC and ISO controls | Simulated inventory, task, permission and device responses. Real SDK method descriptors and device types. | NOT RUN. Requires an enrolled disposable guest, trusted vCenter and restricted account. |
| Standalone ESXi | Direct endpoint checks with the same SOAP operations gated by host privileges | Simulated HostAgent identity and rejection of the wrong product. Shared operation tests. | NOT RUN. Verify the host build, entitlement, privilege queries and each permitted mutation independently. |

Install the extra with `uv sync --frozen --extra vsphere`. Run `uv run --frozen --extra vsphere python -m pytest -q tests/test_vsphere.py` from the checkout. The tests never contact a host.

## Enroll one VM

Add a target under an opaque key in the operator policy. The following values are fictitious. Begin with an observe grant and a read-only account. Supply credentials via secret references (`user_env`/`password_env`, or explicit `user_ref`/`password_ref` supporting `env:<VAR>`, `keyring:<service>:<account>` or `file:<0600-path>`). Keep credential values out of source, client prompts, command arguments, screenshots and shell history.

```json
{
  "provider": "vcenter",
  "instance": "lab-vc-a",
  "label": "Disposable test guest",
  "host": "vc-a.lab.invalid",
  "port": 443,
  "ca": "/home/operator/.vmcontrol/ca.pem",
  "user_env": "LAB_VC_USER",
  "password_env": "LAB_VC_PASSWORD",
  "uuid": "00112233-4455-6677-8899-aabbccddeeff",
  "uuid_order": "direct",
  "endpoint_uuid": "ae1f6b88-0987-4144-8b5a-ef7bae94aa19",
  "vm_instance_uuid": "bc4b1078-b972-484f-b4f3-6dd79179e163",
  "backend": "none",
  "approved_nics": [],
  "isos": {}
}
```

For a standalone host choose `esxi`, supply its private hostname, CA and secret references, and omit optional UUID pins only if the corresponding values are absent. An omitted `ca` uses system trust. Use certificates valid for the specified hostname. The SDK opens a dedicated TLS session for each request and logs out on completion. The transport does not launch a viewer.

The VM's `uuid` must match its enrolled guest identity. Compare that to vSphere's `config.uuid` during enrollment. If the first three groups differ only by byte order, explicitly select `smbios_le` after verifying the conversion against inventory. For the sample UUID that lookup would use `33221100-5544-7766-8899-aabbccddeeff`. No second lookup is attempted. See [Broadcom's UUID example](https://knowledge.broadcom.com/external/article/344089). The provider checks all visible matches via [SearchIndex](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.SearchIndex.html) and refuses missing, duplicate and template identities. Configure `vm_instance_uuid` from `config.instanceUuid` and `endpoint_uuid` from `about.instanceUuid` where available. Visibility is permission-scoped. Recheck pins and re-enroll guest credentials after moves or clones, especially if a clone copied the BIOS UUID.

## Preflight and test

1. Request `vm_status`, `vm_capabilities`, `device_list` and `snapshot_list`. Record the endpoint API type (`VirtualCenter` vs `HostAgent`), API version, product version and build, and reported platform/guest architecture (`arch`, `guest_id`). Check the underlying ESXi host architecture and build separately in vCenter. Confirm power, visible devices and every reported privilege with the administrator. The helper is an independent opt-in path. An accessible VMware Tools service alone does not establish a desktop session.
2. Before enabling guest automation or lifecycle start/resume, confirm `isolation.tools.copy.disable`, `isolation.tools.paste.disable` and `isolation.tools.dnd.disable` each have one explicit TRUE value in VM extra configuration, and ensure shared folders, USB/CCID controllers, passthrough devices and host-backed floppy/serial/parallel/CD devices are disabled. Cold-start after any operator changes and verify clipboard and file isolation independently. Missing or conflicting values, connected physical media, passthrough and unresolved VM questions block input and power-on. Follow the guest enrollment guide to configure the helper and record operator verification.
3. For each approved test, grant only the needed rights on the test VM. The adapter checks [HasPrivilegeOnEntity](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.AuthorizationManager.html) before mutations, and on standalone ESXi `HostAgent` endpoints falls back to `HasUserPrivilegeOnEntities`, `FetchUserPrivilegeOnEntities` or `effectiveRole` when `HasPrivilegeOnEntity` is unsupported, surfacing any privilege-check limitation in `blockers`. It also probes `VirtualMachine.Interact.ConsoleInteract` and `VirtualMachine.GuestOperations.*` read-only for capability reporting. Missing or unsupported privilege checks leave read queries available. Licensing, host state and datastore access can still prevent an operation. The endpoint remains authoritative.
4. In a separate maintenance window use an exclusive control session and the operator approval workflow. Compare each completed job against Recent Tasks and the final state. Test on an isolated disposable guest. Do not disconnect its only management network. If the response is lost, pause and inspect the server before authorizing further work.
5. For cleanup, disconnect test media, undo approved lab NIC changes, remove temporary snapshots with separate approval, remove the policy grant, revoke credentials and remove the helper as appropriate.

| Operation | Minimum VM privilege suffix after `VirtualMachine.` | Behavior |
| --- | --- | --- |
| Start or resume | `Interact.PowerOn` | Requires stopped or suspended respectively. Checks the running state. |
| Shutdown or force off | `Interact.PowerOff` | Graceful requests require Tools. Force is a separate action. |
| Restart or force reset | `Interact.Reset` | Graceful restart waits for Tools to cycle or the VM boot time to change with Tools ready. Forced reset checks task success and running power. Neither establishes guest login. |
| Suspend | `Interact.Suspend` | Waits for suspended state. |
| Snapshot create, restore, delete | `State.CreateSnapshot`, `State.RevertToSnapshot`, `State.RemoveSnapshot` respectively | Unique simple names only. Disk snapshot excludes memory and application quiescing. Restore suppresses power-on. Delete preserves children. |
| Virtual connection change | `Interact.DeviceConnection` | Running VM only. Allowlist exact returned `nic-…` IDs in `approved_nics`. Only E1000, E1000e and VMXNET3 families are considered. NIC disconnect can interrupt the helper. |
| ISO mount | Also `Interact.SetCDMedia` | Configure `isos` as a mapping such as `{"rescue":"[lab-store] private/rescue.iso"}`. Use a read-only administrator-controlled datastore. Eject disconnects the approved ISO and clears connect-at-boot. The configured ISO path remains as the disconnected backing. |

See the [VM operations](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.VirtualMachine.html), [snapshot methods](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.Snapshot.html), [ISO backing](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.device.VirtualCdrom.IsoBackingInfo.html) and [task state](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.TaskInfo.html). Each mutation is submitted once. Tasks have a 120-second polling deadline and individual SDK requests have an eight-second socket timeout. Graceful guest requests have no provider task ID and use a local `request-` correlation ID. Cancellation after submission cannot undo a remote operation. A missing acknowledgment, cancellation or unverified state returns `OUTCOME_UNKNOWN`. Even a successful state check can miss a later change by another administrator. Avoid concurrent out-of-band changes.

## Console and licensing review

Reviewed on 2026-12-25 UTC. [pyVmomi](https://github.com/vmware/pyvmomi) 9.1.2.0 is Apache-2.0 licensed. The lockfile installs the upstream dependency. If redistributing its code preserve applicable license and notice files. Review server licensing separately. No Broadcom console binaries are bundled.

The [ticket types](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.VirtualMachine.TicketType.html) distinguish MKS from WebMKS. [AcquireTicket](https://developer.broadcom.com/xapis/virtual-infrastructure-json-api/latest/sdk/vim25/release/VirtualMachine/moId/AcquireTicket/post/) issues a one-time credential and requires console privileges and connectivity to the returned host. This provider never retrieves tickets. Ticket expiry, host pinning, transport interoperability, session focus and isolation were not verified for either deployment. The [HTML Console SDK](https://developer.broadcom.com/sdks/vmware-html-console-sdk/latest/) is deprecated and subject to separate terms; it is not a dependency. The native vSphere APIs for [CreateScreenshot_Task](https://developer.broadcom.com/xapis/virtual-infrastructure-json-api/latest/sdk/vim25/release/VirtualMachine/moId/CreateScreenshot_Task/post/) and [PutUsbScanCodes](https://developer.broadcom.com/xapis/virtual-infrastructure-json-api/latest/sdk/vim25/release/VirtualMachine/moId/PutUsbScanCodes/post/) (also exposed on [vim.VirtualMachine](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.VirtualMachine.html)) provide screenshot capture and keyboard scan codes only; they do not satisfy pointer input or session focus checks and are evaluated separately from the verified display backend. [Guest Operations](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.guest.GuestOperationsManager.html) supports file and process management; this adapter reports Tools readiness and read-only privilege visibility while leaving diagnostics and file transfer to the authenticated guest service.
