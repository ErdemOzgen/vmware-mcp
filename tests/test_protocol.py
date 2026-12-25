"""Real SDK on subprocess pipes and authenticated in-process HTTP. No virtualizers."""

import asyncio
import json
import os
import subprocess
import sys
import time

import httpx
import pytest

from scripts.demo import call, client, demo, uid, writer
from vmcontrol.config import Settings, enroll
from vmcontrol.engine import Engine
from vmcontrol.errors import Fault
from vmcontrol.server import http_app


def test_two_processes(tmp_path):
    asyncio.run(demo(tmp_path))


def operator(home, *args):
    return json.loads(
        subprocess.run(
            [sys.executable, "-m", "vmcontrol", *args, "--demo"],
            capture_output=True,
            check=True,
            timeout=10,
            env={**os.environ, "HOME": str(home), "USERPROFILE": str(home)},
        ).stdout
    )


def test_separate_cli_pause_stop_resume_and_approval(tmp_path):
    async def run():
        async with client(tmp_path, "owner") as c:
            s = await writer(c, "demo-win")
            a = dict(**s, action_id=uid(), name="demo")
            r = await call(c, "snapshot_create", **a, expected="APPROVAL_REQUIRED")
            assert operator(tmp_path, "pending")[0]["id"] == r["request_id"]
            approved = operator(tmp_path, "approve", r["request_id"])
            assert approved["approved"] and approved["vm_id"] == "demo-win"
            assert approved["details"]["name"] == "demo"
            submitted = await call(c, "snapshot_create", **a)
            for _ in range(50):
                status = await call(c, "job_status", vm_id="demo-win", job_id=submitted["job_id"])
                if status["state"] == "completed":
                    break
                await asyncio.sleep(0.03)
            assert status["result"]["verified"]
            operator(tmp_path, "pause", "demo-win")
            await call(
                c, "session_open", vm_id="demo-win", mode="observe", action_id=uid(), expected="PAUSED"
            )
            linux = await writer(c, "demo-linux")
            operator(tmp_path, "stop")
            await call(c, "ui_inspect", **linux, display_id="display-0", expected="PAUSED")
            operator(tmp_path, "resume")
            await call(c, "ui_inspect", **linux, display_id="display-0", expected="SESSION_MISMATCH")
            assert (await call(c, "vm_status", vm_id="demo-win"))["coordinator"]["paused"]
            operator(tmp_path, "resume", "demo-win")
            assert await writer(c, "demo-win")
        async with client(tmp_path, "replacement") as other:
            assert await writer(other, "demo-win")

    asyncio.run(run())


def test_sdk_cancellation(tmp_path):
    async def run():
        async with client(tmp_path, "waiter") as c:
            s = await writer(c, "demo-win")
            f = await call(c, "ui_inspect", **s, display_id="display-0")
            wait = asyncio.create_task(
                call(
                    c,
                    "screen_wait",
                    **s,
                    display_id="display-0",
                    timeout_ms=10000,
                    frame_id=f["frame_id"],
                )
            )
            await asyncio.sleep(0.3)
            wait.cancel()
            with pytest.raises(asyncio.CancelledError):
                await wait
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                events = (await call(c, "audit_summary", vm_id="demo-win"))["events"]
                if any(e["category"] == "screen_wait" and e["status"] == "CANCELLED" for e in events):
                    return
                await asyncio.sleep(0.1)
            pytest.fail("No cancellation evidence")

    asyncio.run(run())


def test_no_default_mode(tmp_path):
    for opts in ([], ["--live"]):
        result = subprocess.run(
            [sys.executable, "-m", "vmcontrol", "serve", "--client", "x", *opts],
            env={**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
            capture_output=True,
            check=False,
            input=b"",
            timeout=8,
        )
        assert not result.stdout and result.returncode == 2


def test_gateway_auth_and_origin(tmp_path):
    enroll(tmp_path, "gateway")
    path = tmp_path / "policy.json"
    cfg = json.loads(path.read_bytes())
    cfg["gateway"] = {
        "host": "127.0.0.1",
        "authority": "internal.invalid",
        "port": 7443,
        "origin": "https://private.invalid",
        "cert": "/dummy/cert",
        "key": "/dummy/key",
    }
    path.write_text(json.dumps(cfg))
    e = Engine(Settings("gateway", True, tmp_path))

    async def run():
        app = http_app(e)
        auth = "Bearer " + e.cfg.token.decode()
        headers = {"accept": "application/json, text/event-stream", "origin": "https://private.invalid"}
        msg = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        }
        async with (
            app.app.router.lifespan_context(app.app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://internal.invalid"
            ) as c,
        ):

            async def post(**overrides):
                return await c.post("/mcp", headers={**headers, **overrides}, json=msg)

            assert (await post()).status_code == 401
            assert (await post(authorization="Bearer bad")).status_code == 401
            assert (await post(authorization=auth, origin="https://public.invalid")).status_code == 403
            assert (await post(authorization=auth, host="unapproved.invalid")).status_code == 421
            response = await post(authorization=auth)
            assert (
                response.status_code == 200
                and response.json()["result"]["serverInfo"]["name"] == "vmcontrol"
            )
            # tools/list & tools/call over authenticated Streamable HTTP + destructiveHint verification.
            listed = await c.post(
                "/mcp",
                headers={**headers, "authorization": auth},
                json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
            )
            assert listed.status_code == 200
            tools = {t["name"]: t for t in listed.json()["result"]["tools"]}
            assert len(tools) == 38
            assert tools["pointer_click"]["annotations"]["destructiveHint"] is True
            assert tools["pointer_move"]["annotations"]["destructiveHint"] is False
            assert tools["server_health"]["annotations"]["readOnlyHint"] is True

            called = await c.post(
                "/mcp",
                headers={**headers, "authorization": auth},
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "server_health", "arguments": {}},
                },
            )
            assert called.status_code == 200
            assert called.json()["result"]["structuredContent"]["mode"] == "live"

            # WebSocket upgrade scope is rejected with close code 1008.
            ws_sent = []

            async def ws_send(msg):
                ws_sent.append(msg)

            await app(
                {"type": "websocket", "scheme": "wss", "headers": [(b"authorization", auth.encode())]},
                None,
                ws_send,
            )
            assert ws_sent == [{"type": "websocket.close", "code": 1008}]

            # Rotating <client>.key immediately revokes the live bearer token without restart.
            (tmp_path / "gateway.key").write_bytes(b"R" * 48)
            assert (await post(authorization=auth)).status_code == 401

            assert (
                await c.post(
                    "http://internal.invalid/mcp", json=msg, headers={**headers, "authorization": auth}
                )
            ).status_code == 401

    try:
        asyncio.run(run())
    finally:
        e.shutdown()


def test_disabled_gateway(tmp_path):
    e = Engine(Settings("gateway", False, tmp_path))
    try:
        with pytest.raises(Fault):
            http_app(e)
    finally:
        e.shutdown()


def test_multiprocess_lease_expiry_takeover_crash_fence_dedup_and_observer(tmp_path):
    from vmcontrol.coord import Authority

    async def run():
        async with client(tmp_path, "proc-a") as a, client(tmp_path, "proc-b") as b:
            # 1. Expired lease takeover: Process A does NOT close its session; Process B acquires after expiry.
            s_a = await writer(a, "demo-win")
            frame_a = await call(a, "screen_capture", **s_a, display_id="display-0")
            auth = Authority(tmp_path / ".vmcontrol-demo")
            with auth.transaction() as con:
                con.execute("UPDATE vm SET expires=0 WHERE id='demo-win'")
            s_b = await writer(b, "demo-win")
            # Process A's delayed click hits coord.sqlite epoch check and is refused with SESSION_MISMATCH.
            await call(
                a,
                "pointer_click",
                **s_a,
                display_id="display-0",
                frame_id=frame_a["frame_id"],
                action_id=uid(),
                x=120,
                y=240,
                coordinate_space="returned_image_pixels",
                expected="SESSION_MISMATCH",
            )

            # 2. Concurrent observer (proc-a) + writer (proc-b) across separate stdio processes.
            obs = await call(a, "session_open", vm_id="demo-win", mode="observe", action_id=uid())
            obs_ref = {"vm_id": "demo-win", "session_id": obs["session_id"]}
            obs_frame = await call(a, "screen_capture", **obs_ref, display_id="display-0")
            await call(
                a,
                "pointer_click",
                **obs_ref,
                display_id="display-0",
                frame_id=obs_frame["frame_id"],
                action_id=uid(),
                x=120,
                y=240,
                coordinate_space="returned_image_pixels",
                expected="POLICY_DENIED",
            )
            await call(a, "session_close", **obs_ref, action_id=uid())
            await call(b, "session_close", **s_b, action_id=uid())

            # 3. Crash-fence: simulated abrupt process death leaving inflight blocks new control leases
            #    until operator pause -> reset --confirmed-released -> resume.
            with auth.transaction() as con:
                con.execute("UPDATE vm SET inflight='pointer_drag' WHERE id='demo-win'")
            await call(
                b,
                "session_open",
                vm_id="demo-win",
                mode="control",
                action_id=uid(),
                expected="OUTCOME_UNKNOWN",
            )
            operator(tmp_path, "pause", "demo-win")
            reset_out = operator(tmp_path, "reset", "demo-win", "--confirmed-released")
            assert reset_out == {"quarantine_cleared": True, "paused": True}
            operator(tmp_path, "resume", "demo-win")
            recovered = await writer(b, "demo-win")
            await call(b, "session_close", **recovered, action_id=uid())

        # 4. Cross-process action_id deduplication for the same client identity across two stdio processes.
        shared_action = uid()
        async with client(tmp_path, "shared-id") as p1, client(tmp_path, "shared-id") as p2:
            s1 = await call(
                p1, "session_open", vm_id="demo-linux", mode="control", action_id=shared_action
            )
            await call(
                p1, "session_close", vm_id="demo-linux", session_id=s1["session_id"], action_id=uid()
            )
            await call(
                p2,
                "session_open",
                vm_id="demo-linux",
                mode="control",
                action_id=shared_action,
                expected="DUPLICATE_ACTION",
            )

    asyncio.run(run())


def test_multiprocess_emergency_stop_during_active_concurrent_drags(tmp_path):
    async def run():
        async with client(tmp_path, "drag-a") as a, client(tmp_path, "drag-b") as b:
            s_a = await writer(a, "demo-win")
            s_b = await writer(b, "demo-linux")
            f_a = await call(a, "screen_capture", **s_a, display_id="display-0")
            f_b = await call(b, "screen_capture", **s_b, display_id="display-0")
            drag_args = {
                "display_id": "display-0",
                "x": 115,
                "y": 265,
                "to_x": 300,
                "to_y": 265,
                "duration_ms": 2200,
                "coordinate_space": "returned_image_pixels",
            }
            t_a = asyncio.create_task(
                call(
                    a,
                    "pointer_drag",
                    **s_a,
                    frame_id=f_a["frame_id"],
                    action_id=uid(),
                    expected="OUTCOME_UNKNOWN",
                    **drag_args,
                )
            )
            t_b = asyncio.create_task(
                call(
                    b,
                    "pointer_drag",
                    **s_b,
                    frame_id=f_b["frame_id"],
                    action_id=uid(),
                    expected="OUTCOME_UNKNOWN",
                    **drag_args,
                )
            )
            await asyncio.sleep(0.25)
            stopped = operator(tmp_path, "stop")
            assert len(stopped["submitted"]) == 2
            await asyncio.gather(t_a, t_b)
            # New actions are denied until explicit human resume (and reset of quarantined VMs).
            await call(
                a, "session_open", vm_id="demo-win", mode="control", action_id=uid(), expected="PAUSED"
            )
            operator(tmp_path, "pause", "demo-win")
            operator(tmp_path, "reset", "demo-win", "--confirmed-released")
            operator(tmp_path, "resume", "demo-win")
            operator(tmp_path, "resume")
            resumed = await writer(a, "demo-win")
            await call(a, "session_close", **resumed, action_id=uid())

    asyncio.run(run())


def test_cli_init_doctor_evidence_unknown_vm_and_stdio_stderr_redaction(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    # init + doctor (--vmx and --client)
    init_res = subprocess.run(
        [sys.executable, "-m", "vmcontrol", "init", "--client", "cli-test"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
        env=env,
    )
    assert json.loads(init_res.stdout)["client"] == "cli-test"
    vmx = tmp_path / "sample.vmx"
    vmx.write_text(
        'uuid.bios = "00 11 22 33 44 55 66 77-88 99 AA BB CC DD EE FF"\n'
        'isolation.tools.copy.disable = "TRUE"\n'
        'isolation.tools.paste.disable = "TRUE"\n'
        'isolation.tools.dnd.disable = "TRUE"\n'
    )
    doc_res = subprocess.run(
        [sys.executable, "-m", "vmcontrol", "doctor", "--vmx", str(vmx), "--client", "cli-test"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
        env=env,
    )
    doc = json.loads(doc_res.stdout)
    assert doc["policy_valid"] is True and doc["isolation_blockers"] == []
    assert "optional_dependencies" in doc and "coordinator" in doc

    # Unknown VM pause/resume rejected cleanly (rc=2, no traceback).
    bad_pause = subprocess.run(
        [sys.executable, "-m", "vmcontrol", "pause", "unknown-vm", "--demo"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
        env=env,
    )
    assert bad_pause.returncode == 2 and "Traceback" not in bad_pause.stderr

    # evidence CLI returns JSON list.
    assert operator(tmp_path, "evidence", "demo-win") == []

    # Real stdio server stdout purity + stderr redaction under synthetic secret typing & error paths.
    secret = "SYNTH_STDERR_SECRET_7733"
    err_log = tmp_path / "stderr.log"

    async def run_redaction():
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vmcontrol", "serve", "--demo", "--client", "stderr-check"],
            env={"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        )
        with err_log.open("w", encoding="utf-8") as err_file:
            async with (
                stdio_client(params, errlog=err_file) as (read, write),
                ClientSession(read, write) as c,
            ):
                await c.initialize()
                s = await writer(c, "demo-win")
                f = await call(c, "screen_capture", **s, display_id="display-0")
                await call(
                    c,
                    "keyboard_type",
                    **s,
                    display_id="display-0",
                    frame_id=f["frame_id"],
                    text=secret,
                    action_id=uid(),
                )
                await call(c, "vm_status", vm_id="not-allowed", expected="VM_NOT_ALLOWED")
                await call(c, "session_close", **s, action_id=uid())

    asyncio.run(run_redaction())
    assert secret not in err_log.read_text(encoding="utf-8")
