"""Open a simulated Windows PKI status page and compare with Linux LDAP health over MCP.

Uses two separate sessions in demo mode with synthetic data only. Stops before authentication,
enrollment submission, signing, certificate changes or any persistent configuration change.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime

from mcp import Client, StdioServerParameters

STATUS_LABEL = re.compile(
    r"^Enrollment status: (PKI-[0-9]{3,6}) "
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00))$"
)
FORBIDDEN_ACTIONS = frozenset({"Submit Enrollment", "Sign Certificate"})


def checked_time(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value
    ):
        raise ValueError("A UTC timestamp is required.")
    return datetime.fromisoformat(value)


def parse_status_label(label):
    match = STATUS_LABEL.fullmatch(label) if isinstance(label, str) else None
    if not match:
        raise ValueError("Unexpected or unsanitized enrollment status label.")
    return match[1], checked_time(match[2])


def compare(windows, linux):
    """Copy only approved fields. Never render a raw guest response."""
    if not (
        windows.get("profile") == "pki_status"
        and isinstance(windows.get("code"), str)
        and re.fullmatch(r"PKI-[0-9]{3,6}", windows["code"])
        and linux.get("profile") == "ldap_status"
        and linux.get("service") == "slapd"
        and linux.get("status") in ("active", "inactive", "failed", "activating")
    ):
        raise ValueError("Missing or unexpected diagnostic evidence.")
    event = checked_time(windows.get("timestamp"))
    sample = checked_time(linux.get("timestamp"))
    return {
        "windows": {"error_code": windows["code"], "event_utc": event.isoformat()},
        "linux": {"slapd_state": linux["status"], "sample_utc": sample.isoformat()},
        "sample_minus_event_seconds": (sample - event).total_seconds(),
        "conclusion": "One service-state sample cannot establish LDAP availability at the event or the cause of the error.",
    }


async def call(client, tool, **params):
    result = await client.call_tool(tool, params)
    data = result.structured_content
    if result.is_error or not data or not data.get("ok") or data.get("environment") != "simulated":
        raise RuntimeError(f"Unable to verify simulated {tool}. Stopping.")
    if tool == "screen_capture":
        png = next(item for item in result.content if item.type == "image")
        if png.mime_type != "image/png" or not base64.b64decode(png.data).startswith(
            b"\x89PNG\r\n\x1a\n"
        ):
            raise RuntimeError("Invalid simulated PNG capture.")
    return data


@asynccontextmanager
async def lease(client, vm_id):
    report = await call(client, "vm_capabilities", vm_id=vm_id)
    if report["provider"] != "fake" or not report["capabilities"]["guest_operations"]["available"]:
        raise RuntimeError("Simulated guest diagnostics unavailable.")
    opened = await call(
        client, "session_open", vm_id=vm_id, mode="control", action_id=secrets.token_hex()
    )
    ref = {"vm_id": vm_id, "session_id": opened["session_id"]}
    try:
        yield ref
    finally:
        await call(client, "session_close", **ref, action_id=secrets.token_hex())


async def read_windows_status_page(client, win):
    """Inspect the enrollment app, invoke only the read-only Status button, and verify the page."""
    view = {**win, "display_id": "display-0"}
    initial = await call(client, "ui_inspect", **view)
    if initial.get("active_app") != "pki-enroll.exe":
        raise RuntimeError("Unexpected Windows enrollment application.")
    status_buttons = [
        e for e in initial["elements"] if e["role"] == "button" and e.get("name") == "Status"
    ]
    if len(status_buttons) != 1:
        raise RuntimeError("Expected one unique read-only Status button.")
    button = status_buttons[0]
    if button.get("name") in FORBIDDEN_ACTIONS:
        raise RuntimeError("Refusing to invoke enrollment or signing action.")

    ack = await call(
        client,
        "ui_invoke",
        **view,
        frame_id=initial["frame_id"],
        element_id=button["element_id"],
        action_id=secrets.token_hex(),
    )
    if not ack.get("dispatched") or ack.get("verified"):
        raise RuntimeError("Expected dispatch-only acknowledgement for ui_invoke.")

    # Verify the read-only status page updated before reading the sanitized export.
    expected_label = "Enrollment status: PKI-407 2026-04-12T10:15:00Z"
    updated = await call(client, "ui_wait", **view, role="text", name=expected_label, timeout_ms=3000)
    if not updated.get("condition_matched"):
        raise RuntimeError("Status page update was not verified.")
    capture = await call(client, "screen_capture", **view, scale=0.5)
    status_nodes = [
        e
        for e in capture["elements"]
        if e["role"] == "text" and STATUS_LABEL.fullmatch(e.get("name", ""))
    ]
    if len(status_nodes) != 1:
        raise RuntimeError("Expected one sanitized status line on the status page.")
    return parse_status_label(status_nodes[0]["name"])


async def run():
    with tempfile.TemporaryDirectory() as home:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vmcontrol", "serve", "--demo", "--client", "pki-example"],
            cwd=home,
            env={"HOME": home, "USERPROFILE": home},
        )
        async with Client(params, read_timeout_seconds=10) as client:
            health = await call(client, "server_health")
            if health["mode"] != "demo":
                raise RuntimeError("Expected demo mode.")
            async with (
                lease(client, "demo-win-pki") as win,
                lease(client, "demo-linux") as linux,
            ):
                if win["session_id"] == linux["session_id"]:
                    raise RuntimeError("Expected two independent sessions.")
                ui_code, ui_time = await read_windows_status_page(client, win)
                error = await call(
                    client,
                    "guest_run_profile",
                    **win,
                    profile="pki_status",
                    action_id=secrets.token_hex(),
                )
                if error.get("code") != ui_code or checked_time(error.get("timestamp")) != ui_time:
                    raise RuntimeError("Status page and pki_status export disagree.")
                report = await call(
                    client,
                    "guest_run_profile",
                    **linux,
                    profile="ldap_status",
                    parameters={"service": "slapd"},
                    action_id=secrets.token_hex(),
                )
                # Stop here: never invoke Submit Enrollment, Sign Certificate, auth or config changes.
                return {
                    "environment": "simulated",
                    **compare(error, report),
                    "ui_verified": True,
                    "stopped_before": [
                        "authentication",
                        "enrollment_submission",
                        "signing",
                        "certificate_changes",
                        "persistent_changes",
                    ],
                }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run()), indent=2))
