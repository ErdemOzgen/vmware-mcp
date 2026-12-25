"""Two independent MCP servers and two in-memory guest desktops. No host UI."""

import asyncio
import base64
import secrets
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


def uid():
    return secrets.token_hex(12)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def client(home, name):
    return Client(
        StdioServerParameters(
            command=sys.executable,
            args=["-m", "vmcontrol", "serve", "--demo", "--client", name],
            cwd=str(Path(__file__).resolve().parents[1]),
            env={"HOME": str(home), "USERPROFILE": str(home)},
        ),
        read_timeout_seconds=15,
    )


async def call(c, tool, expected=None, **args):
    response = await c.call_tool(tool, args)
    data = response.structured_content
    require(
        isinstance(data, dict) and data.get("environment") == "simulated", "Expected isolated demo mode"
    )
    require(
        (response.is_error and expected and data.get("code") == expected)
        or (not expected and data["ok"]),
        f"{tool} gave {data.get('code')}",
    )
    if data.get("image_returned"):
        png = next(b for b in response.content if b.type == "image")
        require(base64.b64decode(png.data).startswith(b"\x89PNG"), "Missing PNG")
    return data


async def writer(c, vm):
    require(
        (await call(c, "vm_capabilities", vm_id=vm))["capabilities"]["pointer"]["available"],
        "Pointer unavailable",
    )
    session = await call(c, "session_open", vm_id=vm, mode="control", action_id=uid())
    return {"vm_id": vm, "session_id": session["session_id"]}


async def close(c, s):
    await call(c, "session_close", **s, action_id=uid())


async def editor(c, s, word):
    await call(c, "guest_run_profile", **s, action_id=uid(), profile="editor")
    view = dict(**s, display_id="display-0")

    async def perform(tool, frame, **kw):
        require(
            len([e for e in frame["elements"] if e["editable"] and e["focused"]]) == 1,
            "Uncertain editor",
        )
        ack = await call(c, tool, **view, frame_id=frame["frame_id"], action_id=uid(), **kw)
        require(ack["dispatched"] and not ack["verified"], "Expected dispatch acknowledgement only")

    f = await call(c, "screen_capture", **view, scale=0.5)
    await perform("pointer_click", f, x=120, y=129, coordinate_space="returned_image_pixels")
    text = word + " İstanbul ığüşöç € @ \\ / :"
    f = await call(c, "screen_capture", **view)
    await perform("keyboard_type", f, text=text)
    f = await call(c, "screen_wait", **view, frame_id=f["frame_id"], timeout_ms=3000)
    require(f["evidence"]["value"] == text, "Text mismatch")
    await perform("keyboard_chord", f, keys=["ctrl", "a"])
    f = await call(c, "screen_capture", **view)
    require(f["evidence"]["selection"] == text, "Shortcut mismatch")
    # These are deterministic coordinates of the simulated editor's fixed-width glyphs only.
    await perform(
        "pointer_drag",
        f,
        x=114,
        y=246,
        to_x=114 + 14 * len(word),
        to_y=246,
        duration_ms=200,
        coordinate_space="returned_image_pixels",
    )
    after = await call(c, "screen_capture", **view)
    require(after["evidence"] == {"value": text, "selection": word}, "Selection or VM mismatch")
    print(
        "PASS",
        s["vm_id"],
        "simulated editor, click, Unicode readback, shortcut, word drag and guest PNG",
    )
    return after["frame_id"]


async def demo(home):
    async with client(home, "sample-a") as a, client(home, "sample-b") as b:
        for c in (a, b):
            listing = await c.list_tools()
            health = await call(c, "server_health")
            require(
                len(listing.tools) == health["tools"] == 38 and health["mode"] == "demo",
                "Discovery mismatch",
            )
        win = await writer(a, "demo-win")
        try:
            linux = await writer(b, "demo-linux")
            try:
                await call(
                    b,
                    "session_open",
                    vm_id="demo-win",
                    mode="control",
                    action_id=uid(),
                    expected="LEASE_BUSY",
                )
                f, _ = await asyncio.gather(
                    editor(a, win, "alpha" + uid()[:6]), editor(b, linux, "beta" + uid()[:6])
                )
                await call(a, "vm_status", vm_id="other", expected="VM_NOT_ALLOWED")
                await call(
                    a,
                    "snapshot_restore",
                    **win,
                    name="test",
                    action_id=uid(),
                    expected="APPROVAL_REQUIRED",
                )
                await call(
                    a,
                    "snapshot_restore",
                    **win,
                    name="test",
                    action_id=uid(),
                    approved=True,
                    expected="INVALID_ARGUMENT",
                )
            finally:
                await close(b, linux)
        finally:
            await close(a, win)
        new = await writer(b, "demo-win")
        try:
            await call(
                a,
                "pointer_click",
                **win,
                frame_id=f,
                display_id="display-0",
                action_id=uid(),
                x=120,
                y=240,
                coordinate_space="returned_image_pixels",
                expected="SESSION_MISMATCH",
            )
        finally:
            await close(b, new)
        print(
            "PASS real MCP stdio across two processes, exclusive lease, transfer and stale input denial"
        )
        print("SIMULATION ONLY. No VMware or active-host isolation result.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as h:
        asyncio.run(demo(h))
