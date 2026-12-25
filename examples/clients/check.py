"""Check the example stdio arguments offline through the MCP Python SDK."""

import asyncio
import base64
import json
import secrets
import sys
import tempfile
import tomllib
from pathlib import Path, PurePosixPath, PureWindowsPath

from mcp import Client, StdioServerParameters

CLIENTS = ("claude-code", "claude-desktop", "codex", "cursor")


def example(os_name, name):
    root = Path(__file__).parent / os_name
    if name == "codex":
        cfg = tomllib.loads((root / "codex.toml").read_text())["mcp_servers"]["vmcontrol"]
    else:
        cfg = json.loads((root / f"{name}.json").read_text())["mcpServers"]["vmcontrol"]
    path = (PureWindowsPath if os_name == "windows" else PurePosixPath)(cfg["command"])
    expected_prefix = {"linux": "/home/", "macos": "/Users/", "windows": "C:\\"}[os_name]
    expected_name = "vmcontrol.exe" if os_name == "windows" else "vmcontrol"
    if (
        not path.is_absolute()
        or not cfg["command"].startswith(expected_prefix)
        or path.name != expected_name
        or cfg["args"] != ["serve", "--demo", "--client", name]
    ):
        raise ValueError(
            f"{name} example must use absolute {os_name} executable and demo-only arguments"
        )
    return cfg["args"]


async def call(client, name, **kwargs):
    result = await client.call_tool(name, kwargs)
    data = result.structured_content
    if result.is_error or not data or not data["ok"]:
        raise RuntimeError(f"Unsuccessful simulated {name}")
    if name == "screen_capture":
        png = next(item for item in result.content if item.type == "image")
        if png.mime_type != "image/png" or not base64.b64decode(png.data).startswith(
            b"\x89PNG\r\n\x1a\n"
        ):
            raise ValueError("Invalid MCP PNG")
    return data


async def test_entry(args):
    # Never run a command taken from model-editable examples.
    executable = Path(sys.executable).with_name(
        "vmcontrol.exe" if sys.platform == "win32" else "vmcontrol"
    )
    with tempfile.TemporaryDirectory() as home:
        params = StdioServerParameters(
            command=str(executable), args=args, env={"HOME": home, "USERPROFILE": home}, cwd=home
        )
        async with Client(params, read_timeout_seconds=12) as client:
            tools = {item.name for item in (await client.list_tools()).tools}
            if "server_health" not in tools or "screen_capture" not in tools:
                raise RuntimeError("Discovery failed")
            health = await call(client, "server_health")
            if health["mode"] != "demo" or health["client"] != args[-1]:
                raise RuntimeError("Unexpected environment or identity")
            target = {"vm_id": "demo-win"}
            await call(client, "vm_capabilities", **target)
            session = await call(
                client, "session_open", **target, mode="control", action_id=secrets.token_hex()
            )
            ref = dict(**target, session_id=session["session_id"])
            try:
                view = dict(**ref, display_id="display-0")
                capture = await call(client, "screen_capture", **view, scale=0.5)
                focused = [e for e in capture["elements"] if e["editable"] and e["focused"]]
                if len(focused) != 1 or focused[0].get("name") != "Editor":
                    raise RuntimeError("No unique simulated editor")
                marker = secrets.token_hex(5)
                await call(
                    client,
                    "keyboard_type",
                    **view,
                    text=marker,
                    frame_id=capture["frame_id"],
                    action_id=secrets.token_hex(),
                )
                after = await call(client, "ui_inspect", **view)
                if after["evidence"]["value"] != marker:
                    raise RuntimeError("Simulated text readback failed")
            finally:
                await call(client, "session_close", **ref, action_id=secrets.token_hex())
    print(f"PASS {args[-1]} launch arguments via SDK, simulated guest")


async def main():
    for name in CLIENTS:
        variants = [example(os_name, name) for os_name in ("linux", "macos", "windows")]
        if not variants[0] == variants[1] == variants[2]:
            raise ValueError("Platform arguments differ")
        await test_entry(variants[0])


if __name__ == "__main__":
    asyncio.run(main())
