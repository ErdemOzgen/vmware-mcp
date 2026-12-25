"""Opt-in disposable VM checks. See docs/acceptance.md before enabling either test."""

from __future__ import annotations

import asyncio
import base64
import io
import itertools
import os
import secrets
import sys
import time
from contextlib import AsyncExitStack, asynccontextmanager

import pytest
from mcp import Client, StdioServerParameters
from PIL import Image, ImageChops

from vmcontrol.config import Settings, private, root_path
from vmcontrol.schema import Id, Strict

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("VMCONTROL_RUN_DISPOSABLE") != "1",
        reason="Requires explicit operator opt-in and two private disposable enrollments.",
    ),
]

# fmt: off
WORDS = [
    "amber", "apple", "arrow", "basket", "beach", "bronze", "cabin", "camera",
    "carrot", "cedar", "cherry", "cloud", "copper", "coral", "cotton", "crane",
    "cream", "delta", "eagle", "ember", "farmer", "forest", "garden", "glass",
    "globe", "grape", "green", "harbor", "honey", "island", "lake", "lemon",
    "maple", "meadow", "metal", "orange", "paper", "pepper", "piano", "planet",
    "plum", "purple", "rabbit", "river", "rocket", "sand", "silver", "spring",
    "stone", "summer", "tiger", "tomato", "valley", "velvet", "violet", "water",
    "whale", "winter", "yellow", "zebra",
]
# fmt: on


class Guest(Strict):
    vm_id: Id
    uuid: str
    display_id: Id
    role: Id
    name: str


class Lab(Strict):
    windows: Guest
    linux: Guest


def require(condition, reason):
    # Avoid pytest's expression introspection of guest pixels, text and credentials.
    if not condition:
        pytest.fail(reason, pytrace=False)


def action():
    return secrets.token_hex(16)


def context():
    lab = Lab.model_validate_json(private(root_path(True) / "disposable.json").read_bytes())
    policy = Settings("live-test", True)
    guests = lab.windows, lab.linux
    require(lab.windows.vm_id != lab.linux.vm_id, "Expected distinct disposable VMs.")
    require(policy.grants == {g.vm_id: "control" for g in guests}, "Use a dedicated two-target client.")
    require(policy.lease_seconds >= 60 and policy.session_seconds >= 180, "Insufficient session time.")
    env = {}
    for g, apps in zip(
        guests, ({"notepad.exe"}, {"gedit", "mousepad", "kate", "xed", "leafpad", "gnome-text-editor"})
    ):
        cfg = policy.target(g.vm_id)
        require(
            cfg["uuid"] == g.uuid and cfg["backend"] == "helper", "Guest identity or backend mismatch."
        )
        require(
            len(cfg["apps"]) == 1 and cfg["apps"][0].lower() in apps,
            "Permit exactly one supported editor.",
        )
        require("editor" in cfg["profiles"] and "ctrl+a" in cfg["shortcuts"], "Editor scope missing.")
        require(
            cfg["isolation_verified"]
            and cfg["share_text"]
            and cfg["share_images"]
            and cfg.get("ocr_binary"),
            "Requires verified isolation, explicit sharing and local OCR.",
        )
        for source in (cfg, cfg.get("rest", {})):
            for name in ("user_env", "password_env"):
                if source.get(name):
                    key = source[name]
                    require(key in os.environ, "Provision the approved provider secrets first.")
                    env[key] = os.environ[key]
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "vmcontrol", "serve", "--live", "--client", "live-test"],
        env=env,
    )
    return guests, params


async def call(client, tool, *, expected=None, **args):
    response = await client.call_tool(tool, args)
    data = response.structured_content
    require(
        isinstance(data, dict) and data.get("environment") == "live",
        "Live structured response required.",
    )
    if expected:
        require(response.is_error and data.get("code") == expected, f"{tool} should return {expected}.")
    else:
        require(
            not response.is_error and data.get("ok"),
            f"{tool} failed ({data.get('code')}). Stop and inspect.",
        )
    if tool in {"screen_wait", "screen_capture"}:
        images = [item for item in response.content if item.type == "image"]
        require(len(images) == 1 and images[0].mime_type == "image/png", "Expected one guest PNG.")
        with Image.open(
            io.BytesIO(base64.b64decode(images[0].data, validate=True)), formats=["PNG"]
        ) as source:
            require(
                source.size == (data["image_width"], data["image_height"]), "Invalid image dimensions."
            )
            data["pixels"] = source.convert("RGB")
    return data


@asynccontextmanager
async def clients():
    guests, params = context()
    async with AsyncExitStack() as stack:
        pairs = []
        for g, system in zip(guests, ("Windows", "Linux")):
            client = await stack.enter_async_context(Client(params, read_timeout_seconds=25))
            tools = {t.name for t in (await client.list_tools()).tools}
            require(
                {"vm_capabilities", "screen_capture", "session_open", "keyboard_type", "pointer_drag"}
                <= tools,
                "Unexpected tool list.",
            )
            health = await call(client, "server_health")
            require(
                health["mode"] == "live" and health["client"] == "live-test", "Unexpected MCP identity."
            )
            status = await call(client, "vm_capabilities", vm_id=g.vm_id)
            require(
                status["state"] == "running"
                and status["isolation"]
                and status["permissions"] == "control",
                "VM preconditions failed.",
            )
            require(
                status["guest"].get("platform", "").startswith(system)
                and g.display_id in status["displays"],
                "Guest OS or display mismatch.",
            )
            for capability in (
                "pointer",
                "keyboard",
                "unicode",
                "accessibility",
                "screenshots",
                "guest_operations",
            ):
                cap = status["capabilities"][capability]
                require(cap["available"] and cap["evidence"] != "simulated", f"Missing {capability}.")
            pairs.append((g, client))
        yield pairs


@asynccontextmanager
async def writer(g, client):
    data = await call(client, "session_open", vm_id=g.vm_id, mode="control", action_id=action())
    session = {"vm_id": g.vm_id, "session_id": data["session_id"]}
    try:
        require(g.display_id in data["displays"], "Display changed.")
        yield session
    finally:
        await call(client, "session_close", **session, action_id=action())


async def preflight():
    async with clients() as pairs:
        (g, first), (_, second) = pairs
        async with writer(g, first) as old:
            await call(
                second,
                "session_open",
                vm_id=g.vm_id,
                mode="control",
                action_id=action(),
                expected="LEASE_BUSY",
            )
        async with writer(g, second):
            await call(first, "ui_inspect", **old, display_id=g.display_id, expected="SESSION_MISMATCH")


def destination(g, frame):
    editors = [e for e in frame["elements"] if e["editable"] and e["focused"]]
    require(
        len(editors) == 1 and editors[0]["role"] == g.role and editors[0]["name"] == g.name,
        "Expected one matching focused editor.",
    )
    return editors[0]["bounds"]


def changed(before, after, box):
    x, y, w, h = box
    bounds = x, y, x + w, y + h
    mask = ImageChops.difference(before.crop(bounds), after.crop(bounds)).convert("L")
    return sum(mask.histogram()[25:]) / (w * h)


def phrase_boxes(frame, words):
    tokens = frame["ocr"]
    require(
        [item["text"] for item in tokens] == words and all(item["confidence"] >= 85 for item in tokens),
        "OCR cannot verify this unique phrase. Do not retry input.",
    )
    boxes = [item["image_bounds"] for item in tokens]
    width, height = frame["pixels"].size
    require(
        all(
            x > 0 and y >= 0 and w >= 8 and h >= 8 and x + w < width and y + h <= height
            for x, y, w, h in boxes
        ),
        "Cannot target clipped or tiny text.",
    )
    require(
        all(
            a[0] + a[2] < b[0] and abs(a[1] - b[1]) < max(a[3], b[3])
            for a, b in itertools.pairwise(boxes)
        ),
        "Need one line of separate words.",
    )
    return boxes


async def exercise(g, client, session, words, started):
    async def control(tool, **params):
        outcome = await call(client, tool, **session, action_id=action(), **params)
        require(
            outcome.get("dispatched") and not outcome.get("verified"),
            "Unexpected input acknowledgement.",
        )

    async def observe(previous=None, ocr=False):
        tool, kwargs = (
            ("screen_wait", {"frame_id": previous["frame_id"], "timeout_ms": 6000})
            if previous
            else ("screen_capture", {})
        )
        frame = await call(
            client, tool, **session, display_id=g.display_id, crop=crop, ocr=ocr, **kwargs
        )
        require(
            frame["session_id"] == session["session_id"]
            and frame["vm_id"] == g.vm_id
            and frame["display_id"] == g.display_id
            and frame["origin"] == initial["origin"]
            and destination(g, frame) == bounds
            and frame["scale"] == {"x": 1.0, "y": 1.0},
            "Observation changed scope or resolution.",
        )
        return frame

    async def act(tool, frame, **args):
        await control(tool, display_id=g.display_id, frame_id=frame["frame_id"], **args)

    await control("guest_run_profile", profile="editor")
    # Give a new process a bounded startup opportunity. Require independent focus evidence below.
    await asyncio.sleep(1)
    initial = await call(
        client, "ui_wait", **session, display_id=g.display_id, role=g.role, name=g.name, timeout_ms=8000
    )
    bounds = destination(g, initial)
    x, y, w, h = bounds
    crop = {"x": x - initial["origin"][0], "y": y - initial["origin"][1], "width": w, "height": h}
    require(
        w >= 640 and h >= 100 and x >= initial["origin"][0] and y >= initial["origin"][1],
        "Provide one unobstructed editor on a single display.",
    )
    blank = await observe(ocr=True)
    require(not blank["ocr"], "Expected an empty document. Have the operator verify it.")
    await act("pointer_click", blank, coordinate_space="returned_image_pixels", x=w // 2, y=h // 2)
    focused = await observe(ocr=True)
    require(not focused["ocr"], "Unexpected content after click.")
    await act("keyboard_type", focused, text=" ".join(words))
    typed = await observe(focused, ocr=True)
    boxes = phrase_boxes(typed, words)
    await act("keyboard_chord", typed, keys=["ctrl", "a"])
    selected = await observe(typed)
    require(
        all(changed(typed["pixels"], selected["pixels"], b) > 0.25 for b in boxes),
        "Select-all highlight insufficient. Verify manually.",
    )
    await act("keyboard_press", selected, key="right")
    clean = await observe(selected, ocr=True)
    boxes = phrase_boxes(clean, words)
    x, y, w, h = boxes[0]
    await act(
        "pointer_drag",
        clean,
        coordinate_space="returned_image_pixels",
        x=x,
        y=y + h // 2,
        to_x=x + w,
        to_y=y + h // 2,
        duration_ms=500,
    )
    last = await observe(clean)
    observations = 0
    while True:
        require(
            changed(clean["pixels"], last["pixels"], boxes[0]) > 0.25
            and all(changed(clean["pixels"], last["pixels"], b) < 0.08 for b in boxes[1:]),
            "Expected a distinct first-word highlight only. Inspect the guest.",
        )
        observations += 1
        if time.monotonic() - started >= 65:
            break
        await call(client, "session_renew", **session, action_id=action())
        await asyncio.sleep(1)
        last = await observe()
    require(observations >= 2, "Insufficient sustained observations.")
    print(
        f"Guest evidence verified through {observations} observations. Confirm exact selection manually."
    )


async def two_desktops():
    async with clients() as pairs, AsyncExitStack() as leases:
        words = secrets.SystemRandom().sample(WORDS, 10)
        sessions = [await leases.enter_async_context(writer(g, c)) for g, c in pairs]
        print("Start the 60-second manual host check now.", flush=True)
        started = time.monotonic()
        async with asyncio.TaskGroup() as group:
            for i, (g, c) in enumerate(pairs):
                group.create_task(exercise(g, c, sessions[i], words[i * 5 : i * 5 + 5], started))


async def run(coro):
    async with asyncio.timeout(180):
        await coro


def test_preflight_exclusion_and_transfer():
    asyncio.run(run(preflight()))


def test_disposable_two_guest_editors():
    asyncio.run(run(two_desktops()))
