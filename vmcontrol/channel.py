"""One bounded mutually authenticated request per connection. Never retransmit."""

import base64
import io
import json
import secrets
import socket
import ssl
import struct
import time
from pathlib import Path

from PIL import Image

from .config import digest, private, private_address
from .errors import Fault

MAX_WIRE = 24 * 1024 * 1024
MAX_NATIVE = 12_000_000


def exact(sock, size, deadline=None):
    data = bytearray()
    while len(data) < size:
        if deadline is not None:
            wait = min(deadline - time.monotonic(), 8)
            if wait <= 0:
                raise TimeoutError
            sock.settimeout(wait)
        chunk = sock.recv(min(65536, size - len(data)))
        if not chunk:
            raise ConnectionError
        data.extend(chunk)
    return data


def receive(sock, deadline=None):
    deadline = deadline or time.monotonic() + 8
    n = struct.unpack("!I", exact(sock, 4, deadline))[0]
    if n == 0 or n > MAX_WIRE:
        raise ValueError
    message = json.loads(exact(sock, n, deadline))
    if type(message) != dict:
        raise ValueError
    return message


def send(sock, payload):
    raw = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode()
    if len(raw) > MAX_WIRE:
        raise ValueError
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def context(cfg, server=False):
    # Restrict trust to this pairing. Do not honor SSLKEYLOGFILE from the environment.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=cfg["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    private(Path(cfg["key"]))
    ctx.load_cert_chain(cfg["cert"], cfg["key"], password=lambda: b"")
    return ctx


def pin(sock, fingerprint, uuid=None):
    if not secrets.compare_digest(digest(sock.getpeercert(binary_form=True)), fingerprint):
        raise Fault("SESSION_MISMATCH", "TLS peer certificate differs from enrollment.")

    if uuid is not None:
        identities = [v for k, v in sock.getpeercert().get("subjectAltName", ()) if k == "URI"]
        if identities != ["urn:uuid:" + uuid]:
            raise Fault("SESSION_MISMATCH", "TLS peer certificate is bound to another guest.")


def observation_id(meta, size):
    return digest(
        json.dumps(
            [
                size,
                *[
                    meta[k]
                    for k in (
                        "session",
                        "generation",
                        "origin",
                        "display_id",
                        "orientation",
                        "app",
                        "focus",
                        "editable",
                        "protected",
                        "modal",
                        "elements",
                    )
                ],
            ],
            sort_keys=True,
        ).encode()
    )


def scoped_args(args):
    # The helper validates the schema but never needs the MCP session capability.
    return {
        k: secrets.token_hex(16) if k in {"session_id", "frame_id", "action_id", "vm_id"} else v
        for k, v in args.items()
    }


class Helper:
    def __init__(self, target):
        self.target = target
        self.cfg = target["helper"]
        self.last = None
        self.generation = None

    def request(self, method, params, check=lambda: None):
        cfg = self.cfg
        submitted = False
        mutating = method not in ("observe", "health", "file_stamp")
        try:
            ctx = context(cfg)
            addr = private_address(cfg["host"])
            with (
                socket.create_connection((addr, cfg["port"]), timeout=3) as raw,
                ctx.wrap_socket(raw, server_hostname=cfg["server_name"]) as conn,
            ):
                conn.settimeout(8)
                pin(conn, cfg["fingerprint"], self.target["uuid"])
                hello = receive(conn)
                if hello.get("uuid") != self.target["uuid"] or hello.get("session") != cfg["session"]:
                    raise Fault("SESSION_MISMATCH", "Guest UUID or interactive session mismatch.")
                if (method != "health" or self.generation is not None) and hello.get(
                    "generation"
                ) != self.generation:
                    raise Fault("SESSION_MISMATCH", "Guest helper restarted. Open a new session.")
                deadline = time.monotonic() + 12
                check()
                submitted = mutating
                send(conn, {"method": method, "params": params, "generation": hello["generation"]})
                while True:
                    msg = receive(conn, deadline)
                    if msg.get("guard"):
                        check()
                        if time.monotonic() > deadline:
                            raise TimeoutError
                        send(conn, {"proceed": True})
                        continue
                    if "error" in msg:
                        code = msg["error"]
                        errors = {
                            "SESSION_MISMATCH": (
                                "Guest identity changed.",
                                False,
                                "Reopen the session and inspect guest status.",
                            ),
                            "GUEST_LOCKED": (
                                "Protected guest session or unapproved window. Take over manually.",
                                False,
                                "Pause for the guest operator. Do not retry input.",
                            ),
                            "STALE_FRAME": (
                                "Guest focus or display changed. Observe again.",
                                True,
                                "Capture a new frame and check the intended target.",
                            ),
                            "UNSUPPORTED_CAPABILITY": (
                                "Check guest session, accessibility and profile support.",
                                False,
                                "Check vm_capabilities before continuing.",
                            ),
                            "POLICY_DENIED": (
                                "Guest policy rejected this action.",
                                False,
                                "Check policy and enrollment allowlists.",
                            ),
                            "APPROVAL_REQUIRED": (
                                "File exists. Overwrite requires separate approval.",
                                False,
                                "Resubmit with overwrite=true and obtain operator approval.",
                            ),
                        }
                        if code in errors and not msg.get("partial"):
                            submitted = False
                            message, retry, next_step = errors[code]
                            raise Fault(code, message, retry, next_step)
                        raise ConnectionError
                    if method == "health":
                        self.generation = hello["generation"]
                    return msg["result"]
        except Exception as exc:
            if submitted:
                raise Fault(
                    "OUTCOME_UNKNOWN", "Guest operation may have been submitted. No replay."
                ) from None
            if isinstance(exc, Fault):
                raise
            if isinstance(exc, TimeoutError):
                raise Fault("TIMEOUT", "Guest service did not respond.", True) from None
            raise Fault(
                "UNSUPPORTED_CAPABILITY",
                "Check enrolled helper address, mutual TLS and guest availability.",
            ) from None

    def health(self):
        data = self.request("health", {})
        if data["generation"] != self.generation or data["session"] != self.cfg["session"]:
            raise Fault("SESSION_MISMATCH", "Guest session identity mismatch.")
        data["displays"] = [d for d in self.cfg["displays"] if d in data["displays"]]
        # Reveal only IDs also present in the host policy.
        for field in ("profiles", "files", "apps"):
            data[field] = [item for item in self.target.get(field, []) if item in data.get(field, [])]
        return {
            k: data[k]
            for k in (
                "generation",
                "session",
                "displays",
                "desktop",
                "architecture",
                "profiles",
                "files",
                "apps",
                "unicode",
                "accessibility",
                "blocker",
                "platform",
            )
            if k in data
        }

    def observe(self, display_id, check=lambda: None):
        self.last = None
        if display_id not in self.cfg["displays"]:
            raise Fault("SESSION_MISMATCH", "Display not enrolled.")
        data = self.request("observe", {"display_id": display_id}, check)
        meta = data["meta"]
        if (
            meta["display_id"] != display_id
            or meta["session"] != self.cfg["session"]
            or meta["generation"] != self.generation
        ):
            raise Fault("SESSION_MISMATCH", "Capture identity changed.")
        with Image.open(
            io.BytesIO(base64.b64decode(data["png"], validate=True)), formats=["PNG"]
        ) as source:
            if source.width * source.height > MAX_NATIVE:
                raise Fault("POLICY_DENIED", "Guest desktop exceeds native capture limit.")
            img = source.convert("RGB")
        self.last = observation_id(meta, img.size)
        return img, meta

    def act(self, tool, args, check):
        if not self.last:
            raise Fault("STALE_FRAME", "A fresh observation is required.")
        baseline, self.last = self.last, None
        return self.request(
            "act", {"tool": tool, "args": scoped_args(args), "baseline": baseline}, check
        )

    def file_stamp(self, file_id, check):
        return self.request("file_stamp", {"file_id": file_id}, check)["stamp"]

    def task(self, tool, args, check):
        return self.request("task", {"tool": tool, "args": scoped_args(args)}, check)

    def release(self):
        # Every guest action is scoped to one RPC and releases in its own finally.
        self.last = None
