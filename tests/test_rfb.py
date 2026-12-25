"""Real client and server TLS over a synthetic socket pair. No network listener."""

import queue
import socket
import ssl
import struct
import threading
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from PIL import Image
from tls_stream import TLSStream

from vmcontrol.channel import exact
from vmcontrol.config import create_file
from vmcontrol.errors import Fault
from vmcontrol.providers.rfb import RFB

GUEST = "dcb48e7b-00d2-48ba-832e-eca001234567"
HOST = "console.example.invalid"
GREETING = b"RFB 003.008\n"
FRAME = struct.pack("!BBHHHHHi", 0, 0, 1, 0, 0, 8, 4, 0) + bytes([1, 2, 3, 0]) * 32


@pytest.fixture()
def pair(tmp_path, monkeypatch):
    def make(name, issuer=None, signing=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        )
        if name == "gateway":
            cert = cert.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(HOST), x509.UniformResourceIdentifier("urn:uuid:" + GUEST)]
                ),
                critical=False,
            )
        cert = cert.sign(signing or key, hashes.SHA256())
        create_file(tmp_path / name, cert.public_bytes(serialization.Encoding.PEM))
        create_file(
            tmp_path / (name + ".key"),
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        return cert, key

    authority, signer = make("ca")
    server, _ = make("gateway", authority, signer)
    make("client", authority, signer)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(tmp_path / "gateway", tmp_path / "gateway.key")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=tmp_path / "ca")
    monkeypatch.setenv("FIXTURE_RFB", "fixture!")
    cfg = {
        "desktop_name": "lab",
        "session": "user",
        "ca": str(tmp_path / "ca"),
        "cert": str(tmp_path / "client"),
        "key": str(tmp_path / "client.key"),
        "host": "127.0.0.1",
        "port": 5959,
        "server_name": HOST,
        "password_env": "FIXTURE_RFB",
        "fingerprint": server.fingerprint(hashes.SHA256()).hex(),
        "verified_build": "fixture.1",
        "binding_verified": True,
    }
    return {
        "instance": "local",
        "uuid": GUEST,
        "apps": ["editor"],
        "console": cfg,
        "isolation_verified": True,
        "frame_seconds": 10,
    }, ctx


class Witness:
    color = (3, 2, 1)
    focus = "editor"
    protected = False

    def health(self):
        return {"session": "user", "desktop": True, "displays": ["display-0"], "generation": "witness"}

    def observe(self, d, check):
        check()
        return Image.new("RGB", (8, 4), self.color), {
            "display_id": d,
            "session": "user",
            "generation": "witness",
            "origin": [0, 0],
            "orientation": 0,
            "modal": False,
            "protected": self.protected,
            "app": "editor",
            "focus": self.focus,
            "elements": [],
            "editable": True,
        }

    def release(self):
        pass


@contextmanager
def peer(pair, monkeypatch, helper=None, auth=b"\x02", frame=FRAME, close_after=False):
    target, ctx = pair
    target["console"]["input"] = helper is not None
    left, right = queue.Queue(), queue.Queue()
    local, other = object(), object()

    def connect(addr, timeout):
        assert addr == ("127.0.0.1", 5959) and timeout == 3
        return nullcontext(local)

    def wrap(ctx, raw, **kw):
        assert raw in (local, other)
        incoming, outgoing = (left, right) if raw is local else (right, left)
        return TLSStream(ctx, incoming, outgoing, **kw)

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    events = []
    errors = []

    def server():
        try:
            with ctx.wrap_socket(other, server_side=True) as sock:
                assert sock.getpeercert()
                sock.sendall(GREETING)
                assert exact(sock, 12) == GREETING
                sock.sendall(bytes([len(auth)]) + auth)
                assert exact(sock, 1) == b"\x02"
                sock.sendall(bytes(range(16)))
                assert exact(sock, 16).hex() == "c3e3e4899d3f61c05d728864ba98e248"
                sock.sendall(bytes(4))
                assert exact(sock, 1) == b"\x01"
                sock.sendall(struct.pack("!HH16xI", 8, 4, 3) + b"lab")
                assert exact(sock, 20) == bytes.fromhex("000000002018000100ff00ff00ff100800000000")
                assert exact(sock, 8) == bytes.fromhex("0200000100000000")
                while True:
                    kind = exact(sock, 1)[0]
                    if kind == 3:
                        assert exact(sock, 9) == struct.pack("!BHHHH", 0, 0, 0, 8, 4)
                        if close_after and events:
                            return
                        sock.sendall(frame)
                    elif kind == 4:
                        events.append(("key", *struct.unpack("!B2xI", exact(sock, 7))))
                    elif kind == 5:
                        events.append(("pointer", *struct.unpack("!BHH", exact(sock, 5))))
                    else:
                        raise AssertionError("Unexpected client message")
        except (ConnectionError, ssl.SSLEOFError):
            return
        except (AssertionError, OSError, queue.Empty, ValueError, struct.error) as exc:
            errors.append(exc)

    thread = threading.Thread(target=server)
    thread.start()
    client = RFB(target, helper)
    client.bind("fixture.1")
    try:
        yield client, events
    finally:
        client.release()
        right.put(None)
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert not errors


def test_observer(pair, monkeypatch):
    with peer(pair, monkeypatch) as (c, events):
        health = c.health()
        assert health["input"] is False
        img, meta = c.observe("display-0")
        assert img.getpixel((4, 2)) == (3, 2, 1)
        assert meta["generation"] == health["generation"]
        with pytest.raises(Fault, match="unpaired"):
            c.act("pointer_click", {}, lambda: None)
    assert events == []


@pytest.mark.parametrize(
    ("tool", "args", "want"),
    [
        ("pointer_move", {}, [("pointer", 0, 2, 1)]),
        (
            "pointer_click",
            {"button": "right", "count": 2},
            [("pointer", 4, 2, 1), ("pointer", 0, 2, 1)] * 2,
        ),
        ("pointer_scroll", {"delta": -1}, [("pointer", 16, 2, 1), ("pointer", 0, 2, 1)]),
        (
            "keyboard_chord",
            {"keys": ["ctrl", "a"]},
            [("key", 1, 65507), ("key", 1, 97), ("key", 0, 97), ("key", 0, 65507)],
        ),
        (
            "keyboard_press",
            {"key": "left", "repeat": 2, "interval_ms": 20},
            [("key", 1, 65361), ("key", 0, 65361)] * 2,
        ),
    ],
)
def test_paired_event(pair, monkeypatch, tool, args, want):
    with peer(pair, monkeypatch, Witness()) as (c, events):
        assert c.health()["input"] is True
        c.observe("display-0")
        result = c.act(tool, {"display_id": "display-0", "x": 2, "y": 1, **args}, lambda: None)
        assert result == {"dispatched": True, "verified": False}
    assert events == want


def test_checked_drag_release_on_cancellation(pair, monkeypatch):
    with peer(pair, monkeypatch, Witness()) as (c, events):
        c.health()
        c.observe("display-0")

        def stop():
            if c.submitted:
                raise Fault("PAUSED", "Operator stopped")

        with pytest.raises(Fault) as err:
            c.act(
                "pointer_drag",
                {"display_id": "display-0", "x": 2, "y": 1, "to_x": 4, "to_y": 2, "duration_ms": 100},
                stop,
            )
        assert err.value.code == "OUTCOME_UNKNOWN"
    assert events == [("pointer", 0, 2, 1), ("pointer", 1, 2, 1), ("pointer", 0, 2, 1)]


def test_lost_reply_no_retry(pair, monkeypatch):
    with peer(pair, monkeypatch, Witness(), close_after=True) as (c, events):
        c.health()
        c.observe("display-0")
        with pytest.raises(Fault) as err:
            c.act("pointer_click", {"display_id": "display-0", "x": 2, "y": 1}, lambda: None)
        assert err.value.code == "OUTCOME_UNKNOWN" and not c.sock
    assert events == [("pointer", 1, 2, 1), ("pointer", 0, 2, 1)]


@pytest.mark.parametrize("reason", ["focus", "pixels", "locked", "bounds"])
def test_witness_mismatch(pair, monkeypatch, reason):
    helper = Witness()
    with peer(pair, monkeypatch, helper) as (c, events):
        c.health()
        c.observe("display-0")
        if reason == "focus":
            helper.focus = "new"
        elif reason == "pixels":
            helper.color = (4, 2, 1)
        elif reason == "locked":
            helper.protected = True
        with pytest.raises(Fault) as err:
            c.act(
                "pointer_click",
                {"display_id": "display-0", "x": 8 if reason == "bounds" else 2, "y": 1},
                lambda: None,
            )
        assert err.value.code in {"GUEST_LOCKED", "STALE_FRAME"}
    assert events == []


@pytest.mark.parametrize("reason", ["wrong-name", "pin", "uuid", "auth"])
def test_identity(pair, monkeypatch, reason):
    target = pair[0]
    if reason == "wrong-name":
        target["console"]["desktop_name"] = "other"
    elif reason == "pin":
        target["console"]["fingerprint"] = "f" * 64
    elif reason == "uuid":
        target["uuid"] = "dcb48e7b-00d2-48ba-832e-eca001234568"
    with peer(pair, monkeypatch, auth=b"\x01\x02" if reason == "auth" else b"\x02") as (c, events):
        with pytest.raises(Fault) as err:
            c.health()
        assert err.value.code in {"HOST_INTERFERENCE_RISK", "SESSION_MISMATCH"}
    assert events == []


@pytest.mark.parametrize(
    "frame",
    [
        bytes([3, 0, 0, 0]),
        FRAME[:4] + struct.pack("!HHHHi", 0, 0, 9, 4, 0),
        FRAME[:4] + struct.pack("!HHHHi", 0, 0, 4, 4, 0) + bytes(64),
    ],
)
def test_bad_stream(pair, monkeypatch, frame):
    with peer(pair, monkeypatch, frame=frame) as (c, events):
        c.health()
        with pytest.raises(Fault):
            c.observe("display-0")
        assert c.sock is None
    assert not events


def test_enrollment(pair):
    c = RFB(pair[0])
    with pytest.raises(Fault):
        c.health()
    with pytest.raises(Fault):
        c.bind("other")
    pair[0]["console"]["host"] = "8.8.8.8"
    with pytest.raises(Fault):
        RFB(pair[0])


def test_drag_endpoint_release(pair, monkeypatch):
    with peer(pair, monkeypatch, Witness()) as (c, events):
        c.health()
        c.observe("display-0")
        c.act(
            "pointer_drag",
            {"display_id": "display-0", "x": 2, "y": 1, "to_x": 4, "to_y": 2, "duration_ms": 50},
            lambda: None,
        )
    assert events[:2] == [("pointer", 0, 2, 1), ("pointer", 1, 2, 1)]
    assert events[-2:] == [("pointer", 1, 4, 2), ("pointer", 0, 4, 2)]


def test_unicode_only_via_matched_helper(pair, monkeypatch):
    helper = Witness()
    actions = []

    def act(tool, args, check):
        check()
        actions.append((tool, args["text"]))
        return {"dispatched": True, "verified": False}

    helper.act = act
    text = "İstanbul ığüşöç € @ \\ / :"
    with peer(pair, monkeypatch, helper) as (c, events):
        c.health()
        c.observe("display-0")
        c.act("keyboard_type", {"display_id": "display-0", "text": text}, lambda: None)
    assert events == [] and actions == [("keyboard_type", text)]


def test_generation_change_invalidates_paired_console(pair, monkeypatch):
    helper = Witness()
    with peer(pair, monkeypatch, helper) as (c, events):
        c.health()
        c.observe("display-0")
        old = helper.health()
        helper.health = lambda: {**old, "generation": "restarted"}
        with pytest.raises(Fault) as err:
            c.health()
        assert err.value.code == "SESSION_MISMATCH"
        assert c.sock is None and not c.last
    assert events == []


def test_overlap_cannot_replace_missing_pixels(pair, monkeypatch):
    # Identical strips occupy half the frame but add up to its full pixel count.
    strip = struct.pack("!HHHHi", 0, 0, 4, 4, 0) + bytes(64)
    with peer(pair, monkeypatch, frame=struct.pack("!BBH", 0, 0, 2) + strip + strip) as (c, events):
        c.health()
        with pytest.raises(Fault) as err:
            c.observe("display-0")
        assert err.value.code == "STALE_FRAME"
    assert events == []


def test_multichunk_frame_bell_ignore_and_auth_list(pair, monkeypatch):
    left_half = struct.pack("!BBHHHHHi", 0, 0, 1, 0, 0, 4, 4, 0) + bytes([1, 2, 3, 0]) * 16
    right_half = struct.pack("!BBHHHHHi", 0, 0, 1, 4, 0, 4, 4, 0) + bytes([1, 2, 3, 0]) * 16
    chunked = b"\x02" + left_half + b"\x02" + right_half
    with peer(pair, monkeypatch, auth=b"\x10\x02", frame=chunked) as (c, events):
        assert c.health()["desktop"]
        img, _ = c.observe("display-0")
        assert img.getpixel((0, 0)) == (3, 2, 1) and img.getpixel((7, 3)) == (3, 2, 1)
    assert events == []


@pytest.mark.parametrize(
    ("tool", "args", "want"),
    [
        ("keyboard_press", {"key": "shift"}, [("key", 1, 0xFFE1), ("key", 0, 0xFFE1)]),
        ("keyboard_press", {"key": "altgr"}, [("key", 1, 0xFE03), ("key", 0, 0xFE03)]),
        ("keyboard_press", {"key": "esc"}, [("key", 1, 0xFF1B), ("key", 0, 0xFF1B)]),
        ("keyboard_press", {"key": "dead_acute"}, [("key", 1, 0xFE51), ("key", 0, 0xFE51)]),
        ("keyboard_press", {"key": "dead_grave"}, [("key", 1, 0xFE50), ("key", 0, 0xFE50)]),
        ("keyboard_press", {"key": "dead_circumflex"}, [("key", 1, 0xFE52), ("key", 0, 0xFE52)]),
        ("keyboard_press", {"key": "dead_tilde"}, [("key", 1, 0xFE53), ("key", 0, 0xFE53)]),
        ("keyboard_press", {"key": "dead_diaeresis"}, [("key", 1, 0xFE57), ("key", 0, 0xFE57)]),
        (
            "keyboard_chord",
            {"keys": ["control", "super", "a"]},
            [
                ("key", 1, 0xFFE3),
                ("key", 1, 0xFFEB),
                ("key", 1, 97),
                ("key", 0, 97),
                ("key", 0, 0xFFEB),
                ("key", 0, 0xFFE3),
            ],
        ),
    ],
)
def test_rfb_aliases_modifiers_and_dead_keys(pair, monkeypatch, tool, args, want):
    with peer(pair, monkeypatch, Witness()) as (c, events):
        c.health()
        c.observe("display-0")
        assert c.act(tool, {"display_id": "display-0", **args}, lambda: None)["dispatched"]
    assert events == want


def test_rfb_caret_and_clock_tolerance_and_socket_kept_on_pre_dispatch_stale(pair, monkeypatch):
    from PIL import ImageDraw

    from vmcontrol.providers.rfb import _same_frame

    base = Image.new("RGB", (640, 480), "white")
    caret = base.copy()
    ImageDraw.Draw(caret).rectangle((100, 120, 102, 150), fill="black")
    assert _same_frame(base, caret)
    clock = base.copy()
    ImageDraw.Draw(clock).rectangle((560, 445, 625, 470), fill="black")
    assert _same_frame(base, clock)
    big = base.copy()
    ImageDraw.Draw(big).rectangle((100, 120, 300, 220), fill="blue")
    assert not _same_frame(base, big)

    helper = Witness()
    with peer(pair, monkeypatch, helper) as (c, events):
        c.health()
        c.observe("display-0")
        with pytest.raises(Fault) as err:
            c.act("pointer_click", {"display_id": "display-0", "x": 99, "y": 1}, lambda: None)
        assert err.value.code == "STALE_FRAME"
        assert c.sock is not None
    assert events == []


def test_rfb_password_ref_and_os_socketpair(pair, tmp_path, monkeypatch):
    secret = tmp_path / "vnc.secret"
    secret.write_text("fixture!\n")
    secret.chmod(0o600)
    target, ctx = pair
    target["console"].pop("password_env")
    target["console"]["password_ref"] = f"file:{secret}"
    a, b = socket.socketpair()
    a.settimeout(3)
    b.settimeout(3)
    errors = []

    def server():
        try:
            with b, ctx.wrap_socket(b, server_side=True) as sock:
                sock.sendall(GREETING)
                assert exact(sock, 12) == GREETING
                sock.sendall(b"\x01\x02")
                assert exact(sock, 1) == b"\x02"
                sock.sendall(bytes(range(16)))
                assert exact(sock, 16).hex() == "c3e3e4899d3f61c05d728864ba98e248"
                sock.sendall(bytes(4))
                assert exact(sock, 1) == b"\x01"
                sock.sendall(struct.pack("!HH16xI", 8, 4, 3) + b"lab")
                assert exact(sock, 20) == bytes.fromhex("000000002018000100ff00ff00ff100800000000")
                assert exact(sock, 8) == bytes.fromhex("0200000100000000")
                assert exact(sock, 10) == struct.pack("!BBHHHH", 3, 0, 0, 0, 8, 4)
                sock.sendall(FRAME)
        except (ConnectionError, OSError, AssertionError, ssl.SSLError) as exc:
            errors.append(exc)

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout: a)
    t = threading.Thread(target=server)
    t.start()
    c = RFB(target)
    c.bind("fixture.1")
    try:
        assert c.health()["desktop"]
        img, _ = c.observe("display-0")
        assert img.size == (8, 4)
    finally:
        c.release()
        t.join(timeout=5)
        assert not t.is_alive() and not errors
