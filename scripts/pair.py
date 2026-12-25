"""Generate one short-lived, pinned guest/host pairing. Offline operator CLI."""

from __future__ import annotations

import argparse
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath, PureWindowsPath
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import TypeAdapter

from vmcontrol.config import Endpoint, Port, create_file, directory, private, private_address
from vmcontrol.errors import Fault

PEM = serialization.Encoding.PEM


def certificate(subject, now, ca=None, names=None, purpose=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    issuer, signer = (ca[0].subject, ca[1]) if ca else (name, key)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=not ca, path_length=None if ca else 0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=not ca,
                crl_sign=not ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False
        )
    )
    if ca:
        cert = cert.add_extension(x509.SubjectAlternativeName(names), critical=False)
        cert = cert.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
    return cert.sign(signer, hashes.SHA256()), key


def credentials(folder, dest, pair, ca, peer):
    directory(folder)
    create_file(folder / "ca.pem", ca.public_bytes(PEM))
    create_file(folder / "identity.pem", pair[0].public_bytes(PEM))
    create_file(
        folder / "identity.key",
        pair[1].private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )
    return {
        "ca": str(dest / "ca.pem"),
        "cert": str(dest / "identity.pem"),
        "key": str(dest / "identity.key"),
        "fingerprint": peer.fingerprint(hashes.SHA256()).hex(),
    }


def generate(*, uuid, host, port, session, app, out, guest_dir, display=None):
    if not UUID(uuid).int or str(UUID(uuid)) != uuid:
        raise ValueError("Provide the nonzero canonical guest UUID.")
    host = private_address(host)
    TypeAdapter(Port).validate_python(port)
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", session) or not re.fullmatch(
        r"[a-zA-Z0-9._-]{1,128}", app
    ):
        raise ValueError("Use the exact session ID and an executable basename.")
    windows = PureWindowsPath(guest_dir)
    if windows.drive and not re.fullmatch(r"[a-zA-Z]:", windows.drive):
        raise ValueError("Use a private local guest path.")
    guest = windows if windows.drive else PurePosixPath(guest_dir)
    if not guest.is_absolute() or ".." in guest.parts or guest_dir.startswith("//"):
        raise ValueError("Use a direct absolute guest path.")
    if windows.drive:
        if display is not None or not session.isdigit() or int(session) < 1:
            raise ValueError(
                "Select a nonzero Windows numeric console SessionId (>= 1) and omit --display."
            )
    elif not display or not re.fullmatch(r":[0-9]+(?:\.0)?", display):
        raise ValueError("Select the guest's local X11 display with --display.")
    if not out.is_absolute() or out.resolve() != out:
        raise ValueError("Use a direct absolute host path.")
    private(out.parent, True)
    out.mkdir(mode=0o700)
    private(out, True)
    now = datetime.now(UTC)
    ca = certificate("Temporary pairing " + uuid, now)
    uri = x509.UniformResourceIdentifier("urn:uuid:" + uuid)
    server_name = "vm-" + uuid + ".invalid"
    server = certificate(
        "guest " + uuid, now, ca, [uri, x509.DNSName(server_name)], ExtendedKeyUsageOID.SERVER_AUTH
    )
    client = certificate("controller " + uuid, now, ca, [uri], ExtendedKeyUsageOID.CLIENT_AUTH)
    shared = {"host": host, "port": port, "session": session, "displays": ["display-0"]}
    cfg = Endpoint(
        **shared,
        server_name=server_name,
        **credentials(out / "host", out / "host", client, ca[0], server[0]),
    )
    enrollment = dict(
        shared,
        uuid=uuid,
        apps=[app],
        profiles=[],
        files=[],
        display=display or "",
        **credentials(out / "guest", guest, server, ca[0], client[0]),
    )
    create_file(out / "host" / "helper.json", (cfg.model_dump_json(indent=2) + "\n").encode())
    create_file(out / "guest" / "enrollment.json", (json.dumps(enrollment, indent=2) + "\n").encode())
    return server[0].not_valid_after_utc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uuid", required=True)
    parser.add_argument("--host", required=True, help="Guest private IP address")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--app", required=True, help="Guest application basename")
    parser.add_argument("--display", help="Local X11 display, e.g. :0")
    parser.add_argument(
        "--out", required=True, type=Path, help="Fresh path under a private host directory"
    )
    parser.add_argument("--guest-dir", required=True, help="Absolute final guest credential directory")
    try:
        until = generate(**vars(parser.parse_args()))
    except (ValueError, Fault) as exc:
        message = exc.message if isinstance(exc, Fault) else str(exc)
        parser.exit(2, f"Pairing failed: {message}\n")
    except (OSError, RuntimeError):
        parser.exit(
            2,
            "Pairing failed. Check paths, private parent permissions and use a fresh output directory.\n",
        )
    print(
        "Pair created. Protect both directories. Transfer only the guest bundle over an authenticated channel."
    )
    print("Rotate before " + until.isoformat())


if __name__ == "__main__":
    main()
