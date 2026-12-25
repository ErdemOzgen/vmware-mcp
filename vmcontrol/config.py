"""Private operator-owned configuration. No model-supplied paths or URL discovery."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, TypeAdapter, ValidationError, model_validator

from .errors import Fault
from .schema import FileId, Id, Strict

Port = Annotated[int, Field(ge=1, le=65535)]
Digest = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
SecretRef = Annotated[
    str, Field(min_length=4, max_length=512, pattern=r"^(?:env|keyring|file):[^\x00-\x1f\x7f]+$")
]
OcrLang = Annotated[str, Field(min_length=3, max_length=32, pattern=r"^[a-z]{3}(?:\+[a-z]{3})*$")]

_HOST_RE = re.compile(r"^[a-zA-Z0-9_.:-]+$")
_KEYRING_PART = re.compile(r"^[a-zA-Z0-9_.@/-]{1,128}$")
_MAX_SECRET_BYTES = 4096


def digest(data: bytes):
    return hashlib.sha256(data).hexdigest()


def private_address(host: str) -> str:
    try:
        addr = ipaddress.ip_address(host)
        if any(
            addr in ipaddress.ip_network(n)
            for n in (
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
                "::1/128",
                "fc00::/7",
            )
        ):
            return str(addr)
    except ValueError:
        pass
    raise Fault("HOST_INTERFERENCE_RISK", "Configure a literal private or loopback address.")


def _protect_windows(path: Path, folder: bool):
    import ntsecuritycon as con
    import win32api
    import win32security as sec

    token = sec.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    try:
        owner = sec.GetTokenInformation(token, sec.TokenUser)[0]
    finally:
        win32api.CloseHandle(token)
    dacl = sec.ACL()
    flags = (con.CONTAINER_INHERIT_ACE | con.OBJECT_INHERIT_ACE) if folder else 0
    for sid in (
        owner,
        sec.ConvertStringSidToSid("S-1-5-18"),
        sec.ConvertStringSidToSid("S-1-5-32-544"),
    ):
        dacl.AddAccessAllowedAceEx(sec.ACL_REVISION, flags, con.FILE_ALL_ACCESS, sid)
    sd = sec.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sec.SetFileSecurity(
        str(path),
        sec.DACL_SECURITY_INFORMATION | sec.PROTECTED_DACL_SECURITY_INFORMATION,
        sd,
    )


def private(path: Path, folder=False):
    """Refuse symlinks, shared credentials or inherited access by other accounts."""
    st = path.lstat()
    denied = Fault(
        "POLICY_DENIED", "Use an owner-only private directory (0700) and regular files (0600)."
    )
    if (
        not (stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode))
        or path.is_symlink()
        or path.is_junction()
        or (not folder and st.st_nlink != 1)
    ):
        raise denied
    if os.name != "nt":
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise denied
    else:
        import win32api
        import win32security as sec

        token = sec.OpenProcessToken(win32api.GetCurrentProcess(), 8)
        try:
            owner = sec.GetTokenInformation(token, sec.TokenUser)[0]
        finally:
            win32api.CloseHandle(token)
        sd = sec.GetFileSecurity(
            str(path), sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION
        )
        acl = sd.GetSecurityDescriptorDacl()
        if sd.GetSecurityDescriptorOwner() != owner or not acl:
            raise denied
        allowed = {sec.ConvertSidToStringSid(owner), "S-1-5-18", "S-1-5-32-544"}
        for i in range(acl.GetAceCount()):
            ace = acl.GetAce(i)
            if ace[0][0] != 1 and sec.ConvertSidToStringSid(ace[-1]) not in allowed:
                raise denied
    return path


def directory(path: Path):
    existed = path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt" and not existed:
        _protect_windows(path, True)
    return private(path, True)


def create_file(path: Path, data: bytes):
    with open(path, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        f.write(data)
    if os.name == "nt":
        _protect_windows(path, False)
    private(path)


def _fixed_binary(path_str: str) -> bool:
    p = Path(path_str)
    try:
        return (
            p.is_absolute()
            and not p.is_symlink()
            and p.is_file()
            and (os.name == "nt" or not (p.stat().st_mode & 0o022))
        )
    except OSError:
        return False


def resolve_secret(spec: str) -> str:
    """Resolve an explicit secret reference: env:<VAR>, keyring:<svc>:<acct>, file:<0600-path>, or bare <VAR>."""
    unavailable = Fault("POLICY_DENIED", "Configured secret reference is unavailable.")
    if not isinstance(spec, str) or not spec:
        raise unavailable
    if ":" not in spec:
        TypeAdapter(Id).validate_python(spec)
        value = os.environ.get(spec, "")
        if not value:
            raise unavailable
        return value
    scheme, rest = spec.split(":", 1)
    if scheme == "env":
        try:
            TypeAdapter(Id).validate_python(rest)
        except ValidationError:
            raise unavailable from None
        value = os.environ.get(rest, "")
        if not value:
            raise unavailable
        return value
    if scheme == "file":
        p = Path(rest)
        if not p.is_absolute() or ".." in p.parts:
            raise unavailable
        try:
            private(p)
            with open(
                p, "rb", opener=lambda fp, fl: os.open(fp, fl | getattr(os, "O_NOFOLLOW", 0))
            ) as f:
                if not os.path.samestat(p.lstat(), os.fstat(f.fileno())):
                    raise unavailable
                raw = f.read(_MAX_SECRET_BYTES + 1)
            if len(raw) > _MAX_SECRET_BYTES:
                raise unavailable
            value = raw.strip().decode("utf-8")
        except Fault:
            raise
        except (OSError, UnicodeDecodeError):
            raise unavailable from None
        if not value:
            raise unavailable
        return value
    if scheme == "keyring":
        if ":" not in rest:
            raise unavailable
        service, account = rest.split(":", 1)
        if not (_KEYRING_PART.fullmatch(service) and _KEYRING_PART.fullmatch(account)):
            raise unavailable
        try:
            import keyring

            value = keyring.get_password(service, account)
            if value:
                return value
        except Exception:  # noqa: BLE001, S110 - optional keyring backend fallback
            pass
        if os.name == "nt":
            try:
                import win32cred

                blob = win32cred.CredRead(f"{service}:{account}", win32cred.CRED_TYPE_GENERIC, 0)[
                    "CredentialBlob"
                ]
                value = blob.decode("utf-16-le") if isinstance(blob, bytes) else str(blob)
                if value:
                    return value
            except Exception:  # noqa: BLE001, S110 - optional win32cred fallback
                pass
        elif sys.platform == "darwin" and _fixed_binary("/usr/bin/security"):
            env = {k: os.environ[k] for k in ("HOME",) if k in os.environ}
            try:
                out = subprocess.run(
                    ["/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    check=True,
                    timeout=5,
                    shell=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                ).stdout
                if 0 < len(out) <= _MAX_SECRET_BYTES:
                    value = out.strip().decode("utf-8")
                    if value:
                        return value
            except (OSError, UnicodeDecodeError, subprocess.SubprocessError):
                pass
        elif sys.platform == "linux" and _fixed_binary("/usr/bin/secret-tool"):
            env = {
                k: os.environ[k]
                for k in ("HOME", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
                if k in os.environ
            }
            try:
                out = subprocess.run(
                    ["/usr/bin/secret-tool", "lookup", "service", service, "account", account],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    check=True,
                    timeout=5,
                    shell=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                ).stdout
                if 0 < len(out) <= _MAX_SECRET_BYTES:
                    value = out.strip().decode("utf-8")
                    if value:
                        return value
            except (OSError, UnicodeDecodeError, subprocess.SubprocessError):
                pass
        raise unavailable
    raise unavailable


def root_path(live):
    return Path.home() / (".vmcontrol" if live else ".vmcontrol-demo")


class Endpoint(Strict):
    host: str
    port: Port
    ca: str
    cert: str
    key: str
    fingerprint: Digest
    server_name: str
    session: str
    displays: list[Id] = Field(default_factory=lambda: ["display-0"])

    @model_validator(mode="after")
    def endpoint(self):
        private_address(self.host)
        if (
            not self.displays
            or not self.session
            or not all(Path(v).is_absolute() for v in (self.ca, self.cert, self.key))
        ):
            raise ValueError("Require displays, session and absolute credential paths")
        return self


class Console(Endpoint):
    desktop_name: Annotated[str, Field(min_length=1, max_length=256)]
    verified_build: Annotated[str, Field(min_length=1, max_length=128)]
    password_env: Id | None = None
    password_ref: SecretRef | None = None
    binding_verified: bool = False
    input: bool = False

    @model_validator(mode="after")
    def console_secret(self):
        if not (self.password_env or self.password_ref):
            raise ValueError("Configure password_env or password_ref for console")
        return self


class Rest(Strict):
    url: str
    ca: str
    user: str
    password_env: Id | None = None
    password_ref: SecretRef | None = None

    @model_validator(mode="after")
    def valid_rest(self):
        parsed = urlsplit(self.url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Configure a private HTTPS Workstation/Fusion REST URL")
        private_address(parsed.hostname)
        if (
            not Path(self.ca).is_absolute()
            or not self.user
            or not (self.password_env or self.password_ref)
        ):
            raise ValueError("Require absolute CA path, user and password reference for REST")
        return self


class Target(Strict):
    provider: Literal["workstation", "fusion", "vcenter", "esxi"]
    instance: Id
    uuid: str
    label: str
    vmx: str | None = None
    vmrun: str | None = None
    headless_verified: bool = False
    rest: Rest | None = None
    host: str | None = None
    port: Port = 443
    user_env: Id | None = None
    password_env: Id | None = None
    user_ref: SecretRef | None = None
    password_ref: SecretRef | None = None
    ca: str | None = None
    vm_instance_uuid: str | None = None
    endpoint_uuid: str | None = None
    uuid_order: Literal["direct", "smbios_le"] = "direct"
    reviewed_snapshots: list[FileId] = Field(default_factory=list)
    approved_nics: list[Id] = Field(default_factory=list)
    isos: dict[Id, str] = Field(default_factory=dict)
    helper: Endpoint | None = None
    backend: Literal["helper", "console", "none"] = "none"
    console: Console | None = None
    apps: list[str] = Field(default_factory=list)
    profiles: list[Literal["editor", "system", "ldap_status", "pki_status"]] = Field(
        default_factory=list
    )
    files: list[FileId] = Field(default_factory=list)
    invokes: list[str] = Field(default_factory=list)
    shortcuts: list[str] = Field(
        default_factory=lambda: [
            "ctrl+a",
            "ctrl+left",
            "ctrl+right",
            "ctrl+shift+left",
            "ctrl+shift+right",
        ]
    )
    retain_evidence: bool = False
    share_images: bool = False
    share_text: bool = False
    ocr_binary: str | None = None
    ocr_data: str | None = None
    ocr_lang: OcrLang = "eng"
    max_pixels: int = Field(default=1600000, ge=4096, le=8000000)
    max_bytes: int = Field(default=1800000, ge=4096, le=4000000)
    frame_seconds: int = Field(default=15, ge=1, le=60)
    isolation_verified: bool = False

    @model_validator(mode="after")
    def valid(self):
        u = uuid.UUID(self.uuid)
        if not u.int or str(u) != self.uuid:
            raise ValueError("Use a nonzero canonical VM BIOS UUID")
        if self.provider in ("workstation", "fusion"):
            if not all(p and Path(p).is_absolute() for p in (self.vmx, self.vmrun)):
                raise ValueError("Absolute vmrun and VMX paths required")
        else:
            if not (
                self.host
                and _HOST_RE.fullmatch(self.host)
                and (self.user_env or self.user_ref)
                and (self.password_env or self.password_ref)
            ):
                raise ValueError("Missing or invalid vSphere identity")
            if self.ca is not None and not Path(self.ca).is_absolute():
                raise ValueError("Use an absolute vSphere CA path")
        if (self.backend == "helper" and not self.helper) or (
            self.backend == "console" and not self.console
        ):
            raise ValueError("Missing backend identity")
        for iso_path in self.isos.values():
            if not iso_path or any(ord(c) < 32 or ord(c) == 127 for c in iso_path):
                raise ValueError("Invalid ISO reference")
        return self


class Client(Strict):
    sha256: Digest
    credential_ref: SecretRef | None = None
    grants: dict[Id, Literal["observe", "control"]] = Field(default_factory=dict)


class Gateway(Strict):
    host: str
    port: Port
    origin: str
    authority: str
    cert: str
    key: str

    @model_validator(mode="after")
    def valid_gateway(self):
        private_address(self.host)
        origin = urlsplit(self.origin)
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username is not None
            or origin.password is not None
            or origin.netloc != self.origin[8:]
            or not self.authority
            or any(c.isspace() or ord(c) < 32 for c in self.authority)
            or "*" in self.origin + self.authority
        ):
            raise ValueError("Configure a specific TLS origin and HTTP host authority")
        if not all(Path(v).is_absolute() for v in (self.cert, self.key)):
            raise ValueError("Gateway cert and key must be absolute paths")
        return self


class Policy(Strict):
    clients: dict[Id, Client]
    targets: dict[Id, Target]
    lease_seconds: int = Field(default=90, ge=10, le=300)
    session_seconds: int = Field(default=900, ge=30, le=3600)
    retention_days: int = Field(default=7, ge=1, le=30)
    gateway: Gateway | None = None

    @model_validator(mode="after")
    def no_aliases(self):
        uuids = [t.uuid for t in self.targets.values() if t.uuid]
        if len(set(uuids)) != len(uuids):
            raise ValueError("Duplicate guest or VMX identity")
        vmxes = [os.path.normcase(os.path.normpath(t.vmx)) for t in self.targets.values() if t.vmx]
        if len(set(vmxes)) != len(vmxes):
            raise ValueError("Duplicate guest or VMX identity")
        for c in self.clients.values():
            if c.grants.keys() - self.targets.keys():
                raise ValueError("Unenrolled VM")
        if len({c.sha256 for c in self.clients.values()}) != len(self.clients):
            raise ValueError("Duplicate client credential")
        return self


def load_policy(raw: bytes):
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise Fault("POLICY_DENIED", "Duplicate field or target in operator policy.")
            data[key] = value
        return data

    return Policy.model_validate(json.loads(raw, object_pairs_hook=unique))


def _resolve_home(home: Path) -> Path:
    if home.is_symlink() or home.is_junction():
        raise Fault(
            "POLICY_DENIED", "Use an owner-only private directory (0700) and regular files (0600)."
        )
    parent = home.parent.resolve() if home.parent.exists() else home.parent
    return directory(parent / home.name)


class Settings:
    def __init__(
        self, client: str, live: bool, home: Path | None = None, credential: Path | None = None
    ):
        self.home = _resolve_home(home or root_path(live))
        self.client = TypeAdapter(Id).validate_python(client)
        self.live = live
        self.token = None
        self.credential = None
        self.credential_ref = None
        if not live:
            self.identity = "demo-v1"
            base = {
                "provider": "fake",
                "instance": "offline",
                "backend": "fake",
                "files": ["example.txt"],
                "share_images": True,
                "share_text": True,
                "max_pixels": 1600000,
                "max_bytes": 1800000,
                "frame_seconds": 15,
                "ocr_lang": "eng",
                "shortcuts": Target.model_fields["shortcuts"].get_default(call_default_factory=True),
                "isolation_verified": True,
            }
            self.targets = {
                "demo-win": {
                    **base,
                    "label": "Simulated Windows",
                    "uuid": "demo-win",
                    "apps": ["demo-editor"],
                    "profiles": ["editor", "system", "ldap_status", "pki_status"],
                    "invokes": ["Editor"],
                },
                "demo-linux": {
                    **base,
                    "label": "Simulated Linux",
                    "uuid": "demo-linux",
                    "apps": ["demo-editor"],
                    "profiles": ["editor", "system", "ldap_status", "pki_status"],
                    "invokes": ["Editor"],
                },
                "demo-win-pki": {
                    **base,
                    "label": "Simulated Windows PKI",
                    "uuid": "demo-win-pki",
                    "apps": ["pki-enroll.exe"],
                    "profiles": ["pki_status", "system"],
                    "invokes": ["Status"],
                },
            }
            self.grants = dict.fromkeys(self.targets, "control")
            self.lease_seconds, self.session_seconds, self.retention_days = 90, 900, 7
            self.gateway = None
            return
        self.path = self.home / "policy.json"
        if (
            self.path.resolve().is_relative_to(Path(__file__).resolve().parents[1])
            and (Path(__file__).resolve().parents[1] / "pyproject.toml").exists()
        ):
            raise Fault("POLICY_DENIED", "Keep live policy outside the source checkout.")
        raw = private(self.path).read_bytes()
        policy = load_policy(raw)
        self.identity = digest(raw)
        if client not in policy.clients:
            raise Fault("POLICY_DENIED", "Client is not enrolled.")
        grant = policy.clients[client]
        if credential is None and grant.credential_ref:
            self.credential_ref = grant.credential_ref
            self.token = resolve_secret(self.credential_ref).encode("utf-8")
        else:
            self.credential = credential or self.home / (client + ".key")
            self.token = private(self.credential).read_bytes().strip()
        if len(self.token) < 32 or not secrets.compare_digest(grant.sha256, digest(self.token)):
            raise Fault("POLICY_DENIED", "Client credential mismatch.")
        self.grants = grant.grants
        self.targets = {k: policy.targets[k].model_dump(exclude_none=True) for k in self.grants}
        self.lease_seconds, self.session_seconds = policy.lease_seconds, policy.session_seconds
        self.gateway, self.retention_days = policy.gateway, policy.retention_days

    def current(self):
        if self.live:
            try:
                if digest(private(self.path).read_bytes()) == self.identity:
                    current_token = (
                        resolve_secret(self.credential_ref).encode("utf-8")
                        if self.credential_ref
                        else private(self.credential).read_bytes().strip()
                    )
                    if secrets.compare_digest(current_token, self.token):
                        return
            except (OSError, Fault):
                pass
            raise Fault("SESSION_MISMATCH", "Policy or client credential changed. Restart the server.")

    def target(self, vm):
        if vm not in self.targets:
            raise Fault("VM_NOT_ALLOWED", "Target not granted to this client.")
        return self.targets[vm]


def enroll(home, client):
    home = _resolve_home(home)
    TypeAdapter(Id).validate_python(client)
    path = home / "policy.json"
    if not path.exists():
        create_file(path, b'{"targets":{},"clients":{}}\n')
    p = load_policy(private(path).read_bytes())
    if client in p.clients:
        raise Fault("POLICY_DENIED", "Client already enrolled.")
    token = secrets.token_urlsafe(36).encode()
    create_file(home / (client + ".key"), token)
    p.clients[client] = Client(sha256=digest(token))
    temp = home / (secrets.token_hex(12) + ".tmp")
    create_file(temp, (json.dumps(p.model_dump(exclude_none=True), indent=2) + "\n").encode())
    temp.replace(path)
