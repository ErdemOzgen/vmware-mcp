import base64
import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from vmcontrol.config import Gateway, Policy, Rest, Settings, Target, enroll, load_policy, resolve_secret
from vmcontrol.coord import Authority
from vmcontrol.errors import Fault
from vmcontrol.staging import LIMIT, file_stamp, read_file, write_file


@pytest.mark.skipif(os.name == "nt", reason="samples show Unix operator paths")
@pytest.mark.parametrize("filename", ["lab", "read-only"])
def test_example_policy_and_clones(filename):
    policy = json.loads(
        (Path(__file__).parents[1] / "examples" / "policy" / f"{filename}.json").read_bytes()
    )
    p = Policy.model_validate(policy)
    assert all(
        not t.isolation_verified and not t.share_images and not t.share_text for t in p.targets.values()
    )
    policy["targets"]["clone"] = next(iter(policy["targets"].values()))
    with pytest.raises(ValidationError):
        Policy.model_validate(policy)


def test_live_auth_and_revocation(tmp_path):
    enroll(tmp_path, "test")
    settings = Settings("test", True, tmp_path)
    assert not settings.targets
    settings.current()
    with pytest.raises(Fault):
        Settings("ungranted", True, tmp_path)
    with pytest.raises(Fault):
        enroll(tmp_path, "test")
    (tmp_path / "test.key").write_bytes(b"X" * 48)
    with pytest.raises(Fault):
        settings.current()
    with pytest.raises(Fault):
        Settings("test", True, tmp_path)


def test_binding_no_aliases_or_reassignment(tmp_path):
    auth = Authority(tmp_path)
    first = {"provider": "workstation", "instance": "one", "uuid": "bios-uuid"}
    auth.bind({"opaque": first})
    auth.bind({"opaque": dict(first, label="new", vmx="/moved")})
    for target in [
        {"alias": first},
        {"opaque": dict(first, uuid="new")},
        {"opaque": dict(first, instance="two")},
    ]:
        with pytest.raises(Fault):
            auth.bind(target)


@pytest.mark.skipif(os.name == "nt", reason="Unix mode and symlink checks")
def test_private_permissions(tmp_path):
    enroll(tmp_path, "test")
    path = tmp_path / "policy.json"
    path.chmod(0o644)
    with pytest.raises(Fault):
        Settings("test", True, tmp_path)
    path.chmod(0o600)
    path.rename(tmp_path / "redirected")
    path.symlink_to(tmp_path / "redirected")
    with pytest.raises(Fault):
        Settings("test", True, tmp_path)


def test_file_bounds_and_link_safety(tmp_path):
    root = tmp_path / "stage"
    data = base64.b64encode(b"a" * LIMIT)
    assert write_file(root, "example.txt", data)["bytes"] == LIMIT
    assert read_file(root, "example.txt").encode() == data
    with pytest.raises(Fault):
        write_file(root, "example.txt", base64.b64encode(b"x" * (LIMIT + 1)), True)
    with pytest.raises(Fault):
        write_file(root, "example.txt", b"!", True)
    for name in ("..", "../escape", "a/b", "a:b", "CON", "com1.txt", "..\\escape"):
        with pytest.raises(Fault):
            read_file(root, name)
    stamp = file_stamp(root, "example.txt")
    with pytest.raises(Fault):
        write_file(root, "example.txt", b"YQ==", True, "absent")
    assert write_file(root, "example.txt", b"YQ==", True, stamp)["bytes"] == 1
    if os.name != "nt":
        linked = tmp_path / "link"
        linked.symlink_to(root)
        with pytest.raises(Fault):
            read_file(linked, "example.txt")
        os.link(root / "example.txt", root / "other.txt")
        with pytest.raises(Fault):
            read_file(root, "other.txt")


@pytest.mark.skipif(os.name == "nt", reason="samples show Unix operator paths")
def test_gateway_example_and_strict_validators():
    raw = (Path(__file__).parents[1] / "examples" / "policy" / "gateway.json").read_bytes()
    gw = Gateway.model_validate_json(raw)
    assert gw.host == "192.168.233.5" and gw.port == 7443
    base = gw.model_dump()
    for bad in (
        {"origin": "https://user:pass@client.lab.invalid"},
        {"origin": "http://client.lab.invalid"},
        {"authority": "admin.lab.invalid:7443 bad"},
        {"authority": "*.lab.invalid"},
        {"host": "8.8.8.8"},
        {"cert": "relative.pem"},
    ):
        with pytest.raises((ValidationError, Fault)):
            Gateway.model_validate(base | bad)
    with pytest.raises((ValidationError, Fault)):
        Rest(url="https://user@127.0.0.1:8697", ca="/etc/ca.pem", user="op", password_env="PW")
    with pytest.raises(ValidationError):
        Target(
            provider="esxi",
            instance="lab",
            uuid="00112233-4455-6677-8899-aabbccddeeff",
            label="ESXi",
            host="esxi.invalid",
            user_env="U",
            password_env="P",
            ca="relative.pem",
        )
    with pytest.raises(ValidationError):
        Target(
            provider="workstation",
            instance="lab",
            uuid="00112233-4455-6677-8899-aabbccddeeff",
            label="WS",
            vmx="/tmp/a.vmx",
            vmrun="/usr/bin/vmrun",
            isos={"bad": "/tmp/a\n.iso"},
        )


def test_duplicate_json_keys_normalized_vmx_and_checkout_rejection(tmp_path, monkeypatch):
    with pytest.raises(Fault) as err:
        load_policy(b'{"clients": {}, "targets": {}, "targets": {}}')
    assert err.value.code == "POLICY_DENIED"
    t1 = {
        "provider": "workstation",
        "instance": "a",
        "uuid": "00112233-4455-6677-8899-aabbccddeeff",
        "label": "A",
        "vmx": "/vms/dir/../one.vmx",
        "vmrun": "/usr/bin/vmrun",
    }
    t2 = {**t1, "uuid": "11112233-4455-6677-8899-aabbccddeeff", "vmx": "/vms/one.vmx"}
    with pytest.raises(ValidationError):
        Policy.model_validate({"clients": {}, "targets": {"a": t1, "b": t2}})

    checkout = tmp_path / "repo"
    checkout.mkdir(mode=0o700)
    (checkout / "pyproject.toml").write_text("[project]\nname='x'\n")
    inside = checkout / "sub"
    inside.mkdir(mode=0o700)
    enroll(inside, "cli")
    fake_file = checkout / "vmcontrol" / "config.py"
    fake_file.parent.mkdir(mode=0o700)
    fake_file.touch()
    monkeypatch.setattr("vmcontrol.config.__file__", str(fake_file))
    with pytest.raises(Fault, match="source checkout"):
        Settings("cli", True, inside)


def test_resolve_secret_schemes_and_credential_ref(tmp_path, monkeypatch):
    import subprocess
    import sys
    from types import SimpleNamespace

    monkeypatch.setenv("VM_TEST_SEC", "from-env")
    assert resolve_secret("env:VM_TEST_SEC") == "from-env"
    assert resolve_secret("VM_TEST_SEC") == "from-env"

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("from-file-secret-value-0123456789abcdef\n")
    secret_file.chmod(0o600)
    assert resolve_secret(f"file:{secret_file}") == "from-file-secret-value-0123456789abcdef"
    if os.name != "nt":
        secret_file.chmod(0o644)
        with pytest.raises(Fault):
            resolve_secret(f"file:{secret_file}")
        secret_file.chmod(0o600)
        link = tmp_path / "link.txt"
        link.symlink_to(secret_file)
        with pytest.raises(Fault):
            resolve_secret(f"file:{link}")
    with pytest.raises(Fault):
        resolve_secret("file:relative/path")
    with pytest.raises(Fault):
        resolve_secret(f"file:{tmp_path}/../escape")

    # Keyring module path
    monkeypatch.setitem(
        sys.modules, "keyring", SimpleNamespace(get_password=lambda svc, acct: f"{svc}:{acct}:val")
    )
    assert resolve_secret("keyring:vmcontrol:rest") == "vmcontrol:rest:val"

    # Fallback CLI path (Linux secret-tool / macOS security) with DISPLAY stripped
    monkeypatch.setitem(sys.modules, "keyring", SimpleNamespace(get_password=lambda s, a: None))
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setattr("vmcontrol.config._fixed_binary", lambda p: True)
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout=b"cli-secret\n")

    monkeypatch.setattr("vmcontrol.config.subprocess.run", fake_run)
    for plat, expected_bin in (("linux", "/usr/bin/secret-tool"), ("darwin", "/usr/bin/security")):
        monkeypatch.setattr("vmcontrol.config.sys.platform", plat)
        assert resolve_secret("keyring:svc:acct") == "cli-secret"
        argv, kwargs = seen[-1]
        assert argv[0] == expected_bin and kwargs["shell"] is False and kwargs["timeout"] == 5
        assert "DISPLAY" not in kwargs["env"] and "WAYLAND_DISPLAY" not in kwargs["env"]

    # Client credential_ref live authentication & rotation
    home = tmp_path / "live"
    enroll(home, "svc-client")
    key_file = home / "svc-client.key"
    token_value = key_file.read_text().strip()
    key_file.unlink()
    ref_file = tmp_path / "client-ref.key"
    ref_file.write_text(token_value)
    ref_file.chmod(0o600)
    policy_path = home / "policy.json"
    doc = json.loads(policy_path.read_text())
    doc["clients"]["svc-client"]["credential_ref"] = f"file:{ref_file}"
    policy_path.write_text(json.dumps(doc))
    s = Settings("svc-client", True, home)
    s.current()
    ref_file.write_text("rotated-" + token_value)
    with pytest.raises(Fault) as err:
        s.current()
    assert err.value.code == "SESSION_MISMATCH"


@pytest.mark.skipif(os.name == "nt", reason="Unix symlink ancestor test")
def test_staging_allows_symlinked_ancestor_not_symlink_root(tmp_path):
    real = tmp_path / "real_home"
    real.mkdir(mode=0o700)
    ancestor = tmp_path / "var_link"
    ancestor.symlink_to(real)
    root = ancestor / "staging" / "vm1"
    data = base64.b64encode(b"ok")
    assert write_file(root, "note.txt", data)["bytes"] == 2
    assert read_file(root, "note.txt") == data.decode()
    bad_root = tmp_path / "root_link"
    bad_root.symlink_to(real / "staging" / "vm1")
    with pytest.raises(Fault):
        read_file(bad_root, "note.txt")


def test_client_example_configs_cross_platform():
    from examples.clients.check import CLIENTS, example

    for name in CLIENTS:
        variants = [example(os_name, name) for os_name in ("linux", "macos", "windows")]
        assert variants[0] == variants[1] == variants[2] == ["serve", "--demo", "--client", name]
