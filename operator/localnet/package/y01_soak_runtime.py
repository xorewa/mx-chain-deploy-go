#!/usr/bin/env python3
"""Build and verify a separate, offline Y01 runtime profile.

The caller must pin the returned profile digest in the frozen soak manifest.
This module does not change the sealed OP01 or ordinary package.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex


SOAK_CAP_SECONDS = 21279  # Source: Y01 SOAK_CAP.md; owner approval pending.
FILES = ("runtime-seconds", "runtime-scope", "local-overrides.sh", "profile.json")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def selected_manifest(assembly, raw=None, name='manifest.json'):
    assembly = Path(assembly)
    resolver = assembly / 'public_manifest_paths.py'
    if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / 'public_manifest_paths.py'
    spec = importlib.util.spec_from_file_location('y01_selected_public_paths', resolver)
    paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
    return paths.selected_runtime_manifest(assembly / name, raw)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def regular(path):
    return path.is_file() and not path.is_symlink()


def profile_bytes(seconds, runtime_sha):
    return (f"export LOCALNET_RUNTIME_PROFILE=soak\n"
            f"export LOCALNET_MAX_SECONDS={seconds}\n"
            'export LOCALNET_SOAK_PROFILE_FILE="$TESTNETDIR/soak/runtime-seconds"\n'
            f"export LOCALNET_SOAK_PROFILE_SHA256={runtime_sha}\n"
            'export LOCALNET_RUNTIME_SCOPE_FILE="$TESTNETDIR/soak/runtime-scope"\n'
            f"export LOCALNET_RUNTIME_SCOPE_SHA256={digest(b'soak\n')}\n").encode()


def create(root, seconds=SOAK_CAP_SECONDS):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "package root missing or symlink")
    manifest = root / "manifest.json"
    baseline = root / "local-overrides.sh"
    require(regular(manifest) and regular(baseline), "base package seal missing")
    require(type(seconds) is int and seconds == SOAK_CAP_SECONDS,
            "soak lifetime differs from sourced profile")
    require(re.findall(rb"(?m)^export LOCALNET_MAX_SECONDS=([0-9]+)$", baseline.read_bytes()) == [b"600"],
            "ordinary runtime changed")
    soak = root / "soak"
    require(not soak.exists() and not soak.is_symlink(), "soak profile already exists")
    soak.mkdir()
    runtime = f"{seconds}\n".encode()
    overrides = profile_bytes(seconds, digest(runtime))
    profile = {"schema": "y01-soak-runtime-v1", "seconds": seconds,
               "base_manifest_sha256": digest(manifest.read_bytes()),
               "base_overrides_sha256": digest(baseline.read_bytes()),
               "runtime_seconds_sha256": digest(runtime),
               "local_overrides_sha256": digest(overrides)}
    (soak / "runtime-seconds").write_bytes(runtime)
    (soak / "runtime-scope").write_bytes(b"soak\n")
    (soak / "local-overrides.sh").write_bytes(overrides)
    (soak / "profile.json").write_text(json.dumps(profile, sort_keys=True, indent=2) + "\n")
    return digest((soak / "profile.json").read_bytes())


def verify(root, expected_profile_sha256):
    root = Path(root)
    soak = root / "soak"
    require(re.fullmatch(r"[0-9a-f]{64}", expected_profile_sha256 or ""),
            "frozen profile digest missing")
    require(root.is_dir() and not root.is_symlink() and
            soak.is_dir() and not soak.is_symlink(), "soak package missing or symlink")
    require({p.name for p in soak.iterdir()} == set(FILES) and
            all(regular(soak / name) for name in FILES), "soak profile census differs")
    manifest, baseline = root / "manifest.json", root / "local-overrides.sh"
    require(regular(manifest) and regular(baseline), "base package seal missing")
    profile_raw = (soak / "profile.json").read_bytes()
    require(digest(profile_raw) == expected_profile_sha256, "soak profile seal differs")
    profile = json.loads(profile_raw)
    require(type(profile) is dict and set(profile) == {
        "schema", "seconds", "base_manifest_sha256", "base_overrides_sha256",
        "runtime_seconds_sha256", "local_overrides_sha256"} and
        profile["schema"] == "y01-soak-runtime-v1", "soak profile schema differs")
    seconds = profile["seconds"]
    require(type(seconds) is int and seconds == SOAK_CAP_SECONDS,
            "soak lifetime differs from sourced profile")
    require(re.findall(rb"(?m)^export LOCALNET_MAX_SECONDS=([0-9]+)$", baseline.read_bytes()) == [b"600"],
            "ordinary runtime changed")
    runtime = (soak / "runtime-seconds").read_bytes()
    require((soak / "runtime-scope").read_bytes() == b"soak\n", "runtime scope differs")
    overrides = (soak / "local-overrides.sh").read_bytes()
    require(runtime == f"{seconds}\n".encode() and
            overrides == profile_bytes(seconds, digest(runtime)) and
            profile["base_manifest_sha256"] == digest(manifest.read_bytes()) and
            profile["base_overrides_sha256"] == digest(baseline.read_bytes()) and
            profile["runtime_seconds_sha256"] == digest(runtime) and
            profile["local_overrides_sha256"] == digest(overrides),
            "soak profile member differs")
    return profile


# The sealed Deploy assembly keeps its manifest above package/. Prepare the
# selected runtime before seal-package.py inventories package members.
def prepare_package_overrides(package, ordinary_text):
    package = Path(package)
    require(package.is_dir() and not package.is_symlink(), "package missing or symlink")
    require(type(ordinary_text) is str and
            ordinary_text.count("export LOCALNET_MAX_SECONDS=600\n") == 1 and
            "LOCALNET_RUNTIME_PROFILE" not in ordinary_text,
            "ordinary override differs")
    member = package / "soak/runtime-seconds"
    require(not member.exists() and not member.is_symlink() and
            not member.parent.exists(), "soak runtime member already exists")
    member.parent.mkdir()
    member.write_text(f"{SOAK_CAP_SECONDS}\n")
    (member.parent / "runtime-scope").write_bytes(b"soak\n")
    raw = ordinary_text.replace("export LOCALNET_MAX_SECONDS=600\n",
                                f"export LOCALNET_MAX_SECONDS={SOAK_CAP_SECONDS}\n")
    raw += ("export LOCALNET_RUNTIME_PROFILE=soak\n"
            f"export LOCALNET_SOAK_PROFILE_FILE={shlex.quote(str(member))}\n"
            f"export LOCALNET_SOAK_PROFILE_SHA256={digest(member.read_bytes())}\n")
    raw += (f"export LOCALNET_RUNTIME_SCOPE_FILE={shlex.quote(str(member.parent / 'runtime-scope'))}\n"
            f"export LOCALNET_RUNTIME_SCOPE_SHA256={digest(b'soak\n')}\n")
    return raw


def validate_sealed_selection(package, members):
    package = Path(package)
    override = package / "local-overrides.sh"
    member = package / "soak/runtime-seconds"
    scope = package / "soak/runtime-scope"
    require(package.is_dir() and not package.is_symlink() and
            regular(override) and regular(member) and regular(scope) and
            not member.parent.is_symlink(), "soak selection missing or symlink")
    runtime = f"{SOAK_CAP_SECONDS}\n".encode()
    require(member.read_bytes() == runtime and
            scope.read_bytes() == b"soak\n" and
            members.get("soak/runtime-seconds") ==
            {"sha256": digest(runtime), "bytes": len(runtime)} and
            members.get("soak/runtime-scope") ==
            {"sha256": digest(b"soak\n"), "bytes": 5} and
            members.get("local-overrides.sh") ==
            {"sha256": digest(override.read_bytes()), "bytes": override.stat().st_size},
            "soak member seal differs")
    text = override.read_text()
    required = (f"export LOCALNET_MAX_SECONDS={SOAK_CAP_SECONDS}\n",
                "export LOCALNET_RUNTIME_PROFILE=soak\n",
                f"export LOCALNET_SOAK_PROFILE_FILE={shlex.quote(str(member))}\n",
                f"export LOCALNET_SOAK_PROFILE_SHA256={digest(runtime)}\n")
    required += (f"export LOCALNET_RUNTIME_SCOPE_FILE={shlex.quote(str(scope))}\n",
                 f"export LOCALNET_RUNTIME_SCOPE_SHA256={digest(b'soak\n')}\n")
    require(all(text.count(line) == 1 for line in required) and
            len(re.findall(r"(?m)^export LOCALNET_MAX_SECONDS=", text)) == 1 and
            len(re.findall(r"(?m)^export LOCALNET_RUNTIME_PROFILE=", text)) == 1 and
            len(re.findall(r"(?m)^export LOCALNET_SOAK_PROFILE_FILE=", text)) == 1 and
            len(re.findall(r"(?m)^export LOCALNET_SOAK_PROFILE_SHA256=", text)) == 1 and
            len(re.findall(r"(?m)^export LOCALNET_RUNTIME_SCOPE_FILE=", text)) == 1 and
            len(re.findall(r"(?m)^export LOCALNET_RUNTIME_SCOPE_SHA256=", text)) == 1,
            "soak override seal differs")
    return {"seconds": SOAK_CAP_SECONDS, "runtime_seconds_sha256": digest(runtime),
            "local_overrides_sha256": digest(override.read_bytes())}


def verify_sealed_assembly(assembly, expected_manifest_sha256):
    assembly = Path(assembly)
    manifest = assembly / "manifest.json"
    require(re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256 or "") and
            assembly.is_dir() and not assembly.is_symlink() and regular(manifest) and
            digest(manifest.read_bytes()) == expected_manifest_sha256,
            "frozen soak manifest missing or changed")
    record = selected_manifest(assembly)
    package = assembly / "package"
    require(record.get("schema") == "f3-sealed-localnet-manifest-v1" and
            record.get("package_root") == str(package) and
            type(record.get("members")) is dict,
            "frozen soak package differs")
    selection = validate_sealed_selection(package, record["members"])
    require(record.get("y01_soak_runtime") == selection,
            "frozen soak runtime binding differs")
    return selection
