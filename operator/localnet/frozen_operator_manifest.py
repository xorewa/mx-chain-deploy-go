"""Record and verify the frozen operator files alongside a package manifest."""

import hashlib
import json
import re
from pathlib import Path

MEMBERS = ("README.md", "launch_startup_view.py", "sdk_read_l8.cjs")
DIRECTORY = "operator"


def _member(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or non-regular operator member: " + path.name)
    data = path.read_bytes()
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def _operator_dir(manifest_path):
    directory = Path(manifest_path).parent / DIRECTORY
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("missing or non-regular frozen operator directory")
    return directory


def _commit(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("expected full canonical deploy commit")
    return value


def record_frozen_operator(deploy_commit, source_directory, manifest_path):
    """Compare canonical source files with frozen copies before writing a manifest."""
    commit = _commit(deploy_commit)
    directory = _operator_dir(manifest_path)
    source = Path(source_directory)
    members = {}
    for name in MEMBERS:
        canonical = _member(source / name)
        actual = _member(directory / name)
        if actual != canonical:
            raise ValueError("frozen operator differs from selected source: " + name)
        members[name] = actual
    return {"canonical_deploy_commit": commit, "directory": DIRECTORY, "members": members}


def verify_frozen_operator(manifest_path):
    """Verify the exact package-relative frozen files against the written manifest."""
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("invalid package manifest")
    record = manifest.get("frozen_operator")
    if not isinstance(record, dict) or set(record) != {"canonical_deploy_commit", "directory", "members"}:
        raise ValueError("missing or invalid frozen operator manifest record")
    _commit(record["canonical_deploy_commit"])
    members = record["members"]
    if record["directory"] != DIRECTORY or not isinstance(members, dict) or set(members) != set(MEMBERS):
        raise ValueError("invalid frozen operator member inventory")
    directory = _operator_dir(manifest_path)
    for name in MEMBERS:
        expected = members[name]
        if (not isinstance(expected, dict) or set(expected) != {"sha256", "bytes"}
                or not isinstance(expected["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", expected["sha256"]) is None
                or type(expected["bytes"]) is not int or expected["bytes"] < 0):
            raise ValueError("invalid frozen operator member metadata: " + name)
        if _member(directory / name) != expected:
            raise ValueError("frozen operator member mismatch: " + name)
    return record
