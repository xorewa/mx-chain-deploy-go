"""Public package-relative paths and checked in-memory runtime resolution.

The assembled manifest is public evidence. Absolute host paths are derived only
after its digest is checked, from the caller's selected assembly directory.
"""
import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re


_ABSOLUTE_FRAGMENT = re.compile(r"(^|[=:,\s])/(?!/)")
_ANCHOR = re.compile(r"^([0-9a-f]{64}:[0-9]+:)(package/.+)$")
_ROOTS = ("package", "pinned", "operator")


def require_public_paths(value):
    """Refuse any absolute path, embedded host path or home marker in JSON data."""
    if isinstance(value, dict):
        for key, item in value.items():
            require_public_paths(key)
            require_public_paths(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            require_public_paths(item)
    elif isinstance(value, str):
        if (str(Path.home()) in value or _ABSOLUTE_FRAGMENT.search(value)
                or Path(value).is_absolute()):
            raise ValueError("public record contains an absolute or home path")


def public_manifest(manifest, assembly):
    """Project the checked operational selections into public relative bytes."""
    root = str(Path(assembly).resolve(strict=True))

    def project(value):
        if isinstance(value, dict):
            return {key: project(item) for key, item in value.items()}
        if isinstance(value, list):
            return [project(item) for item in value]
        if not isinstance(value, str):
            return value
        if value == "/bin/bash":
            return "@system/bash"
        if value == root:
            return "."
        if root + os.sep in value:
            return value.replace(root + os.sep, "")
        return value

    result = project(copy.deepcopy(manifest))
    require_public_paths(result)
    return result


def runtime_manifest(manifest, assembly):
    """Resolve only selected package members after validating public path form."""
    require_public_paths(manifest)
    root = Path(assembly).resolve(strict=True)

    def inside(relative):
        pure = PurePosixPath(relative)
        if (pure.is_absolute() or not pure.parts or ".." in pure.parts
                or pure.parts[0] not in _ROOTS and relative not in (".", "monitor.sh", "monitor.py")):
            raise ValueError("public package path is not selected")
        return str(root if relative == "." else root / relative)

    def resolve(value):
        if isinstance(value, dict):
            return {key: resolve(item) for key, item in value.items()}
        if isinstance(value, list):
            return [resolve(item) for item in value]
        if not isinstance(value, str):
            return value
        if value == "@system/bash":
            return "/bin/bash"
        if value.startswith("@system/"):
            raise ValueError("unselected public system command")
        anchor = _ANCHOR.fullmatch(value)
        if anchor:
            return anchor[1] + inside(anchor[2])
        if (value in (".", "package", "monitor.sh", "monitor.py")
                or any(value.startswith(prefix + "/") for prefix in _ROOTS)):
            return inside(value)
        return value

    return resolve(copy.deepcopy(manifest))


def selected_runtime_manifest(path, raw=None):
    """Read a selected manifest with a pinned resolver; retain legacy fixture shape."""
    path = Path(path).resolve(strict=True)
    public = json.loads(path.read_bytes() if raw is None else raw)
    # Existing exact-hash historical packages have no path projection marker.
    # The new assembler always emits it; the launch and static-stage gates require it.
    if public.get("schema") != "f3-sealed-localnet-manifest-v1" or "public_path_resolver_sha256" not in public:
        return public
    expected = public.get("public_path_resolver_sha256")
    resolver = path.parent / "public_manifest_paths.py"
    if (not isinstance(expected, str) or len(expected) != 64 or resolver.is_symlink()
            or not resolver.is_file() or hashlib.sha256(resolver.read_bytes()).hexdigest() != expected):
        raise ValueError("selected public path resolver differs")
    return runtime_manifest(public, path.parent)


def public_run_result(record, assembly, work, output):
    """Project executed operands to public identities, leaving raw argv in operator plan."""
    roots = ((str(Path(output).resolve()), "run"),
             (str(Path(work).resolve()), "work"),
             (str(Path(assembly).resolve()), "package-assembly"))

    def operand(value):
        if not isinstance(value, str):
            return value
        for root, label in roots:
            if value == root:
                return label
            if value.startswith(root + os.sep):
                suffix = value[len(root) + 1:]
                return suffix if label == "package-assembly" else label + "/" + suffix
        if value == "/bin/bash":
            return "@system/bash"
        if value.startswith("/usr/bin/") or value.startswith("/bin/") or value.startswith("/usr/sbin/"):
            return "@system/" + hashlib.sha256(value.encode()).hexdigest()
        if value.startswith("/"):
            return "@external/" + hashlib.sha256(value.encode()).hexdigest()
        return value

    result = copy.deepcopy(record)
    for step in result.get("results", []):
        argv = step["argv"]
        step["argv"] = ["@code/" + hashlib.sha256(value.encode()).hexdigest()
                        if index > 0 and argv[index - 1] == "-c" else operand(value)
                        for index, value in enumerate(argv)]
        step["cwd"] = operand(step["cwd"])
    require_public_paths(result)
    return result


def public_publisher_record(log):
    """Publish grant identities while keeping private paths and subjects in operator log."""
    issued = {role: {"grant_sha256": hashlib.sha256((json.dumps(entry["grant"], indent=2) + "\n").encode()).hexdigest(),
                     "bytes": entry["bytes"]}
              for role, entry in sorted(log.get("issued", {}).items())}
    result = {"schema": "drwa-publisher-public-v1", "issued": issued,
              "skipped_count": len(log.get("skipped", []))}
    require_public_paths(result)
    return result
