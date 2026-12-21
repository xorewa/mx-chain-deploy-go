#!/usr/bin/env python3
"""Read-only inventory of a freshly sealed synthetic localnet package.

This records construction evidence. It does not admit a P7 operation.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mount_points():
    """Exact mount targets; same-device bind mounts are missed by ismount()."""
    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)

    targets = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split(" - ", 1)[0].split()
        if len(fields) < 5:
            raise ValueError("incomplete runtime mount record")
        targets.add(Path(unescape(fields[4])))
    return targets


def runtime_mount_roots(root, package, manifest, manifest_sha256):
    """Exclude only the operator's verified writable role leaves from live review.

    The owner203 stage checks the *entire* unmounted package before launch.
    During the run, those exact leaves are bind-mounted over empty package
    directories. Every other member and extra file remains visible and checked.
    """
    role_root = package / "node_working_dirs"
    roles = manifest["roles"]
    if (len(roles) != 12 or {role["id"] for role in roles} !=
            {f"validator{i}" for i in range(8)} | {f"observer{i}" for i in range(4)}):
        raise ValueError("twelve role IDs required")
    leaves = set()
    for role in roles:
        argv = role["argv"]
        if argv.count("-working-directory") != 1:
            raise ValueError("role working directory differs")
        working = Path(argv[argv.index("-working-directory") + 1])
        if working != role_root / role["id"]:
            raise ValueError("role working directory differs")
        names = role["writer_leaves"]
        if (not isinstance(names, list) or len(set(names)) != len(names) or
                any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", name) for name in names)):
            raise ValueError("role writer leaves differ")
        leaves.add(working / "db/local-testnet")
        leaves.update(working / name for name in names)
    mounted = mount_points()
    active = leaves & mounted
    if not active:
        return set()
    if active != leaves:
        raise ValueError("partial role runtime mounts")
    work = Path(os.environ.get("HOME", ""))
    command = work / "COMMAND.json"
    if not work.is_absolute() or not command.is_file() or command.is_symlink():
        raise ValueError("runtime work selection absent")
    selected = json.loads(command.read_text())
    if (selected.get("mode") not in ("session", "diagnose") or
            selected.get("manifest") != {"path": str(root / "manifest.json"),
                                         "sha256": manifest_sha256}):
        raise ValueError("runtime command belongs to another manifest")
    stage = root / "owner203-seal-only.json"
    completion = root / "owner203-completion.json"
    if (not stage.is_file() or stage.is_symlink() or
            not completion.is_file() or completion.is_symlink()):
        raise ValueError("full pre-mount package seal absent")
    static = json.loads(stage.read_text())
    completed = json.loads(completion.read_text())
    if (static.get("manifest_sha256") != manifest_sha256 or
            completed.get("manifest_sha256") != manifest_sha256 or
            static.get("native_sha256") != manifest["native_package_identity"]["sha256"] or
            completed.get("native_sha256") != manifest["native_package_identity"]["sha256"] or
            static.get("clock") != manifest["clock"] or
            completed.get("clock") != manifest["clock"] or
            static.get("status") != "SEALED-ONLY-UNADMITTED" or
            completed.get("status") != "WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED" or
            completed.get("sealed_unix") != static.get("sealed_unix") or
            type(completed.get("checked_unix")) not in (int, float) or
            not manifest["clock"]["operator_window"][0] <= completed["checked_unix"] <=
            manifest["clock"]["operator_window"][1]):
        raise ValueError("full pre-mount package seal differs")
    for target in leaves:
        source = work / "view-node_working_dirs" / target.relative_to(role_root)
        if (not source.is_dir() or source.is_symlink() or not target.is_dir() or
                target.is_symlink() or
                (source.stat().st_dev, source.stat().st_ino) !=
                (target.stat().st_dev, target.stat().st_ino)):
            raise ValueError("runtime role mount source differs")
    return {path.relative_to(package) for path in leaves}


def sealed_files(package, members, hidden, runtime_socket):
    if any(any(name == str(path) or name.startswith(str(path) + "/")
               for path in hidden) for name in members):
        raise ValueError("sealed member hidden by runtime mount")
    files = []
    def refuse(error):
        raise error
    for parent, dirs, names in os.walk(package, followlinks=False, onerror=refuse):
        base = Path(parent)
        for name in list(dirs):
            path = base / name
            if path.is_symlink():
                raise ValueError("package contains symbolic links")
            if path.relative_to(package) in hidden:
                dirs.remove(name)
        for name in names:
            path = base / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise ValueError("package contains symbolic links")
            if stat.S_ISSOCK(mode) and path == runtime_socket:
                continue
            if not stat.S_ISREG(mode):
                raise ValueError("non-regular package member")
            files.append(path)
    files.sort(key=lambda path: os.fsencode("./" + str(path.relative_to(package))))
    if {str(path.relative_to(package)) for path in files} != set(members):
        raise ValueError("member inventory differs")
    return files


def verify_member_hashes(files, members, package):
    for path in files:
        name = str(path.relative_to(package))
        if members[name] != {"sha256": digest(path.read_bytes()), "bytes": path.stat().st_size}:
            raise ValueError("member differs: " + name)


def review(assembly, expected_node=None):
    root = Path(assembly).resolve(strict=True)
    package = root / "package"
    manifest_file = root / "manifest.json"
    resolver = root / "public_manifest_paths.py"
    if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / "public_manifest_paths.py"
    spec = importlib.util.spec_from_file_location("p7_selected_public_paths", resolver)
    paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
    manifest = paths.selected_runtime_manifest(manifest_file)
    sources = json.loads((root / "sources.json").read_text())
    members = manifest["members"]
    hidden = runtime_mount_roots(root, package, manifest, digest(manifest_file.read_bytes()))
    files = sealed_files(package, members, hidden, Path(manifest["tmux_socket"]))
    verify_member_hashes(files, members, package)
    native = digest(b"".join(members[str(p.relative_to(package))]["sha256"].encode()
                             + b"  " + os.fsencode("./" + str(p.relative_to(package))) + b"\0"
                             for p in files))
    if native != manifest["native_package_identity"]["sha256"]:
        raise ValueError("native package identity differs")
    if manifest["node"] != sources["node"]:
        raise ValueError("node source differs")
    if expected_node is not None and sources["node"]["commit"] != expected_node:
        raise ValueError("selected node commit differs")
    roles = manifest["roles"]
    expected = {f"validator{i}" for i in range(8)} | {f"observer{i}" for i in range(4)}
    if {r["id"] for r in roles} != expected or len(roles) != 12:
        raise ValueError("twelve role IDs required")
    listeners = []
    for role in roles:
        argv = role["argv"]
        for flag in ("-rest-api-interface", "-port"):
            if argv.count(flag) != 1:
                raise ValueError("missing role listener: " + role["id"])
        api = argv[argv.index("-rest-api-interface") + 1]
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]{4,5}", api):
            raise ValueError("role API is not loopback")
        if role["id"].startswith("observer") and argv[-2:] != ["-operation-mode", "db-lookup-extension"]:
            raise ValueError("observer DB mode differs")
        listeners.append({"role": role["id"], "api": api, "p2p_port": argv[argv.index("-port") + 1]})
    if manifest["proxy"]["loopback"] != "127.0.0.1:7950":
        raise ValueError("proxy listener differs")
    cfg = package / "node/config"
    startup = tomllib.loads((cfg / "drwa-startup-record.json").read_text())
    if startup["Mode"] != "original" or len(startup["Roles"]) != 12:
        raise ValueError("original role database plan differs")
    expected_db = {str(package / "node_working_dirs" / role / "db/local-testnet")
                   for role in expected}
    if {role["OriginalDatabasePath"] for role in startup["Roles"]} != expected_db:
        raise ValueError("original role database paths differ")
    for p2p in (cfg / "p2p.toml", package / "seednode/config/p2p.toml"):
        addr = tomllib.loads(p2p.read_text())["Node"]["Transports"]["TCP"]["ListenAddress"]
        if addr != "/ip4/127.0.0.1/tcp/%d":
            raise ValueError("P2P listener is not loopback")
    proxy_config = tomllib.loads((package / "proxy/config/config.toml").read_text())
    if str(proxy_config["GeneralSettings"]["ServerPort"]) != "7950":
        raise ValueError("proxy port differs")
    if "SEEDNODE_IP=127.0.0.1" not in (package / "local-overrides.sh").read_text():
        raise ValueError("seednode address is not loopback")
    genesis = json.loads((cfg / "nodesSetup.json").read_text())["startTime"]
    if genesis != manifest["clock"]["genesis_start"]:
        raise ValueError("genesis clock differs")
    binary_names = ("node/node", "proxy/proxy", "filegen/filegen", "synthetic-material-tool")
    config_names = ("node/config/genesis.json", "node/config/nodesSetup.json",
                    "node/config/profile.json", "node/config/release.json",
                    "node/config/deployment-identity.bin", "node/config/drwa-startup-record.json")
    return {
        "schema": "p7-round47-static-review-v1",
        "status": "CONSTRUCTION-ONLY; NO P7 EXECUTION ADMISSION",
        "manifest_sha256": digest(manifest_file.read_bytes()),
        "native_package_identity": native,
        "sources": sources,
        "binaries": {name: members[name] for name in binary_names},
        "configs": {name: members[name] for name in config_names},
        "member_count": len(members),
        "genesis_start": genesis,
        "operator_window": manifest["clock"]["operator_window"],
        "role_listeners": listeners,
        "proxy_listener": manifest["proxy"]["loopback"],
        "original_database_mode": "role working_dir/db/local-testnet; observer db-lookup-extension",
        "selected_ceb_present": (cfg / "drwa-ceb-inputs.json").exists(),
    }


if __name__ == "__main__":
    print(json.dumps(review(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None),
                     sort_keys=True, indent=2))
