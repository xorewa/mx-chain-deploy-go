#!/usr/bin/env python3
"""Read-only inventory of a freshly sealed synthetic localnet package.

This records construction evidence. It does not admit a P7 operation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tomllib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def review(assembly, expected_node=None):
    root = Path(assembly).resolve(strict=True)
    package = root / "package"
    manifest_file = root / "manifest.json"
    manifest = json.loads(manifest_file.read_text())
    sources = json.loads((root / "sources.json").read_text())
    members = manifest["members"]
    files = sorted((p for p in package.rglob("*") if p.is_file()),
                   key=lambda p: os.fsencode("./" + str(p.relative_to(package))))
    if any(p.is_symlink() for p in package.rglob("*")):
        raise ValueError("package contains symbolic links")
    if {str(p.relative_to(package)) for p in files} != set(members):
        raise ValueError("member inventory differs")
    for path in files:
        name = str(path.relative_to(package))
        if members[name] != {"sha256": digest(path.read_bytes()), "bytes": path.stat().st_size}:
            raise ValueError("member differs: " + name)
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
