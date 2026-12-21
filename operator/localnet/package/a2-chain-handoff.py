#!/usr/bin/env python3
"""Offline A2 stopped-copy and later-S preflight; never stops or starts a node."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tomllib


HEX64 = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
UNITS = ("headers", "header_nonce_index", "execution_results", "retention",
         "meta_headers", "proofs", "user_accounts")
STABLE = ("node/config/genesis.json", "node/config/nodesSetup.json", "node/config/profile.json",
          "node/config/deployment-identity.bin", "node/config/drwa.toml")
ROLES = {f"validator{i}" for i in range(8)} | {f"observer{i}" for i in range(4)}


def need(ok, why):
    if not ok:
        raise ValueError("A2 handoff refused: " + why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(path, expected=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "missing or linked file")
    raw = path.read_bytes()
    actual = digest(raw)
    if expected is not None:
        need(type(expected) is str and HEX64.fullmatch(expected) and actual == expected,
             "file SHA-256 differs")
    return raw, actual


def json_file(path, expected=None):
    raw, actual = pinned(path, expected)
    if Path(path).name == "manifest.json":
        resolver = Path(path).parent / "public_manifest_paths.py"
        if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / "public_manifest_paths.py"
        spec = importlib.util.spec_from_file_location("a2_handoff_public_paths", resolver)
        paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
        return paths.selected_runtime_manifest(path, raw), actual
    return json.loads(raw), actual


def under(root, name):
    need(type(name) is str and name and not Path(name).is_absolute() and
         ".." not in Path(name).parts, "relative member escapes root")
    path = root / name
    need(path.resolve(strict=False).is_relative_to(root.resolve()), "member escapes root")
    return path


def inventory(root):
    root = Path(root)
    need(root.is_dir() and not root.is_symlink(), "database directory absent or linked")
    files = {}
    for parent, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            path = Path(parent) / name
            need(path.is_dir() and not path.is_symlink(), "database contains linked directory")
        for name in names:
            path = Path(parent) / name
            mode = path.lstat().st_mode
            need(stat.S_ISREG(mode) and not path.is_symlink(), "database contains nonregular file")
            raw, sha = pinned(path)
            files[str(path.relative_to(root))] = {"sha256": sha, "bytes": len(raw)}
    need(bool(files), "empty database copy")
    return dict(sorted(files.items()))


def units_present(root, units):
    need(type(units) is dict and set(units) == set(UNITS), "cold reader unit set incomplete")
    for unit in UNITS:
        epochs = units[unit]
        need(type(epochs) is dict and epochs, "unit epoch map absent: " + unit)
        for epoch, relative in epochs.items():
            need(type(epoch) is str and epoch.isdecimal(), "unit epoch malformed")
            path = under(root, relative)
            need(path.is_dir() and not path.is_symlink(), "unit directory absent: " + unit)
            current, _ = pinned(path / "CURRENT")
            name = current.decode("ascii", errors="strict").strip()
            need(re.fullmatch(r"MANIFEST-[0-9]+", name) is not None and
                 (path / name).is_file() and not (path / name).is_symlink(),
                 "unit manifest pruned or partial: " + unit)


def copy_tree(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve(strict=False)
    need(source != destination and not source.is_relative_to(destination) and
         not destination.is_relative_to(source) and not destination.exists(),
         "copy must be new and separate from source")
    before = inventory(source)
    destination.mkdir(mode=0o700, parents=True)
    for relative, item in before.items():
        src, dst = under(source, relative), under(destination, relative)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with src.open("rb") as inp, dst.open("xb") as out:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
        need(pinned(dst)[1] == item["sha256"], "copied database member differs")
    need(before == inventory(source) == inventory(destination),
         "source changed during copy or copy differs")
    return before


def stopped_pids(stopped):
    pids = stopped.get("pids")
    roles = stopped.get("roles")
    need(type(roles) is dict and set(roles) == ROLES and
         type(pids) is list and len(pids) == 12 and
         all(type(pid) is int for pid in pids) and
         all(type(pid) is int for pid in roles.values()) and
         set(roles.values()) == set(pids) and
         len(set(pids)) == len(pids) and
         all(type(pid) is int and pid > 0 and not Path("/proc", str(pid)).exists()
             for pid in pids), "twelve-role stopped-process receipt absent or process still present")


def copy_stopped(source, destination, stopped, units, manifest, manifest_sha):
    source, destination = Path(source).resolve(), Path(destination).resolve(strict=False)
    verify_sealed_package(manifest)
    selected_roles = role_paths(manifest)
    need(stopped.get("schema") == "a2-stopped-chain-v1" and
         stopped.get("status") == "STOPPED" and
         stopped.get("source_db") == str(source) and
         stopped.get("source_manifest_sha256") == manifest_sha and
         stopped.get("node_commit") == manifest.get("node", {}).get("commit") and
         source in {path.resolve() for role, path in selected_roles.items()
                    if role.startswith("observer")} and
         all(HEX64.fullmatch(stopped.get(k) or "") for k in
             ("genesis_meta_hash", "b_reg_hash", "last_final_hash", "source_manifest_sha256")) and
         type(stopped.get("last_final_nonce")) is int and stopped["last_final_nonce"] > 0,
         "stopped-chain receipt absent")
    stopped_pids(stopped)
    for path in selected_roles.values():
        inventory(path)
    units_present(source, units)
    before = copy_tree(source, destination)
    units_present(destination, units)
    return {"schema": "a2-stopped-db-copy-v1", "status": "BYTE_IDENTICAL_STOPPED_COPY",
            "source_db": str(source), "copy_root": str(destination),
            "source_manifest_sha256": stopped["source_manifest_sha256"],
            "node_commit": stopped["node_commit"],
            "genesis_meta_hash": stopped["genesis_meta_hash"],
            "b_reg_hash": stopped["b_reg_hash"],
            "last_final_hash": stopped["last_final_hash"],
            "last_final_nonce": stopped["last_final_nonce"],
            "files": before, "units": units,
            "inventory_sha256": digest((json.dumps(before, sort_keys=True) + "\n").encode())}


def role_paths(manifest):
    package = Path(manifest.get("package_root", ""))
    roles = manifest.get("roles")
    need(type(roles) is list and len(roles) == 12 and
         {role.get("id") for role in roles if type(role) is dict} == ROLES,
         "twelve selected role identities absent")
    startup_name = "node/config/drwa-startup-record.json"
    sealed_member(manifest, startup_name)
    startup = tomllib.loads((package / startup_name).read_text())
    need(startup.get("Mode") == "original" and type(startup.get("Roles")) is list and
         len(startup["Roles"]) == 12, "original startup database plan absent")
    paths = {}
    startup_paths = {(r.get("WorkingDirectory"), r.get("OriginalDatabasePath"))
                     for r in startup["Roles"]}
    for row in roles:
        role = row["id"]
        working = package / "node_working_dirs" / role
        database = working / "db/local-testnet"
        argv = row.get("argv", [])
        need(type(argv) is list and argv.count("-working-directory") == 1 and
             argv.index("-working-directory") + 1 < len(argv) and
             argv[argv.index("-working-directory") + 1] == str(working) and
             (str(working), str(database)) in startup_paths,
             "role startup path differs: " + role)
        paths[role] = database
    need(len(startup_paths) == 12, "startup role database paths incomplete")
    return paths


def copy_candidate_roles(old_manifest, new_manifest, index, stopped, old_manifest_sha, new_manifest_sha):
    old_node = old_manifest.get("node", {}).get("commit")
    new_node = new_manifest.get("node", {}).get("commit")
    need(old_manifest.get("schema") == new_manifest.get("schema") ==
         "f3-sealed-localnet-manifest-v1" and
         old_manifest.get("native_package_identity", {}).get("sha256") ==
         index.get("native_package_identity_sha256") and
         COMMIT.fullmatch(old_node or "") and COMMIT.fullmatch(new_node or "") and
         old_node != new_node and index.get("node_commit") == old_node and
         stopped.get("schema") == "a2-candidate-switch-stop-v1" and
         stopped.get("status") == "STOPPED" and stopped.get("node_commit") == old_node and
         stopped.get("source_manifest_sha256") == old_manifest_sha == index.get("op01_manifest_sha256") and
         stopped.get("target_manifest_sha256") == new_manifest_sha and
         stopped.get("genesis_meta_hash") == index.get("genesis_readback", {}).get("genesis_meta_hash") and
         stopped.get("b_reg_hash") == index.get("b_reg", {}).get("hash") and
         old_manifest.get("clock", {}).get("genesis_start") ==
         new_manifest.get("clock", {}).get("genesis_start") == index.get("genesis_start"),
         "candidate switch source, genesis or B_reg differs")
    stopped_pids(stopped)
    for name in STABLE:
        need(sealed_member(old_manifest, name) == sealed_member(new_manifest, name),
             "genesis-defining package member differs: " + name)
    verify_sealed_package(old_manifest)
    verify_sealed_package(new_manifest)
    old_roles, new_roles = role_paths(old_manifest), role_paths(new_manifest)
    need(Path(old_manifest["package_root"]).resolve() != Path(new_manifest["package_root"]).resolve(),
         "new candidate must use separate package root")
    for role in sorted(old_roles):
        need(not new_roles[role].exists(), "new candidate role database already exists: " + role)
        inventory(old_roles[role])
    copies = {}
    for role in sorted(old_roles):
        source, destination = old_roles[role], new_roles[role]
        files = copy_tree(source, destination)
        copies[role] = {"source_db": str(source.resolve()), "destination_db": str(destination.resolve()),
                        "files": files, "inventory_sha256": digest(
                            (json.dumps(files, sort_keys=True) + "\n").encode())}
    return {"schema": "a2-candidate-role-copy-v1", "status": "ALL_ROLES_BYTE_IDENTICAL_PRESTART",
            "old_node_commit": old_node, "new_node_commit": new_node,
            "old_manifest_sha256": old_manifest_sha, "new_manifest_sha256": new_manifest_sha,
            "genesis_meta_hash": stopped["genesis_meta_hash"],
            "b_reg_hash": stopped["b_reg_hash"], "roles": copies}


def sealed_member(manifest, name):
    package = Path(manifest.get("package_root", ""))
    member = manifest.get("members", {}).get(name, {})
    path = under(package, name)
    raw, sha = pinned(path, member.get("sha256"))
    need(member.get("bytes") == len(raw), "sealed member length differs")
    return sha


def verify_sealed_package(manifest):
    package = Path(manifest.get("package_root", ""))
    members = manifest.get("members")
    need(type(members) is dict and bool(members) and
         manifest.get("member_count") == len(members), "sealed member roster incomplete")
    rows = []
    for name in sorted(members, key=lambda n: os.fsencode("./" + n)):
        member = members[name]
        need(type(member) is dict and set(member) == {"sha256", "bytes"} and
             type(member["bytes"]) is int and member["bytes"] >= 0 and
             type(member["sha256"]) is str and HEX64.fullmatch(member["sha256"]),
             "sealed member record incomplete")
        raw, sha = pinned(under(package, name), member["sha256"])
        need(len(raw) == member["bytes"], "sealed member length differs")
        rows.append(sha.encode() + b"  " + os.fsencode("./" + name) + b"\0")
    need(digest(b"".join(rows)) == manifest.get("native_package_identity", {}).get("sha256"),
         "sealed native package identity differs")


def candidate_guard(old_manifest, new_manifest, index, copy_record):
    for name in STABLE:
        need(sealed_member(old_manifest, name) == sealed_member(new_manifest, name),
             "genesis-defining package member differs: " + name)
    verify_sealed_package(old_manifest)
    verify_sealed_package(new_manifest)
    need(old_manifest.get("schema") == new_manifest.get("schema") ==
         "f3-sealed-localnet-manifest-v1", "candidate manifest schema differs")
    old_node = old_manifest.get("node", {}).get("commit")
    new_node = new_manifest.get("node", {}).get("commit")
    need(COMMIT.fullmatch(old_node or "") and COMMIT.fullmatch(new_node or "") and
         old_node != new_node and old_node == index.get("node_commit") and
         new_node == copy_record.get("node_commit"),
         "old/new Node source identity differs")
    need(old_manifest.get("clock", {}).get("genesis_start") ==
         new_manifest.get("clock", {}).get("genesis_start") == index.get("genesis_start") and
         old_manifest.get("native_package_identity", {}).get("sha256") ==
         index.get("native_package_identity_sha256") and
         copy_record.get("genesis_meta_hash") ==
         index.get("genesis_readback", {}).get("genesis_meta_hash") and
         copy_record.get("b_reg_hash") == index.get("b_reg", {}).get("hash"),
         "same genesis, package identity or B_reg unavailable")
    return old_node, new_node


def verify_copy_record(copy_record):
    need(copy_record.get("schema") == "a2-stopped-db-copy-v1" and
         copy_record.get("status") == "BYTE_IDENTICAL_STOPPED_COPY" and
         type(copy_record.get("files")) is dict and bool(copy_record["files"]) and
         type(copy_record.get("units")) is dict, "stopped copy record absent")
    source, copied = Path(copy_record.get("source_db", "")), Path(copy_record.get("copy_root", ""))
    need(source.is_absolute() and copied.is_absolute() and source != copied and
         inventory(source) == inventory(copied) == copy_record["files"] and
         digest((json.dumps(copy_record["files"], sort_keys=True) + "\n").encode()) ==
         copy_record.get("inventory_sha256"), "stopped copy changed after inventory")
    units_present(copied, copy_record["units"])


def select_later_s(old_manifest, new_manifest, index, role_record, copy_record, packet, raw_root):
    old_node, new_node = candidate_guard(old_manifest, new_manifest, index, copy_record)
    verify_copy_record(copy_record)
    breg = index["b_reg"]
    observer = "observer" + str(breg["shard"])
    old_roles, new_roles = role_paths(old_manifest), role_paths(new_manifest)
    recorded = role_record.get("roles")
    need(type(recorded) is dict and set(recorded) == ROLES,
         "new-candidate role copy roster incomplete")
    for role in sorted(ROLES):
        row = recorded[role]
        need(type(row) is dict and row.get("source_db") == str(old_roles[role].resolve()) and
             row.get("destination_db") == str(new_roles[role].resolve()) and
             type(row.get("files")) is dict and bool(row["files"]) and
             row.get("inventory_sha256") ==
             digest((json.dumps(row["files"], sort_keys=True) + "\n").encode()) and
             inventory(old_roles[role]) == row["files"],
             "new-candidate role copy row differs: " + role)
    need(role_record.get("schema") == "a2-candidate-role-copy-v1" and
         role_record.get("status") == "ALL_ROLES_BYTE_IDENTICAL_PRESTART" and
         role_record.get("old_node_commit") == old_node and
         role_record.get("new_node_commit") == new_node and
         role_record.get("genesis_meta_hash") == copy_record["genesis_meta_hash"] and
         role_record.get("b_reg_hash") == breg["hash"] and
         role_record.get("old_manifest_sha256") == index.get("op01_manifest_sha256") and
         role_record.get("new_manifest_sha256") == copy_record.get("source_manifest_sha256") and
         recorded[observer]["destination_db"] ==
         copy_record.get("source_db"),
         "new-candidate role copy or selected shard DB differs")
    need(packet.get("schema") == "a2-finalized-shard-headers-v1" and
         packet.get("chain_id") == index.get("chain_id") and
         packet.get("genesis_meta_hash") == copy_record["genesis_meta_hash"] and
         packet.get("shard") == breg["shard"] and
         type(packet.get("headers")) is list and len(packet["headers"]) >= 2,
         "same-chain finalized header packet absent")
    previous = None
    for header in packet["headers"]:
        need(type(header) is dict and all(HEX64.fullmatch(header.get(k, "")) for k in
             ("hash", "parent_hash", "root_hash", "raw_sha256")) and
             type(header.get("nonce")) is int and type(header.get("round")) is int and
             header.get("canonical") is True and header.get("finalized") is True and
             header.get("chain_id") == index["chain_id"] and header.get("shard") == breg["shard"],
             "foreign, stale or partial finalized header")
        pinned(under(Path(raw_root), header.get("raw_member")), header["raw_sha256"])
        if previous is None:
            need(header["hash"] == breg["hash"] and header["nonce"] == breg["nonce"] and
                 header["root_hash"] == breg["root_hash"], "B_reg anchor differs")
        else:
            need(header["parent_hash"] == previous["hash"] and
                 header["nonce"] == previous["nonce"] + 1 and
                 header["round"] > previous["round"], "partial or pruned S ancestry")
        previous = header
    need(previous["hash"] == copy_record["last_final_hash"] and
         previous["nonce"] == copy_record["last_final_nonce"] and
         previous["nonce"] > breg["nonce"], "later S is stale or not stopped final head")
    return {"schema": "a2-same-chain-switch-preflight-v1",
            "status": "OFFLINE_PREPARED; LIVE RESTART NOT AUTHORIZED",
            "old_node_commit": old_node, "new_node_commit": new_node,
            "op01_manifest_sha256": index["op01_manifest_sha256"],
            "role_copy_status": role_record["status"],
            "copy_inventory_sha256": copy_record["inventory_sha256"],
            "chain_id": index["chain_id"],
            "genesis_meta_hash": copy_record["genesis_meta_hash"],
            "b_reg_hash": breg["hash"], "token": breg["token"],
            "s_finality": {"canonical": True, "hash": previous["hash"],
                           "nonce": previous["nonce"], "shard": breg["shard"],
                           "root_hash": previous["root_hash"]},
            "s_raw_sha256": previous["raw_sha256"]}


def signed_commit(repo, commit):
    need(COMMIT.fullmatch(commit or ""), "full signed commit required")
    def git(*args):
        return subprocess.check_output(("git", "-C", str(repo), *args), text=True).strip()
    need(git("rev-parse", "HEAD") == commit and
         git("show", "-s", "--format=%G?", commit) == "G" and
         not git("status", "--porcelain", "--untracked-files=all"),
         "selected source is not clean signed commit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    copy = sub.add_parser("copy-stopped")
    for name in ("new_manifest", "new_sha256", "source_db", "fresh_copy_root", "stopped_json", "stopped_sha256",
                 "units_json", "units_sha256", "output_json"):
        copy.add_argument(name)
    roles = sub.add_parser("copy-candidate-roles")
    for name in ("old_manifest", "old_sha256", "new_manifest", "new_sha256",
                 "op01_index", "index_sha256", "stopped_json", "stopped_sha256",
                 "old_node_repo", "new_node_repo", "output_json"):
        roles.add_argument(name)
    select = sub.add_parser("select-later-s")
    for name in ("old_manifest", "old_sha256", "new_manifest", "new_sha256",
                 "op01_index", "index_sha256", "role_copy_record", "role_copy_sha256",
                 "copy_record", "copy_sha256",
                 "headers_json", "headers_sha256", "raw_header_root", "old_node_repo",
                 "new_node_repo", "output_json"):
        select.add_argument(name)
    args = parser.parse_args()
    if args.action == "copy-stopped":
        manifest, _ = json_file(args.new_manifest, args.new_sha256)
        stopped, _ = json_file(args.stopped_json, args.stopped_sha256)
        units, _ = json_file(args.units_json, args.units_sha256)
        record = copy_stopped(args.source_db, args.fresh_copy_root, stopped, units,
                              manifest, args.new_sha256)
    elif args.action == "copy-candidate-roles":
        old, _ = json_file(args.old_manifest, args.old_sha256)
        new, _ = json_file(args.new_manifest, args.new_sha256)
        index, _ = json_file(args.op01_index, args.index_sha256)
        stopped, _ = json_file(args.stopped_json, args.stopped_sha256)
        signed_commit(args.old_node_repo, old.get("node", {}).get("commit"))
        signed_commit(args.new_node_repo, new.get("node", {}).get("commit"))
        record = copy_candidate_roles(old, new, index, stopped, args.old_sha256, args.new_sha256)
    else:
        old, _ = json_file(args.old_manifest, args.old_sha256)
        new, _ = json_file(args.new_manifest, args.new_sha256)
        index, _ = json_file(args.op01_index, args.index_sha256)
        roles, _ = json_file(args.role_copy_record, args.role_copy_sha256)
        copied, _ = json_file(args.copy_record, args.copy_sha256)
        packet, _ = json_file(args.headers_json, args.headers_sha256)
        need(index.get("op01_manifest_sha256") == args.old_sha256 and
             copied.get("source_manifest_sha256") == args.new_sha256,
             "OP01 manifest or new-candidate cold copy differs")
        need(roles.get("old_manifest_sha256") == args.old_sha256 and
             roles.get("new_manifest_sha256") == args.new_sha256,
             "candidate role-copy manifest differs")
        signed_commit(args.old_node_repo, old.get("node", {}).get("commit"))
        signed_commit(args.new_node_repo, new.get("node", {}).get("commit"))
        record = select_later_s(old, new, index, roles, copied, packet, args.raw_header_root)
    target = Path(args.output_json)
    need(not target.exists(), "output already exists")
    target.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
