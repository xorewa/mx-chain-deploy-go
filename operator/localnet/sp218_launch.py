#!/usr/bin/python3
"""Explicit sealed ordinary SP2-18 session; original frozen operator stays unchanged."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import tomllib

sys.dont_write_bytecode = True
qualified_path = Path(__file__).with_name("sp218_qualified_launch_startup_view.py")
if (qualified_path.is_symlink() or
        hashlib.sha256(qualified_path.read_bytes()).hexdigest() != "8ef4deb9bc158d31032c06c303fcbeb803f58797c2708a398febad5597d7deca"):
    raise SystemExit("SP2-18 qualified operator differs from the U selection")
spec = importlib.util.spec_from_file_location("qualified_operator", qualified_path)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
SP213_EXIT = base.SP213_EXIT
RELEASE = base.RELEASE
GASCHECK = base.GASCHECK
native_runtime_seconds = base.native_runtime_seconds
operator_window_check = base.operator_window_check
private_lifecycle_source = base.private_lifecycle_source
gas_expectation = base.gas_expectation
publisher = base.publisher

# The same qualified inner supervisor, with stdin opened only for the
# explicitly selected SP2-18 step. The shared code on disk is untouched.
INNER = base.INNER.replace('stdin=subprocess.DEVNULL, timeout=step["timeout"]',
    'stdin=None if step["name"]=="sp218" and plan.get("paired_input") is True else subprocess.DEVNULL, timeout=step["timeout"]')
if INNER == base.INNER:
    raise RuntimeError("qualified inner supervisor input boundary differs")


def verify_launcher(man, manifest_path):
    if (man.get("schema") != "f3-sealed-localnet-manifest-v1" or
            man.get("scope") != "owner-entry-154-synthetic-localnet-only" or
            "node_build_selection" in man or "lifecycle_runtime_sha256" in man):
        raise SystemExit("SP2-18 candidate ordinary manifest differs")
    directory = manifest_path.parent / "operator"
    for name, want in (("sp218_launch.py", man.get("sp218_launcher")),
                       ("launch_startup_view.py", man["frozen_operator"]["members"]["launch_startup_view.py"]),
                       ("sp218_qualified_launch_startup_view.py", man.get("sp218_qualified_operator"))):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise SystemExit("SP2-18 launcher unavailable: " + name)
        raw = path.read_bytes()
        if want != {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}:
            raise SystemExit("SP2-18 launcher differs: " + name)
    for name, field in (("monitor.sh", "monitor_sha256"), ("monitor.py", "monitor_python_sha256")):
        path = manifest_path.parent / name
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != man[field]:
            raise SystemExit("SP2-18 monitor differs: " + name)
    if Path(__file__).resolve() != (directory / "sp218_launch.py").resolve():
        raise SystemExit("SP2-18 requires the sealed entry point")


def session_phases(man, mode):
    """SP2-18-only sequence; no fallback to a different procedure."""
    phases = ["preflight", "gascheck", "start", "health", "status", "shutdown"]
    if mode != "session":
        raise SystemExit("SP2-18 session only")
    if "sp218_observation_segment" in man:
        if ("ordinary_runtime_sha256" not in man or "sp2_13_procedures" in man or
                man.get("sp218_observation_seconds") != 338 or
                not isinstance(man["sp218_observation_segment"], str) or
                not re.fullmatch(r"[a-z0-9-]+", man["sp218_observation_segment"])):
            raise SystemExit("SP2-18 refused: invalid sealed segment")
        return phases[:-1] + ["sp218"] + phases[-1:] + ([SP213_EXIT] if "sp2_13_op05_roles" in man else [])
    raise SystemExit("SP2-18 refused: explicit sealed segment required")


def sp213_step(name, man, manifest_path, digest, out, python):
    """Check the sealed SP2-18 entry and its qualified dependencies before execution."""
    assembly = Path(manifest_path).resolve(strict=True).parent
    inventory = assembly / "ordinary-runtime.sha256"
    raw = inventory.read_bytes()
    if hashlib.sha256(raw).hexdigest() != man["ordinary_runtime_sha256"]:
        raise SystemExit("SP2-18 refused: ordinary runtime inventory differs from the manifest")
    lines = {name: sha for sha, name in (line.split("  ", 1) for line in raw.decode().splitlines() if "  " in line)}
    if name == SP213_EXIT:
        return base.sp213_step(name, man, manifest_path, digest, out, python)
    if name != "sp218":
        raise SystemExit("SP2-18 phase differs")
    entry = "sp218-session.py"
    for member in (entry, "role_restart.py", "restart_procedure.py", "sp218_restart.py", "sp218-u-setup.py", "SP218_U_TIMING.json", "p7-op01-runner.py", "p7-native-runner.py", "p7-campaign-runner.py", "op01-breg.py", "op01-record-common.py"):
        if lines.get(member) != hashlib.sha256((assembly / member).read_bytes()).hexdigest():
            raise SystemExit("SP2-18 refused: " + member + " is not the sealed copy")
    limit = native_runtime_seconds(man["operator_env"]["LOCAL_OVERRIDES"])
    enabled=(man.get('sp218_feature_mode')=='enabled' and man.get('sp218_account_mode')=='unmarked')
    if limit != (6000 if enabled else 600) or (enabled and
            man['members'].get('soak/runtime-seconds') !=
            {'sha256':'46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5','bytes':5}) or (enabled and
            man['members'].get('soak/runtime-scope') !=
            {'sha256':'762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe','bytes':10}) or (not enabled and
            ('soak/runtime-seconds' in man.get('members', {}) or
             'soak/runtime-scope' in man.get('members', {}))):
        raise SystemExit('SP2-18 sealed lifetime selection differs')
    return {"name": name, "argv": [python, "-I", "-B", str(assembly / entry), name, str(assembly),
                                   digest, str(out / name)], "cwd": str(assembly),
            # Enabled U runs B registration before the ordinary segment.
            # Keep the manifest's 338s ordinary cap in sp218-session, while
            # this outer step preserves the native 60s stop reserve.
            "timeout": limit-60 if enabled else min(limit,338)}


def paired_receipt_guard(manifest_path, manifest_sha256, work):
    """The candidate launcher may only consume the pair's prelaunch binding."""
    path = work.parent / "LOADER_RECEIPT_BINDING.json"
    receipt = manifest_path.parent / "public-loader-receipt.json"
    if (work.name != "candidate" or path.is_symlink() or not path.is_file() or
            receipt.is_symlink() or not receipt.is_file()):
        raise SystemExit("SP2-18 paired loader binding unavailable")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise SystemExit("SP2-18 paired loader binding duplicate field")
            result[key] = value
        return result
    binding = json.loads(path.read_bytes(), object_pairs_hook=unique)
    receipt_sha = hashlib.sha256(receipt.read_bytes()).hexdigest()
    if (set(binding) != {"schema", "candidate_manifest_sha256", "recipe_sha256",
                         "loader_receipt_sha256", "completed_unix"} or
            binding["schema"] != "sp218-pair-loader-binding-v1" or
            binding["candidate_manifest_sha256"] != manifest_sha256 or
            binding["loader_receipt_sha256"] != receipt_sha or
            not isinstance(binding["recipe_sha256"], str) or
            re.fullmatch("[0-9a-f]{64}", binding["recipe_sha256"]) is None or
            type(binding["completed_unix"]) is not int or binding["completed_unix"] <= 0):
        raise SystemExit("SP2-18 paired loader binding differs")
    return binding


def selected_launch_at(man, now):
    """Start the pair at the selected second so native health spans genesis."""
    clock = man.get("clock") or {}
    genesis, window = clock.get("genesis_start"), clock.get("operator_window")
    if (type(genesis) is not int or not isinstance(window, list) or len(window) != 2 or
            any(type(v) is not int for v in window) or
            not window[0] <= genesis - 60 <= window[1] or
            int(now) != genesis - 60):
        raise SystemExit("SP2-18 refused: launch must be at genesis minus 60 seconds")
    return genesis - 60


def main():
    manifest_path, digest, work, mode, *rest = sys.argv[1:]
    raw = Path(manifest_path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit("manifest digest differs")
    # A measurement-only record is never a sealed ordinary manifest. Refuse
    # that class before interpreting its private, non-public path schema.
    if json.loads(raw).get("schema") != "f3-sealed-localnet-manifest-v1":
        raise SystemExit("SP2-18 candidate ordinary manifest differs")
    man = base.selected_sp218_manifest(Path(manifest_path), raw)
    verify_launcher(man, Path(manifest_path))
    root = Path(man["package_root"]); env_m = man["operator_env"]
    paired = mode=="session" and len(rest)==3 and rest[-1]=="--paired-stdin"
    if not paired:
        raise SystemExit("SP2-18 paired input required before session")
    if paired:
        if "sp218_observation_segment" not in man or not __import__("stat").S_ISFIFO(os.fstat(0).st_mode):
            raise SystemExit("paired input requires a sealed ordinary segment and a private pipe")
        rest=rest[:-1]
    paired_receipt_guard(Path(manifest_path), digest, Path(work))
    anchor = env_m["NATIVE_DRWA_STARTUP_RECORD"]; overlay = env_m["NATIVE_DRWA_OVERLAY"]
    identity = man["native_package_identity"]["sha256"]
    record_sha, record_bytes, record = anchor.split(":", 2)
    ro_files = [record, overlay, str(root / "node/config/config_validator.toml"),
                str(root / "node/config/config_observer.toml"), str(root / "node/config/nodesSetup.json")]
    for f in ro_files:
        p = Path(f)
        if p.resolve(strict=True) != p or not p.is_file() or root not in p.parents:
            raise SystemExit("unexpected package operand: " + f)
    rec_raw = Path(record).read_bytes()
    if hashlib.sha256(rec_raw).hexdigest() != record_sha or len(rec_raw) != int(record_bytes):
        raise SystemExit("start-up record differs from its anchor")
    rec = tomllib.loads(rec_raw.decode())
    if mode != "session" or len(rest) != 2 or rest[0] != "--owner-sealed" or rest[1] != identity:
        raise SystemExit("SP2-18 session requires exact owner-sealed identity")
    launch_at = selected_launch_at(man, time.time())
    window_record = operator_window_check(man, time.time())
    phases = session_phases(man, mode)
    if private_lifecycle_source(man, manifest_path, digest, mode) is not None:
        raise SystemExit("SP2-18 ordinary segment cannot use private lifecycle material")
    work = Path(work); os.umask(0o077); work.mkdir()          # must be fresh
    adm = work / "admission"; adm.mkdir(); staging = work / "grant-staging"; staging.mkdir()
    (adm / "operator.json").write_text(json.dumps({"mode": "original", "startup_anchor": anchor, "overlay": overlay}) + "\n")
    out = work / "out"; out.mkdir()
    # role views: read-only working directories, fresh writable store and writer leaves (requirement B)
    nwd = root / "node_working_dirs"; view = work / "view-node_working_dirs"; view.mkdir()
    role_mounts = ["--ro-bind", str(view), str(nwd)]; roles = []
    record_roles = {r["WorkingDirectory"]: r["OriginalDatabasePath"] for r in rec["Roles"]}
    for r in man["roles"]:
        wd = r["argv"][r["argv"].index("-working-directory") + 1]; db = record_roles[wd]
        if Path(wd).parent != nwd or Path(wd).name != r["id"] or Path(db) != Path(wd) / "db" / rec["ChainID"]:
            raise SystemExit("unexpected role paths: " + r["id"])
        leaves = [str(Path(wd) / leaf) for leaf in r["writer_leaves"]]
        for target in [db, *leaves]:
            src = view / Path(target).relative_to(nwd); src.mkdir(parents=True)
            role_mounts += ["--bind", str(src), target]
        roles.append({"id": r["id"], "working_directory": wd, "database": db, "writer_leaves": leaves,
                      "view_database": str(view / Path(db).relative_to(nwd))})
    facts = {"chain_id": rec["ChainID"], "identity_sha256": rec["Identity"]["SHA256"], "startup_record_sha256": record_sha,
             "max_bytes": rec["OriginalReleaseMaxBytes"], "wait_ms": rec["OriginalReleaseWaitMilliseconds"],
             "node_binary": str(root / "node/node"), "python": os.path.realpath("/usr/bin/python3")}
    path = "/usr/bin:/bin:/usr/sbin"
    op = man["operator_argv"]
    steps = []
    for name in phases:
        if name == "status":
            url = "http://" + man["termui"]["target_endpoint"] + "/node/status"
            steps.append({"name": name, "argv": ["/usr/bin/curl", "--silent", "--show-error", "--max-time", "10", url],
                          "cwd": str(root), "timeout": 15})
        elif name == "gascheck":
            (work / "gascheck.json").write_text(json.dumps(gas_expectation(man, root) | {"roles": [
                {"id": r["id"], "cwd": r["cwd"], "argv": r["argv"]} for r in man["roles"]]}, indent=1) + "\n")
            steps.append({"name": name, "argv": [facts["python"], "-I", "-B", "-c", GASCHECK, str(work / "gascheck.json")],
                          "cwd": str(root), "timeout": 20})
        elif name in (SP213_EXIT, "sp218"):
            steps.append(sp213_step(name, man, manifest_path, digest, out, facts["python"]))
        else:
            steps.append({"name": name, "argv": op[name]["argv"], "cwd": op[name]["cwd"], "timeout": op[name]["timeout_seconds"]})
    (work / "plan.json").write_text(json.dumps({"steps": steps, "out": str(out), "paired_input": paired, "operator_window":
                                                (window_record or {}).get("operator_window")}, indent=1) + "\n")
    env = {"PATH": path, "LC_ALL": "C.UTF-8", "HOME": str(work), "TERM": "xterm"} | env_m
    if paired: env["RWA_SP218_PAIRED_INPUT"]="1"
    argv = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--clearenv"]
    for k, v in env.items(): argv += ["--setenv", k, v]
    argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
             "--bind", str(root), str(root), "--bind", str(work), str(work), *role_mounts]
    for f in ro_files: argv += ["--ro-bind", f, f]
    argv += ["--tmpfs", "/opt", "--ro-bind", str(adm), RELEASE, "--remount-ro", "/opt",
             "--chdir", str(root), "--", "/usr/bin/python3", "-I", "-B", "-c", INNER, str(work / "plan.json")]
    (work / "COMMAND.json").write_text(json.dumps({"argv": argv, "manifest": {"path": manifest_path, "sha256": digest},
                                                   "mode": mode, "read_only_file_mounts": ro_files, "admission": RELEASE,
                                                   "roles": roles, "facts": facts,
                                                   "operator_window_check": window_record,
                                                   "selected_launch_at": launch_at,
                                                   "p9_addresses": None}, indent=1) + "\n")
    child = subprocess.Popen(argv, stdin=None if paired else subprocess.DEVNULL)
    stop = threading.Event(); log = {}
    thread = threading.Thread(target=publisher, args=(stop, child.pid, roles, facts, adm, staging, log, mode == "viewtest"))
    thread.start()
    rc = child.wait(); stop.set(); thread.join()
    (out / "PUBLISHER.json").write_text(json.dumps(log, indent=1) + "\n")
    try:
        inner_result = json.loads((out / "RESULT.json").read_text())
    except (OSError, ValueError):
        inner_result = {}
    inside = inner_result.get("start_inside_window") is True
    summary = {"bwrap_exit": rc, "result": str(out / "RESULT.json"), "grants_issued": sorted(log.get("issued", {})),
               "start_began_unix": inner_result.get("start_began_unix"), "start_inside_window": inside,
               "window_report": "inside the operator window" if inside else "OUTSIDE the operator window"}
    print(json.dumps(summary))
    return rc


if __name__ == "__main__":
    sys.exit(main())
