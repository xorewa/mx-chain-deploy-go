#!/usr/bin/env python3
"""MEASUREMENT-ONLY timing of existing SP2-18 ordinary segments.

Never seals, admits, launches or qualifies a package. Owner entry 283 asks for
the measured runtime of the one-epoch guardian configuration before any SP2-18
package is sealed. This entry point:

* prepares a scratch candidate with the unchanged prepare.sh text up to, and
  never including, its seal-package.py call; the measurement startup record is
  built by the unchanged seal-package.py text up to, and never including, its
  manifest/frozen-operator part;
* prepares a scratch upstream reference with the unchanged upstream-reference.py
  helpers (source archive, native configuration, native build, input identity);
* runs one pin in a private loopback-only namespace with the native 600s cap
  and the unchanged sp218-session.py (338s), sp218-runner.mjs and
  sp218_observations.py;
* derives per-step wall times from the raw runner transcript.

Every record written here lives under a directory named "measurement" and
carries the MEASUREMENT-ONLY marker. Sealed readers, launchers and the
admission reader refuse such records (test_sp218_measurement_boundary.py).
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
MARK = "MEASUREMENT-ONLY"
SCHEMA = MARK + "-sp218-runtime-v1"
SEGMENT = "guardian-delayed-activation"
PINS = ("candidate", "reference")
# Exact joined sources; any change must be re-reviewed before reuse.
PREPARE_SHA256 = "29dc834aa8ea2869f3729d1f64b9bf93052f510efd66599e4ab3dbd512d4380e"
SEAL_SHA256 = "fd1e4634928b09cf220ee4296e1dd9483e477932498a302999b2579dfa8f4755"
PREPARE_CUT = 'PYTHONDONTWRITEBYTECODE=1 python3 "$here/seal-package.py" "$a" "$a/pinned/node-source" "$mode"\n'
SEAL_CUT = "# Package-relative frozen operator, outside package to avoid recursive identity.\n"
RELEASE = "/opt/original-generation-release"
DRIVER = "ordinary-runner-source/packages/multiversx-execution-driver"
LOG_TIME = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\]")
EPOCH_BEGINS = re.compile(r"EPOCH (\d+) BEGINS IN ROUND \((\d+)\)")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def measurement_path(path):
    path = Path(path).resolve()
    require("measurement" in path.parts, "measurement output must be under a directory named measurement")
    return path


def write_record(path, data):
    path = measurement_path(path)
    require(path.name.startswith(MARK) or path.name == "manifest.json", "measurement record name lacks marker")
    with path.open("x") as f:
        json.dump({"marker": MARK, "schema": SCHEMA, **data}, f, indent=1, sort_keys=True)
        f.write("\n")


def source_prefix(path, expected, cut):
    """The exact unchanged text before the first sealing statement."""
    raw = Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, "sealed-path source differs from the reviewed bytes: " + Path(path).name)
    text = raw.decode()
    require(text.count(cut) == 1, "sealing statement not found exactly once: " + Path(path).name)
    return text.split(cut, 1)[0]


def package_members(pkg):
    """Same member identity as the candidate readers (upstream-reference verify_candidate)."""
    files = sorted((p for p in pkg.rglob("*") if p.is_file() or p.is_symlink()),
                   key=lambda p: os.fsencode("./" + str(p.relative_to(pkg))))
    require(not any(p.is_symlink() for p in files), "symbolic links are not package members")
    members = {str(p.relative_to(pkg)): {"sha256": digest(p), "bytes": p.stat().st_size} for p in files}
    raw = b"".join(members[k]["sha256"].encode() + b"  " + os.fsencode("./" + k) + b"\0" for k in members)
    return members, hashlib.sha256(raw).hexdigest()


def observations():
    return load("sp218_observations", HERE / "lifecycle/sp218_observations.py")


def reference_module():
    return load("upstream_reference", HERE / "upstream-reference.py")


def guardian_readback(pkg, obs):
    """Effective configuration: the native field actually present in each role config."""
    return {role: obs.guardian_config_delay((pkg / f"node/config/config_{role}.toml").read_text())
            for role in ("observer", "validator")}


def measurement_segment(name):
    selected = observations().segments().get(name)
    require(selected is not None and selected["seconds"] == 338, "unknown ordinary measurement segment")
    # The separately admitted OP-05 reference path requires its sealed
    # persisted-startup context. Do not create a measurement substitute.
    require(selected["op05_part"] is None, "restart measurement requires separately admitted OP-05 context")
    return selected


def prepare_candidate(dest, node, proxy, proxy_commit, material, material_commit, segment=SEGMENT):
    dest = measurement_path(dest)
    selected = measurement_segment(segment)
    prefix = source_prefix(HERE / "prepare.sh", PREPARE_SHA256, PREPARE_CUT)
    seal_prefix = source_prefix(HERE / "seal-package.py", SEAL_SHA256, SEAL_CUT)
    require(not dest.exists(), "fresh measurement assembly required")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DRWA_SP2_13_", "DRWA_LIFECYCLE", "DRWA_P7_", "DRWA_UQ08_", "DRWA_SELECTED_PROFILE"))}
    env.update(DRWA_ORDINARY_TRANSACTIONS="1", DRWA_SP218_SEGMENT=selected["name"], DRWA_LIFECYCLE_PROOF="0",
               DRWA_PARENT_NETNS=os.readlink("/proc/self/ns/net"))
    # assemble.sh semantics: a private network namespace for preparation.
    subprocess.run(["unshare", "--user", "--map-current-user", "--net", "--", "bash", "-c", prefix,
                    str(HERE / "prepare.sh"), str(dest), str(node), str(proxy), proxy_commit, str(material),
                    material_commit], env=env, check=True)
    # The startup record (seal-package.py :64-95) for the original mode the
    # candidate node requires. Nothing after it (manifest, frozen operator,
    # native identity, staged seal) runs.
    out = subprocess.run([sys.executable, "-I", "-B", "-c", SEAL_RECORD, str(HERE), str(dest), seal_prefix],
                         env=env, check=True, capture_output=True, text=True).stdout
    built = json.loads(out.splitlines()[-1])
    pkg = dest / "package"
    (dest / "operator").mkdir()
    shutil.copy2(HERE.parent / "launch_startup_view.py", dest / "operator/launch_startup_view.py")
    shutil.copy2(Path(__file__), dest / "sp218-measure.py")
    obs = observations()
    members, identity = package_members(pkg)
    genesis = json.loads((pkg / "node/config/nodesSetup.json").read_text())["startTime"]
    release = json.loads((pkg / "node/config/release.json").read_text())
    man = {"schema": SCHEMA, "pin": "candidate", "package_root": str(pkg), "members": members,
           "member_count": len(members), "native_package_identity": {"sha256": identity},
           "node": release["native_source"]["node"], "roles": built["roles"],
           "clock": {"genesis_start": genesis, "operator_window": [genesis - 240, genesis - 15]},
           "operator_env": {"LOCAL_OVERRIDES": str(pkg / "local-overrides.sh"),
                            "NATIVE_DRWA_STARTUP_RECORD": built["anchor"],
                            "NATIVE_DRWA_OVERLAY": str(pkg / "node/config/drwa.toml")},
           "ordinary_runtime_sha256": digest(dest / "ordinary-runtime.sha256"),
           "monitor_python_sha256": digest(dest / "monitor.py"),
           "sp218_observation_segment": selected["name"], "sp218_observation_seconds": selected["seconds"],
           "guardian_delay_readback": guardian_readback(pkg, obs),
           "measurement_tool_sha256": digest(dest / "sp218-measure.py"),
           "sources": {"prepare.sh": PREPARE_SHA256, "seal-package.py": SEAL_SHA256}}
    write_record(dest / "manifest.json", man)
    # The pinned node launcher's start-time refusals on this startup record, before any measurement launch.
    subprocess.run(["bash", str(HERE / "start-record-check.sh"), str(dest)], check=True)
    print("MEASUREMENT-ONLY candidate prepared:", digest(dest / "manifest.json"))


# Runs the unchanged seal-package.py prefix in a fresh interpreter and returns
# only the startup anchor and role commands it built.
SEAL_RECORD = r'''
import json, sys
here, assembly, prefix = sys.argv[1:4]
sys.argv = [here + "/seal-package.py", assembly, assembly + "/pinned/node-source", "ordinary"]
sys.path.insert(0, here)
scope = {"__file__": here + "/seal-package.py", "__name__": "seal_package_startup_record"}
exec(compile(prefix, here + "/seal-package.py", "exec"), scope)
print(json.dumps({"anchor": scope["anchor"], "roles": scope["roles"]}))
'''


def prepare_reference(dest, candidate, node, proxy):
    dest = measurement_path(dest)
    require([x["ifname"] for x in json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", "link", "show"]))] == ["lo"],
            "reference preparation requires a loopback-only namespace")
    ref = reference_module()
    cand = json.loads((candidate / "manifest.json").read_text())
    require(cand.get("schema") == SCHEMA and cand.get("pin") == "candidate", "measurement candidate required")
    measurement_segment(cand["sp218_observation_segment"])
    croot = candidate / "package"
    ref.pinned(node, ref.NODE); ref.pinned(proxy, ref.PROXY)
    dest.mkdir(mode=0o700); pkg = dest / "package"
    for role in ("node", "seednode", "proxy"):
        (pkg / role / "config").mkdir(parents=True)
    for repo, name in ((node, "node"), (proxy, "proxy")):
        ref.source_archive(repo, dest / "pinned" / (name + "-source"), HERE / "verify-archive.py")
    roles = ref.native_config(dest, cand, croot)
    for repo, lock, name in ((node, ref.NODE, "node"), (proxy, ref.PROXY, "proxy")):
        ref.build_native(repo, lock, name, pkg)
    for rel in ("seednode/logs", "proxy/logs"):
        (pkg / rel).mkdir()
    (pkg / "local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=600\n")
    (dest / "operator").mkdir()
    for rel in ref.TOOLS:
        shutil.copyfile(candidate / rel, dest / rel)
    shutil.copytree(candidate / "ordinary-runner-source", dest / "ordinary-runner-source", symlinks=True)
    shutil.copyfile(candidate / "operator/launch_startup_view.py", dest / "operator/launch_startup_view.py")
    shutil.copy2(Path(__file__), dest / "sp218-measure.py")
    members = {str(p.relative_to(pkg)): ref.record(p) for p in pkg.rglob("*") if p.is_file() or p.is_symlink()}
    man = {"schema": SCHEMA, "pin": "reference", "package_root": str(pkg),
           "node": {"commit": ref.NODE[0], "tree": ref.NODE[1]},
           "native_proxy": {"commit": ref.PROXY[0], "tree": ref.PROXY[1]}, "roles": roles, "clock": cand["clock"],
           "members": members, "member_count": len(members),
           "native_package_identity": {"sha256": hashlib.sha256(ref.json_bytes(members)).hexdigest()},
           "operator_env": {"LOCAL_OVERRIDES": str(pkg / "local-overrides.sh")},
           "candidate_manifest_sha256": digest(candidate / "manifest.json"),
           "measurement_tool_sha256": digest(dest / "sp218-measure.py")}
    for k in ("sp218_observation_segment", "sp218_observation_seconds", "ordinary_runtime_sha256", "monitor_python_sha256"):
        man[k] = cand[k]
    require(digest(dest / "monitor.py") == man["monitor_python_sha256"], "paired health monitor differs")
    ref.native_members_only(pkg, members)
    ref.verify_runtime(dest, man)
    # Same native configuration (including SetGuardianEpochsDelay) on both
    # pins, by the unchanged paired input identity reader.
    man["matched_input_sha256"] = ref.input_identity(man, cand, pkg, croot)
    man["guardian_delay_readback"] = guardian_readback(pkg, observations())
    require(man["guardian_delay_readback"] == cand["guardian_delay_readback"], "paired guardian delay differs")
    write_record(dest / "manifest.json", man)
    print("MEASUREMENT-ONLY reference prepared:", digest(dest / "manifest.json"))


def interfaces():
    return [x["ifname"] for x in json.loads(subprocess.check_output(["/usr/sbin/ip", "-j", "link", "show"], text=True))]


def candidate_command(assembly, man, work, inner):
    """Original-mode candidate: role stores and the release directory are
    separate mounts exactly as the native grant reader requires."""
    root = Path(man["package_root"]); env_m = man["operator_env"]
    anchor = env_m["NATIVE_DRWA_STARTUP_RECORD"]; record = anchor.split(":", 2)[2]
    import tomllib
    rec = tomllib.loads(Path(record).read_text())
    adm = work / "admission"; adm.mkdir(); staging = work / "grant-staging"; staging.mkdir()
    (adm / "operator.json").write_text(json.dumps({"mode": "original", "startup_anchor": anchor,
                                                   "overlay": env_m["NATIVE_DRWA_OVERLAY"]}) + "\n")
    nwd = root / "node_working_dirs"; view = work / "view-node_working_dirs"; view.mkdir()
    mounts = ["--ro-bind", str(view), str(nwd)]; roles = []
    by_wd = {r["WorkingDirectory"]: r["OriginalDatabasePath"] for r in rec["Roles"]}
    for r in man["roles"]:
        wd = r["argv"][r["argv"].index("-working-directory") + 1]; db = by_wd[wd]
        require(Path(wd).parent == nwd and Path(wd).name == r["id"] and Path(db) == Path(wd) / "db" / rec["ChainID"],
                "unexpected role paths: " + r["id"])
        leaves = [str(Path(wd) / leaf) for leaf in r["writer_leaves"]]
        for target in [db, *leaves]:
            src = view / Path(target).relative_to(nwd); src.mkdir(parents=True)
            mounts += ["--bind", str(src), target]
        roles.append({"id": r["id"], "working_directory": wd, "database": db, "writer_leaves": leaves,
                      "view_database": str(view / Path(db).relative_to(nwd))})
    facts = {"chain_id": rec["ChainID"], "identity_sha256": rec["Identity"]["SHA256"],
             "startup_record_sha256": anchor.split(":", 1)[0], "max_bytes": rec["OriginalReleaseMaxBytes"],
             "wait_ms": rec["OriginalReleaseWaitMilliseconds"], "node_binary": str(root / "node/node"),
             "python": os.path.realpath("/usr/bin/python3")}
    env = {"PATH": "/usr/bin:/bin:/usr/sbin", "LC_ALL": "C.UTF-8", "HOME": str(work), "TERM": "xterm"} | env_m
    argv = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--clearenv"]
    for k, v in env.items():
        argv += ["--setenv", k, v]
    argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
             "--bind", str(root), str(root), "--bind", str(work), str(work), *mounts]
    for f in (record, env_m["NATIVE_DRWA_OVERLAY"], str(root / "node/config/config_validator.toml"),
              str(root / "node/config/config_observer.toml"), str(root / "node/config/nodesSetup.json")):
        argv += ["--ro-bind", f, f]
    argv += ["--tmpfs", "/opt", "--ro-bind", str(adm), RELEASE, "--remount-ro", "/opt", "--chdir", str(root), "--", *inner]
    return argv, (roles, facts, adm, staging)


def reference_command(assembly, man, work, inner):
    """The unchanged native reference namespace (upstream-reference.py
    launch_command), up to its own inner command."""
    ref = reference_module()
    argv = ref.launch_command(assembly, "", work, Path("/nonexistent"), Path("/nonexistent"), Path("/nonexistent"))
    return argv[:argv.index("--") + 1] + inner, None


def tail(path, out, stop):
    """Arrival time of every raw runner line, as the session appends it."""
    seen = 0; buffer = b""
    with out.open("x") as log:
        while True:
            done = stop.is_set()
            if path.is_file():
                with path.open("rb") as f:
                    f.seek(seen); chunk = f.read()
                now = time.time()
                seen += len(chunk); buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    row = json.loads(line)
                    log.write(json.dumps({"marker": MARK, "unix": now, "kind": row.get("kind"), "id": row.get("id"),
                                          "status": row.get("status")}) + "\n")
                    log.flush()
            if done:
                return
            time.sleep(0.05)


def run(pin, assembly, work):
    assembly = assembly.resolve(strict=True); work = measurement_path(work)
    raw = (assembly / "manifest.json").read_bytes(); man = json.loads(raw); sha = hashlib.sha256(raw).hexdigest()
    require(man.get("schema") == SCHEMA and man.get("pin") == pin and pin in PINS, "measurement manifest required")
    require(digest(assembly / "sp218-measure.py") == man["measurement_tool_sha256"], "measurement tool differs")
    measurement_segment(man["sp218_observation_segment"])
    require(man["sp218_observation_seconds"] == 338,
            "measurement segment or budget differs")
    launcher = load("frozen_launcher", assembly / "operator/launch_startup_view.py")
    require(launcher.native_runtime_seconds(man["operator_env"]["LOCAL_OVERRIDES"]) == 600, "native runtime cap differs")
    # run.sh session semantics: start 45s before genesis, inside the window.
    target = man["clock"]["genesis_start"] - 45
    if target > time.time():
        time.sleep(target - time.time())
    window = launcher.operator_window_check(man, time.time())
    host = interfaces()
    os.umask(0o077); work.mkdir()
    inner = [os.path.realpath("/usr/bin/python3"), "-I", "-B", str(assembly / "sp218-measure.py"), "inner", pin,
             str(assembly), sha, str(work)]
    argv, grants = (candidate_command if pin == "candidate" else reference_command)(assembly, man, work, inner)
    (work / (MARK + "-COMMAND.json")).write_text(json.dumps({"marker": MARK, "argv": argv}, indent=1) + "\n")
    stop = threading.Event(); log = {}; threads = []
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    if grants is not None:
        threads.append(threading.Thread(target=launcher.publisher, args=(stop, child.pid, *grants, log, False)))
    threads.append(threading.Thread(target=tail, args=(work / "sp218/OBSERVATIONS.jsonl",
                                                       work / (MARK + "-arrivals.jsonl"), stop)))
    for t in threads:
        t.start()
    rc = child.wait(); stop.set()
    for t in threads:
        t.join()
    write_record(work / (MARK + "-run.json"), {"pin": pin, "manifest_sha256": sha, "bwrap_exit": rc,
                 "operator_window_check": window, "host_interfaces": host,
                 "grants_issued": sorted(log.get("issued", {})) if grants is not None else None})
    print(json.dumps({"marker": MARK, "pin": pin, "bwrap_exit": rc}))
    return rc


def inner(pin, assembly, sha, work):
    """Inside the private namespace: the native role processes under the
    native 600s cap, then the unchanged sealed session entry (338s)."""
    raw = (assembly / "manifest.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sha, "measurement manifest differs")
    man = json.loads(raw); root = Path(man["package_root"])
    seen = interfaces()
    require(seen == ["lo"], "measurement requires a loopback-only namespace")
    require(digest(assembly / "monitor.py") == man["monitor_python_sha256"], "measurement health monitor differs")
    require(digest(assembly / "ordinary-runtime.sha256") == man["ordinary_runtime_sha256"], "measurement runtime differs")
    subprocess.run(["sha256sum", "--check", "--status", "ordinary-runtime.sha256"], cwd=assembly, check=True)
    sys.path.insert(0, str(assembly))
    from sp218_restart import stop_native_wrappers, wait_native_health
    processes = []; entries = []; start = time.monotonic(); started_unix = time.time(); record = {"pin": pin, "interfaces": seen,
                                                                                   "started_unix": started_unix}
    def launch(argv, cwd, name):
        with (work / f"{MARK}-{name}.log").open("xb") as log:
            process = subprocess.Popen(["/usr/bin/timeout", "--signal=INT", "--kill-after=5s", "600s", *argv],
                                       cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            processes.append(process)
            entries.append((process, argv, cwd))
    try:
        launch(["nice", "-n", "10", "./seednode"], root / "seednode", "seednode")
        time.sleep(5)
        for role in man["roles"]:
            launch(role["argv"], role["cwd"], role["id"])
        record["roles_started_unix"] = time.time()
        time.sleep(60)
        launch(["./proxy"], root / "proxy", "proxy")
        from urllib.request import build_opener, ProxyHandler
        opener = build_opener(ProxyHandler({}))
        while True:
            require(time.monotonic() - start < 180 and all(p.poll() is None for p in processes), "startup failed")
            try:
                for role in man["roles"]:
                    port = role["argv"][role["argv"].index("-rest-api-interface") + 1]
                    with opener.open("http://" + port + "/node/status", timeout=2) as r:
                        metrics = json.load(r)["data"]["metrics"]
                        require(metrics["erd_chain_id"] == "local-testnet" and metrics["erd_is_syncing"] == 0 and
                                metrics["erd_highest_final_nonce"] > 0, "role not ready")
                with opener.open("http://127.0.0.1:7950/network/config", timeout=2) as r:
                    require(json.load(r)["data"]["config"]["erd_chain_id"] == "local-testnet", "proxy not ready")
                break
            except (OSError, ValueError, KeyError):
                time.sleep(1)
        record["ready_unix"] = time.time()
        # Both pins must meet the same candidate health criterion before
        # the observation clock starts. The original monitor is reused.
        monitor = load("package_monitor", assembly / "monitor.py")
        wait_native_health(monitor.snapshot)
        record["health_unix"] = time.time()
        env = {k: v for k, v in os.environ.items() if k != "RWA_SP218_PAIRED_INPUT"}
        env["RWA_SP218_REWARD_DIAGNOSTICS_FILE"] = str(work / f"{MARK}-reward-operands.jsonl")
        timeout = min(338, 540 - (time.monotonic() - start))
        record["session_timeout_seconds"] = timeout
        record["session_began_unix"] = time.time()
        try:
            session = subprocess.run([sys.executable, "-I", "-B", str(assembly / "sp218-session.py"), "sp218",
                                      str(assembly), sha, str(work / "sp218")], env=env, timeout=timeout,
                                     stdin=subprocess.DEVNULL)
            record["session_exit"] = session.returncode
        except subprocess.TimeoutExpired:
            record["session_exit"] = "timeout"
        record["session_ended_unix"] = time.time()
    finally:
        clean = stop_native_wrappers(entries, start)
        record["shutdown_clean"] = clean
        record["exits"] = [p.returncode for p in processes]
        record["elapsed_seconds"] = time.monotonic() - start
        write_record(work / f"{MARK}-inner.json", record)
    return 0 if record.get("session_exit") == 0 and record["shutdown_clean"] and all(x == 0 for x in record["exits"]) else 1


def log_unix(line):
    found = LOG_TIME.search(line)
    if not found:
        return None
    return time.mktime(time.strptime(found[1][:19], "%Y-%m-%d %H:%M:%S")) + int(found[1][20:]) / 1000


def epoch_boundaries(work):
    """First native log line announcing each epoch start, any role."""
    first = {}
    for log in sorted(work.glob(MARK + "-*.log")):
        for line in log.read_text(errors="replace").splitlines():
            found = EPOCH_BEGINS.search(line)
            when = log_unix(line) if found else None
            if when is not None:
                epoch = int(found[1])
                if epoch not in first or when < first[epoch]["unix"]:
                    first[epoch] = {"unix": when, "round": int(found[2]), "source": log.name}
    return {str(k): first[k] for k in sorted(first)}


def block_point(observed):
    block = observed["block"]
    return {"epoch": block.get("epoch"), "round": block.get("round"), "nonce": block.get("nonce"),
            "shard": block.get("shard"), "timestamp": block.get("timestamp")}


def timing(records, arrivals, inner_record, budget=338):
    """Per-step wall times from the raw transcript and its line arrival times."""
    require(len(records) == len(arrivals) and all(a["kind"] == r.get("kind") for r, a in zip(records, arrivals)),
            "arrival log does not match the raw runner transcript")
    began = inner_record["session_began_unix"]
    at = [a["unix"] for a in arrivals]
    # A failed or incomplete session still reports every step it reached.
    funding = next((i for i, r in enumerate(records) if r["kind"] == "sp218-funding"), None)
    steps = {r["id"]: i for i, r in enumerate(records) if r["kind"] == "sp218-observation"}
    submitted = [i for i, r in enumerate(records) if r["kind"] == "sp218-submitted"]
    result = {"session_began_unix": began, "funding": None if funding is None else {
        "submitted_unix": [at[i] for i in submitted if i < funding],
        "completed_unix": at[funding], "seconds": at[funding] - began,
        "blocks": [block_point(x["after"]["observed"]) for x in records[funding]["funding"]]}}
    previous = at[funding] if funding is not None else None
    result["steps"] = []
    step_previous = previous
    for name, i in steps.items():
        require(step_previous is not None, "ordinary step before funding")
        result["steps"].append({"id": name, "observed_unix": at[i], "seconds": at[i] - step_previous})
        step_previous = at[i]
    replacements = []
    for set_id, wait_id in (("guardian.set", "guardian.activate"), ("guardian.delayed_replace", "guardian.delayed_activate")):
        if set_id not in steps:
            break
        s = steps[set_id]
        sent = max(i for i in submitted if i < s)
        row = records[s]["row"]
        pending = [o for o in row["after"] if o["response"]["data"].get("guardianData") is not None][-1]
        item = {"set": set_id, "wait": wait_id,
                "set_submitted_unix": at[sent], "set_observed_unix": at[s],
                "set_transaction_epoch": row["history"].get("epoch"),
                "set_transaction_timestamp": row["history"].get("timestamp"),
                "pending_observed": block_point(pending),
                "activation_epoch": pending["response"]["data"]["guardianData"]["pendingGuardian"]["activationEpoch"],
                "set_seconds": at[s] - previous}
        replacements.append(item)
        if wait_id not in steps:
            break
        w = steps[wait_id]
        item.update(active_readback=block_point(records[w]["row"]["observations"][0]), active_readback_unix=at[w],
                    wait_seconds=at[w] - at[s])
        previous = at[w]
    terminal = [i for i, r in enumerate(records) if r["kind"] == "sp218-segment"]
    passed = bool(terminal) and records[terminal[-1]].get("status") == "PASS"
    end = at[terminal[-1]] if terminal else inner_record.get("session_ended_unix")
    total = end - began
    result.update(replacements=replacements, segment_status="PASS" if passed else "FAIL",
                  segment_completed_unix=end, observation_seconds=total,
                  session_exit=inner_record.get("session_exit"),
                  session_seconds=inner_record["session_ended_unix"] - began,
                  budget_seconds=budget, within_budget=passed and total <= budget and
                  inner_record["session_ended_unix"] - began <= budget)
    return result


def report(pin, work):
    work = measurement_path(work)
    records = [json.loads(l) for l in (work / "sp218/OBSERVATIONS.jsonl").read_text().splitlines()]
    arrivals = [json.loads(l) for l in (work / (MARK + "-arrivals.jsonl")).read_text().splitlines()]
    inner_record = json.loads((work / f"{MARK}-inner.json").read_text())
    result = timing(records, arrivals, inner_record)
    result.update(pin=pin, epochs=epoch_boundaries(work), started_unix=inner_record["started_unix"],
                  roles_started_unix=inner_record["roles_started_unix"], ready_unix=inner_record["ready_unix"],
                  health_unix=inner_record.get("health_unix"),
                  failure_detail=[r.get("detail") for r in records if r.get("kind") == "sp218-segment"],
                  observations_sha256=digest(work / "sp218/OBSERVATIONS.jsonl"))
    write_record(work / f"{MARK}-{pin}-timing.json", result)
    print(json.dumps({"marker": MARK, "pin": pin, "observation_seconds": result["observation_seconds"],
                      "within_budget": result["within_budget"], "segment_status": result["segment_status"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("prepare-candidate")
    for n in ("dest", "node", "proxy", "proxy_commit", "material", "material_commit"):
        c.add_argument(n)
    c.add_argument("--segment", default=SEGMENT)
    r = commands.add_parser("prepare-reference")
    for n in ("dest", "candidate", "node", "proxy"):
        r.add_argument(n, type=Path)
    for name in ("run", "report"):
        p = commands.add_parser(name)
        p.add_argument("pin", choices=PINS)
        if name == "run":
            p.add_argument("assembly", type=Path)
        p.add_argument("work", type=Path)
    i = commands.add_parser("inner")
    i.add_argument("pin", choices=PINS); i.add_argument("assembly", type=Path)
    i.add_argument("sha"); i.add_argument("work", type=Path)
    args = parser.parse_args()
    if args.command == "prepare-candidate":
        repo = lambda x: Path(x).resolve(strict=True)
        prepare_candidate(Path(args.dest), repo(args.node), repo(args.proxy), args.proxy_commit,
                          repo(args.material), args.material_commit, args.segment)
    elif args.command == "prepare-reference":
        prepare_reference(args.dest, args.candidate.resolve(strict=True), args.node.resolve(strict=True),
                          args.proxy.resolve(strict=True))
    elif args.command == "run":
        sys.exit(run(args.pin, args.assembly, args.work))
    elif args.command == "report":
        report(args.pin, args.work)
    else:
        sys.exit(inner(args.pin, args.assembly, args.sha, args.work))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        # The prefix text is reviewed source; print only the failing step.
        print("MEASUREMENT-ONLY step failed:", Path(str(error.cmd[0])).name, "exit", error.returncode, file=sys.stderr)
        sys.exit(1)
