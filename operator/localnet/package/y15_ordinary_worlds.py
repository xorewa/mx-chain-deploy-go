#!/usr/bin/env python3
"""Read-only, three-world ordinary-flow capture for the step-4 review.

The operator supplies already committed transaction hashes. This tool never
signs, broadcasts, starts or stops a node. It reads loopback APIs only.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


WORLDS = ("upstream", "node_unconfigured", "node_configured")
FLOW_IDS = ("esdt_issue", "esdt_transfer", "sc_call", "contract_config_query",
            "post_restart_transfer")
ESDT_SC_ADDRESS = "erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u"
SDK_MEMBERS = ("runner-source/pnpm-lock.yaml",
               "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs",
               "runner-source/packages/multiversx-execution-driver/dist/index.js")
SDK_SIGNING_MEMBER = "runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ADDRESS = re.compile(r"erd1[023456789acdefghjklmnpqrstuvwxyz]{58}\Z")
INSTALL_CATEGORIES = ("binary", "seed_binary", "genesis", "keys", "configs",
                      "world_configs", "enable_epochs", "prestate", "signed_transactions")
COMMON_CATEGORIES = ("genesis", "keys", "configs", "enable_epochs", "prestate",
                     "signed_transactions")
ROLES = tuple(f"validator-{n}" for n in range(8)) + tuple(f"observer-{n}" for n in range(4))
REQUIRED_PATHS = {
    "binary": {"node/node"}, "seed_binary": {"seednode/seednode"},
    "genesis": {"node/config/genesis.json", "node/config/genesisSmartContracts.json"},
    "configs": {"node/config/nodesSetup.json", "node/config/enableRounds.toml",
                "node/config/gasSchedules/gasScheduleV9.toml"},
    "world_configs": {"node/config/config_validator.toml",
                      "node/config/config_observer.toml"},
    "enable_epochs": {"node/config/enableEpochs.toml"},
    "prestate": {"inputs/prestate.json"},
    "signed_transactions": {"inputs/signed-transactions.json"},
}
CONFIGURED_PATHS = {"node/config/drwa.toml", "node/config/profile.json",
                    "node/config/release.json", "node/config/deployment-identity.bin",
                    "node/config/initial-programme.bin", "node/config/drwa-startup-record.json"}
SEQUENTIAL_EXCLUSIONS = {
    "transaction": ("blockHash", "blockNonce", "timestamp", "round"),
    "block": ("hash", "headerHash", "prevBlockHash", "nonce", "round", "timestamp",
              "signature", "pubKeyBitmap", "randSeed", "prevRandSeed"),
    "smartContractResult": ("blockHash", "blockNonce", "timestamp", "round"),
    "status.metrics": ("erd_nonce", "erd_epoch_number"),
}
SEQUENTIAL_EXCLUSION_REASONS = {
    "transaction": "block placement and header time vary across serial worlds",
    "block": "round, clock, proposer and parent chain vary across serial worlds",
    "smartContractResult": "block placement and header time vary across serial worlds",
    "status.metrics": "live height and epoch depend on serial-world sampling time",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pairs_unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=pairs_unique)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def loopback_base(url):
    parsed = urlsplit(url)
    require(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1") and
            parsed.port is not None and parsed.port > 0 and
            not parsed.username and not parsed.password and
            not parsed.path and not parsed.query and not parsed.fragment and
            url == f"http://{parsed.netloc}", "API base must be an exact loopback HTTP origin")
    return url


def validate_plan(plan):
    require(isinstance(plan, dict) and plan.get("schema") in (1, 2), "plan schema differs")
    sequential = plan["schema"] == 2
    for key in ("upstream_commit", "node_commit", "deploy_commit", "genesis_sha256",
                "enable_epochs_sha256", "prestate_sha256", "sdk_runtime_sha256"):
        require(isinstance(plan.get(key), str) and HEX64.fullmatch(plan[key]),
                f"plan {key} missing")
    if sequential:
        require(isinstance(plan.get("common_inputs_sha256"), str) and
                HEX64.fullmatch(plan["common_inputs_sha256"]) and
                isinstance(plan.get("installed_inputs_sha256"), dict) and
                set(plan["installed_inputs_sha256"]) == set(WORLDS) and
                plan.get("restart_observer") in ROLES[8:] and
                all(isinstance(value, str) and HEX64.fullmatch(value)
                    for value in plan["installed_inputs_sha256"].values()),
                "installed input pins missing")
    worlds = plan.get("worlds")
    require(isinstance(worlds, dict) and set(worlds) == set(WORLDS),
            "exactly three named worlds required")
    for name in WORLDS:
        require(isinstance(worlds[name], dict) and set(worlds[name]) == {"api"},
                f"{name} API definition differs")
        loopback_base(worlds[name]["api"])
    if sequential:
        require(len({worlds[name]["api"] for name in WORLDS}) == 1,
                "sequential worlds must use the same loopback origin")
    else:
        require(len({worlds[name]["api"] for name in WORLDS}) == len(WORLDS),
                "three worlds must use distinct loopback origins")
    flows = plan.get("flows")
    require(isinstance(flows, list) and len(flows) == len(FLOW_IDS) and
            [f.get("id") for f in flows if isinstance(f, dict)] == list(FLOW_IDS),
            "fixed ordinary flow set differs")
    for flow in flows:
        ident = flow["id"]
        if ident == "contract_config_query":
            require(set(flow) == ({"id", "request", "address"} if sequential else
                                  {"id", "request", "block_hash", "address"}) and
                    isinstance(flow["request"], dict) and
                    set(flow["request"]) == {"scAddress", "funcName", "args", "value",
                                              "shouldBeSynced", "sameScState"} and
                    flow["request"]["funcName"] == "getContractConfig" and
                    flow["request"]["value"] == "0" and
                    flow["request"]["shouldBeSynced"] is True and
                    flow["request"]["sameScState"] is True and
                    isinstance(flow["request"]["args"], list) and
                    all(isinstance(v, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", v)
                        for v in flow["request"]["args"]) and
                    (sequential or isinstance(flow["block_hash"], str) and
                     HEX64.fullmatch(flow["block_hash"])) and
                    isinstance(flow["address"], str) and ADDRESS.fullmatch(flow["address"]) and
                    flow["address"] == ESDT_SC_ADDRESS and
                    flow["request"]["scAddress"] == flow["address"],
                    "getContractConfig query differs")
        else:
            require(set(flow) == ({"id", "encoded_transaction_hex", "tx_hash"} if sequential
                                  else {"id", "encoded_transaction_hex", "tx_hash", "block_nonce"}) and
                    isinstance(flow["encoded_transaction_hex"], str) and
                    re.fullmatch(r"(?:[0-9a-f]{2})+", flow["encoded_transaction_hex"]) and
                    isinstance(flow["tx_hash"], str) and HEX64.fullmatch(flow["tx_hash"]) and
                    (sequential or type(flow["block_nonce"]) is int and flow["block_nonce"] >= 0),
                    f"{ident} encoded input or committed coordinates missing")
            signed = parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
            require(isinstance(signed, dict) and
                    {"nonce", "value", "receiver", "sender", "gasPrice", "gasLimit",
                     "chainID", "version", "signature"} <= set(signed) and
                    type(signed["nonce"]) is int and signed["nonce"] >= 0 and
                    type(signed["gasLimit"]) is int and signed["gasLimit"] > 0 and
                    signed["chainID"] == "local-testnet" and
                    signed["version"] == 1 and
                    isinstance(signed["signature"], str) and
                    re.fullmatch(r"[0-9a-f]{128}", signed["signature"]),
                    f"{ident} signed encoded transaction missing")
    shared = ("upstream_commit", "node_commit", "deploy_commit", "genesis_sha256",
              "enable_epochs_sha256", "prestate_sha256", "sdk_runtime_sha256", "flows")
    return digest(canonical({key: plan[key] for key in
                             (("schema", "common_inputs_sha256", "installed_inputs_sha256",
                               "restart_observer")
                              + shared if sequential else shared)}))


def signed_input_bytes(plan):
    return canonical([{key: flow[key] for key in ("id", "encoded_transaction_hex", "tx_hash")}
                      for flow in plan["flows"] if flow["id"] != "contract_config_query"]) + b"\n"


def verify_installed(plan, world, install_root):
    """Hash actual installed members before any API read; retain no private paths or bytes."""
    require(plan["schema"] == 2 and world in WORLDS, "installed world differs")
    supplied = Path(install_root)
    if not supplied.is_absolute():
        require(supplied.parts == ("qualification", "step4-ordinary", world, "install"),
                "installed root outside sealed run directory")
    root = supplied.resolve()
    require(root.is_dir() and root == Path(os.path.abspath(supplied)),
            "installed root unavailable")
    manifest_path = root / "INSTALLED_INPUTS.json"
    require(manifest_path.is_file() and not manifest_path.is_symlink(),
            "installed input manifest unavailable")
    raw = manifest_path.read_bytes()
    require(digest(raw) == plan["installed_inputs_sha256"][world],
            "installed input manifest differs")
    manifest = parse_json(raw)
    require(isinstance(manifest, dict) and set(manifest) == {"schema", "world", "members"}
            and manifest["schema"] == 1 and manifest["world"] == world and
            isinstance(manifest["members"], dict) and
            set(manifest["members"]) == set(INSTALL_CATEGORIES),
            "installed input manifest shape differs")
    members = manifest["members"]
    seen = set()
    for category in INSTALL_CATEGORIES:
        rows = members[category]
        require(isinstance(rows, list) and
                len(rows) >= (8 if category == "keys" else 1) and
                (len(rows) == 1 if category in
                 ("binary", "seed_binary", "enable_epochs", "prestate",
                  "signed_transactions") else True),
                "installed input category incomplete")
        require(REQUIRED_PATHS.get(category, set()) <= {row.get("path") for row in rows
                                                     if isinstance(row, dict)},
                "installed required member missing")
        for row in rows:
            require(isinstance(row, dict) and set(row) == {"path", "sha256"} and
                    isinstance(row["path"], str) and isinstance(row["sha256"], str) and
                    HEX64.fullmatch(row["sha256"]), "installed input member malformed")
            relative = Path(row["path"])
            require(not relative.is_absolute() and relative.parts and
                    all(part not in ("", ".", "..") for part in relative.parts) and
                    relative.as_posix() == row["path"] and
                    row["path"] not in seen, "installed input path differs")
            seen.add(row["path"])
            path = root / relative
            require(path.is_file() and not path.is_symlink() and path.resolve() == path
                    and digest(path.read_bytes()) == row["sha256"],
                    "installed input bytes differ")
    enumerated = set(seen)
    if world == "node_configured":
        require(CONFIGURED_PATHS <= {row["path"] for row in members["world_configs"]},
                "installed configured member missing")
    require(all(path.relative_to(root).as_posix() in enumerated
                for path in root.rglob("*.pem") if path.is_file()) and
            all(path.relative_to(root).as_posix() in enumerated
                for path in (root / "node/config").rglob("*") if path.is_file()) and
            all(path.relative_to(root).as_posix() in enumerated
                for path in (root / "node/config/genesisContracts").rglob("*") if path.is_file()),
            "installed input member omitted")
    require(members["genesis"][0]["path"] == "node/config/genesis.json" and
            members["genesis"][0]["sha256"] == plan["genesis_sha256"] and
            members["enable_epochs"][0]["sha256"] == plan["enable_epochs_sha256"] and
            members["prestate"][0]["sha256"] == plan["prestate_sha256"] and
            (root / members["signed_transactions"][0]["path"]).read_bytes() ==
            signed_input_bytes(plan) and
            digest(canonical({key: members[key] for key in COMMON_CATEGORIES})) ==
            plan["common_inputs_sha256"],
            "installed common input differs")
    return {"installed_inputs_sha256": digest(raw),
            "common_inputs_sha256": plan["common_inputs_sha256"],
            "binary_sha256": members["binary"][0]["sha256"],
            "seed_binary_sha256": members["seed_binary"][0]["sha256"]}


def proc_clock(proc_root, pid, hz):
    require(type(pid) is int and pid > 0, "world process PID malformed")
    stat = (proc_root / str(pid) / "stat").read_text()
    tail = stat.rsplit(")", 1)
    require(len(tail) == 2 and tail[0].split("(", 1)[0].strip() == str(pid),
            "world process stat malformed")
    fields = tail[1].split()
    require(len(fields) > 19 and fields[19].isdigit(), "world process start ticks missing")
    return int(fields[19])


def boot_seconds(proc_root):
    rows = [line.split() for line in (proc_root / "stat").read_text().splitlines()]
    values = [row[1] for row in rows if len(row) == 2 and row[0] == "btime"]
    require(len(values) == 1 and values[0].isdigit(), "world boot time missing")
    return int(values[0])


def process_role_identity(proc_root, pid, role, install_root):
    """Bind a live PID to the sealed node index and installation, without retaining argv."""
    require(role in ROLES, "world process role differs")
    raw = (proc_root / str(pid) / "cmdline").read_bytes()
    require(raw.endswith(b"\0"), "world process command line missing")
    try:
        argv = [part.decode("utf-8") for part in raw[:-1].split(b"\0")]
    except UnicodeDecodeError:
        raise ValueError("world process command line malformed") from None

    def operand(flag):
        values = [argv[index + 1] for index, arg in enumerate(argv[:-1]) if arg == flag]
        require(len(values) == 1, "world process role identity differs")
        return values[0]

    kind, number = role.split("-")
    index = int(number)
    expected_key = index if kind == "validator" else 11 - index
    root = Path(install_root).resolve()
    expected_workdir = root / "node_working_dirs" / f"{kind}{index}"
    expected_setup = root / "node/config/nodesSetup.json"
    require(operand("-working-directory") == str(expected_workdir) and
            operand("-sk-index") == str(expected_key) and
            operand("--nodes-setup-file") == str(expected_setup),
            "world process role identity differs")


def verify_world_clock(receipt, world, binary_sha256, proc_root=Path("/proc"), now=None, hz=None,
                       restart=None, expected_restart_role=None, install_root=None):
    require(install_root is not None, "installed role binding missing")
    require(isinstance(receipt, dict) and set(receipt) ==
            {"schema", "world", "roles", "boot_unix", "clock_ticks_per_second"} and
            receipt["schema"] == 1 and receipt["world"] == world and
            isinstance(receipt["roles"], dict) and set(receipt["roles"]) == set(ROLES),
            "world process roster differs")
    hz = os.sysconf("SC_CLK_TCK") if hz is None else hz
    require(type(hz) is int and hz > 0 and receipt["clock_ticks_per_second"] == hz and
            receipt["boot_unix"] == boot_seconds(proc_root), "world boot clock differs")
    now = time.time() if now is None else now
    starts = []
    pids = set()
    if restart is not None:
        require(expected_restart_role in ROLES[8:] and isinstance(restart, dict) and
                set(restart) == {"schema", "world", "role", "old_pid", "old_start_ticks",
                                 "stop_unix", "new_pid", "new_start_ticks"} and
                restart["schema"] == 1 and restart["world"] == world and
                restart["role"] == expected_restart_role and
                type(restart["stop_unix"]) in (int, float) and
                type(restart["new_pid"]) is int and restart["new_pid"] > 0 and
                type(restart["new_start_ticks"]) is int and restart["new_start_ticks"] >= 0,
                "declared observer restart differs")
    for role in ROLES:
        row = receipt["roles"][role]
        require(isinstance(row, dict) and set(row) == {"pid", "start_ticks"} and
                type(row["pid"]) is int and row["pid"] > 0 and
                type(row["start_ticks"]) is int and row["start_ticks"] >= 0 and
                row["pid"] not in pids, "world process roster malformed")
        pids.add(row["pid"])
        original_start = receipt["boot_unix"] + row["start_ticks"] / hz
        starts.append(original_start)
        if restart is not None and role == expected_restart_role:
            require(row == {"pid": restart["old_pid"],
                            "start_ticks": restart["old_start_ticks"]} and
                    restart["new_pid"] not in {item["pid"] for item in receipt["roles"].values()}
                    and not (proc_root / str(row["pid"]) / "stat").exists(),
                    "declared observer old process differs")
            try:
                actual = proc_clock(proc_root, restart["new_pid"], hz)
                executable = (proc_root / str(restart["new_pid"]) / "exe").read_bytes()
                process_role_identity(proc_root, restart["new_pid"], role, install_root)
            except OSError:
                raise ValueError("declared observer new process missing") from None
            new_start = receipt["boot_unix"] + actual / hz
            require(actual == restart["new_start_ticks"] and
                    digest(executable) == binary_sha256 and
                    original_start <= restart["stop_unix"] <= new_start <= now,
                    "declared observer new process differs")
            continue
        try:
            actual = proc_clock(proc_root, row["pid"], hz)
            executable = (proc_root / str(row["pid"]) / "exe").read_bytes()
            process_role_identity(proc_root, row["pid"], role, install_root)
        except OSError:
            raise ValueError("world process missing") from None
        require(actual == row["start_ticks"], "world process start ticks changed")
        require(digest(executable) == binary_sha256, "world process binary differs")
    elapsed = now - min(starts)
    require(0 <= elapsed < 600, "whole world lifetime exceeded 600 seconds")
    return {"world_start_unix": min(starts), "elapsed_seconds": elapsed,
            "roster_sha256": digest(canonical(receipt))}


def record_world_start(plan, world, install_root, role_pids, proc_root=Path("/proc"),
                       now=None, hz=None):
    installed = verify_installed(plan, world, install_root)
    require(isinstance(role_pids, dict) and set(role_pids) == set(ROLES) and
            all(type(pid) is int and pid > 0 for pid in role_pids.values()) and
            len(set(role_pids.values())) == len(ROLES), "world process PID roster differs")
    hz = os.sysconf("SC_CLK_TCK") if hz is None else hz
    receipt = {"schema": 1, "world": world, "boot_unix": boot_seconds(proc_root),
               "clock_ticks_per_second": hz,
               "roles": {role: {"pid": role_pids[role],
                                "start_ticks": proc_clock(proc_root, role_pids[role], hz)}
                         for role in ROLES}}
    verify_world_clock(receipt, world, installed["binary_sha256"], proc_root, now, hz,
                       install_root=install_root)
    path = Path(install_root) / "WORLD_START.json"
    with path.open("xb") as stream:
        stream.write(canonical(receipt) + b"\n")
    return receipt


def record_observer_restart(plan, world, install_root, role, new_pid, stop_unix,
                            proc_root=Path("/proc"), now=None, hz=None):
    installed = verify_installed(plan, world, install_root)
    require(role == plan["restart_observer"], "undeclared observer restart")
    start_file = Path(install_root) / "WORLD_START.json"
    target = Path(install_root) / "OBSERVER_RESTART.json"
    require(start_file.is_file() and not start_file.is_symlink() and not target.exists(),
            "observer restart receipt missing or already recorded")
    start = parse_json(start_file.read_bytes())
    old = start["roles"][role]
    hz = os.sysconf("SC_CLK_TCK") if hz is None else hz
    restart = {"schema": 1, "world": world, "role": role, "old_pid": old["pid"],
               "old_start_ticks": old["start_ticks"], "stop_unix": stop_unix,
               "new_pid": new_pid, "new_start_ticks": proc_clock(proc_root, new_pid, hz)}
    verify_world_clock(start, world, installed["binary_sha256"], proc_root, now, hz,
                       restart=restart, expected_restart_role=role, install_root=install_root)
    with target.open("xb") as stream:
        stream.write(canonical(restart) + b"\n")
    return restart


def cleanup_private(plan, world, install_root, output):
    """Delete only sealed key/genesis members, then seal a path-free absence receipt."""
    installed = verify_installed(plan, world, install_root)
    root = Path(install_root)
    manifest = parse_json((root / "INSTALLED_INPUTS.json").read_bytes())
    selected = [(category, row) for category in ("keys", "genesis")
                for row in manifest["members"][category]]
    require(not Path(output).exists(), "cleanup receipt output already exists")
    for _, row in selected:
        (root / row["path"]).unlink()
    require(all(not (root / row["path"]).exists() for _, row in selected),
            "private input deletion incomplete")
    receipt = {"schema": 1, "world": world, "installed_inputs_sha256":
               installed["installed_inputs_sha256"],
               "deleted": {category: [row["sha256"] for name, row in selected
                                      if name == category] for category in ("keys", "genesis")},
               "absence_verified": True}
    write_seal(output, {"CLEANUP.json": canonical(receipt) + b"\n"})
    return receipt


def native_original_hash(signed, runtime_sha256):
    """Use the already sealed P7 SDK hash codec; never hash raw JSON bytes."""
    assembly_name = os.environ.get("DRWA_STEP4_SDK_ASSEMBLY")
    require(assembly_name, "sealed SDK assembly unavailable")
    try:
        assembly = Path(assembly_name).resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError("sealed SDK assembly unavailable") from None
    manifest = assembly / "p7-runtime.sha256"
    require(manifest.is_file() and not manifest.is_symlink(), "SDK runtime seal unavailable")
    try:
        listing = manifest.read_bytes()
    except OSError:
        raise ValueError("SDK runtime seal unavailable") from None
    require(digest(listing) == runtime_sha256, "SDK runtime seal differs")
    rows = [line.split("  ", 1) for line in listing.decode("ascii").splitlines()]
    names = {name for _, name in rows}
    require(len(rows) == len(names) and
            names in (set(SDK_MEMBERS), set(SDK_MEMBERS) | {SDK_SIGNING_MEMBER}),
            "SDK runtime member census differs")
    codec_bytes = None
    for expected, name in rows:
        path = assembly / name
        require(HEX64.fullmatch(expected) and path.is_file() and not path.is_symlink(),
                "SDK runtime member differs")
        try:
            member = path.read_bytes()
        except OSError:
            raise ValueError("SDK runtime member differs") from None
        require(digest(member) == expected, "SDK runtime member differs")
        if name == SDK_MEMBERS[1]:
            codec_bytes = member
    codec = assembly / SDK_MEMBERS[1]
    require(codec_bytes == (Path(__file__).parent / "p7-hash-original.mjs").read_bytes(),
            "SDK hash codec differs from pinned Deploy source")
    try:
        result = subprocess.run(["node", str(codec)], input=canonical(signed), capture_output=True,
                                cwd=codec.parent, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("native SDK hash unavailable") from None
    require(result.returncode == 0 and HEX64.fullmatch(result.stdout.decode("ascii").strip()),
            "native SDK hash unavailable")
    return result.stdout.decode("ascii").strip()


def bind_transactions(plan):
    for flow in plan["flows"]:
        if flow["id"] == "contract_config_query":
            continue
        signed = parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
        require(native_original_hash(signed, plan["sdk_runtime_sha256"]) == flow["tx_hash"],
                f"{flow['id']}: signed bytes do not produce fetched native hash")


def requests_for(plan):
    requests = {}
    for flow in plan["flows"]:
        ident = flow["id"]
        if ident == "contract_config_query":
            requests[ident + ".query"] = ("POST", "/vm-values/query?blockHash=" +
                                           flow["block_hash"], canonical(flow["request"]))
            requests[ident + ".account"] = ("GET", "/address/" + flow["address"] +
                                             "?onFinalBlock=true", None)
        else:
            requests[ident + ".transaction"] = ("GET", "/transaction/" + flow["tx_hash"] +
                                                 "?withResults=true", None)
            requests[ident + ".block"] = ("GET", "/block/by-nonce/" +
                                           str(flow["block_nonce"]) +
                                           "?withTxs=true&withLogs=true", None)
        if ident == "post_restart_transfer":
            requests[ident + ".status"] = ("GET", "/node/status", None)
    if plan["schema"] == 2:
        addresses = set()
        for flow in plan["flows"]:
            if flow["id"] == "contract_config_query":
                continue
            signed = parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
            for name in ("sender", "receiver"):
                address = signed[name]
                require(isinstance(address, str) and ADDRESS.fullmatch(address),
                        "ordinary account address differs")
                addresses.add(address)
        for address in sorted(addresses):
            requests["final_account." + address] = (
                "GET", "/address/" + address + "?onFinalBlock=true", None)
    return requests


def observed_plan(plan, coordinates):
    """Bind observed per-world block coordinates without changing common inputs."""
    require(plan["schema"] == 2 and isinstance(coordinates, dict) and
            set(coordinates) == set(FLOW_IDS), "sequential coordinates missing")
    flows = []
    for flow in plan["flows"]:
        coord = coordinates[flow["id"]]
        if flow["id"] == "contract_config_query":
            require(isinstance(coord, dict) and set(coord) == {"block_hash"} and
                    isinstance(coord["block_hash"], str) and HEX64.fullmatch(coord["block_hash"]),
                    "query block coordinate missing")
        else:
            require(isinstance(coord, dict) and set(coord) == {"block_nonce", "block_hash"} and
                    type(coord["block_nonce"]) is int and coord["block_nonce"] >= 0 and
                    isinstance(coord["block_hash"], str) and HEX64.fullmatch(coord["block_hash"]),
                    "transaction block coordinate missing")
        flows.append(dict(flow, **coord))
    return dict(plan, flows=flows)


def capture_one(plan, world, coordinates, install_root, proc_root=Path("/proc"), now=None,
                hz=None):
    require(plan["schema"] == 2 and world in WORLDS, "sequential world differs")
    installed = verify_installed(plan, world, install_root)
    start_file = Path(install_root) / "WORLD_START.json"
    require(start_file.is_file() and not start_file.is_symlink(), "world start receipt missing")
    start_receipt = parse_json(start_file.read_bytes())
    restart_file = Path(install_root) / "OBSERVER_RESTART.json"
    require(restart_file.is_file() and not restart_file.is_symlink(),
            "declared observer restart receipt missing")
    restart_receipt = parse_json(restart_file.read_bytes())
    before = verify_world_clock(start_receipt, world, installed["binary_sha256"],
                                proc_root, now, hz, restart_receipt, plan["restart_observer"],
                                install_root)
    observed = observed_plan(plan, coordinates)
    record = {"world": world, "input_set_sha256": validate_plan(plan),
              "coordinates": coordinates, "installed": installed,
              "world_start_receipt": start_receipt,
              "observer_restart_receipt": restart_receipt,
              "responses": fetch_world(plan["worlds"][world]["api"], requests_for(observed))}
    after = verify_world_clock(start_receipt, world, installed["binary_sha256"],
                               proc_root, now, hz, restart_receipt, plan["restart_observer"],
                               install_root)
    record["world_elapsed_seconds"] = after["elapsed_seconds"]
    require(after["elapsed_seconds"] >= before["elapsed_seconds"],
            "world clock moved backwards")
    validate_one(plan, record)
    return record


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError("API redirect refused")


def fetch_world(base, requests):
    loopback_base(base)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    result = {}
    for key, (method, path, body) in requests.items():
        request = Request(base + path, data=body, method=method,
                          headers={"Content-Type": "application/json"} if body else {})
        with opener.open(request, timeout=15) as response:
            require(response.geturl() == base + path and response.status == 200,
                    "API origin, path or status differs")
            raw = response.read(64 * 1024 * 1024 + 1)
        require(len(raw) <= 64 * 1024 * 1024, "API response exceeds capture bound")
        result[key] = raw.hex()
    return result


def block_transaction_hashes(block):
    miniblocks = block.get("miniBlocks")
    require(isinstance(miniblocks, list), "block miniblocks missing")
    rows = []
    for miniblock in miniblocks:
        require(isinstance(miniblock, dict) and isinstance(miniblock.get("transactions", []), list),
                "block miniblock transaction list malformed")
        rows.extend(miniblock.get("transactions", []))
    return [row if isinstance(row, str) else row.get("hash") if isinstance(row, dict) else None
            for row in rows]


def validate_response(key, response, plan):
    require(isinstance(response, str) and re.fullmatch(r"(?:[0-9a-f]{2})+", response),
            f"{key}: raw API bytes missing")
    response = parse_json(bytes.fromhex(response))
    require(isinstance(response, dict) and response.get("code") == "successful" and
            response.get("error") in (None, "") and isinstance(response.get("data"), dict),
            f"{key}: successful API response missing")
    data = response["data"]
    if key.startswith("final_account."):
        account = data.get("account")
        require(isinstance(account, dict) and account.get("address") == key.split(".", 1)[1]
                and "balance" in account, f"{key}: finalized balance missing")
        return
    flow = next(item for item in plan["flows"] if key.startswith(item["id"] + "."))
    if key.endswith(".transaction"):
        tx = data.get("transaction")
        require(isinstance(tx, dict) and tx.get("hash") == flow["tx_hash"] and
                isinstance(tx.get("blockHash"), str) and HEX64.fullmatch(tx["blockHash"]) and
                "gasUsed" in tx and "fee" in tx and "smartContractResults" in tx and
                "logs" in tx and "receipt" in tx and
                ("refund" in tx or "initiallyPaidFee" in tx or
                 isinstance(tx["receipt"], dict) and "value" in tx["receipt"]),
                f"{key}: transaction or ordinary fee/result fields missing")
    elif key.endswith(".block"):
        block = data.get("block")
        require(isinstance(block, dict) and isinstance(block.get("stateRootHash"), str) and
                block["stateRootHash"] and block.get("nonce") == flow["block_nonce"],
                f"{key}: block nonce or state root missing")
        require(isinstance(block.get("hash"), str) and HEX64.fullmatch(block["hash"]) and
                block_transaction_hashes(block).count(flow["tx_hash"]) == 1,
                f"{key}: signed transaction absent from block")
    elif key.endswith(".query"):
        require(isinstance(data.get("data"), dict), f"{key}: VM query result missing")
    elif key.endswith(".account"):
        require(isinstance(data.get("account"), dict) and
                data["account"].get("address") == ESDT_SC_ADDRESS,
                f"{key}: system-contract account identity missing")
    elif key.endswith(".status"):
        require(isinstance(data.get("metrics"), dict), f"{key}: node status missing")


def validate_one(plan, record):
    require(isinstance(record, dict) and set(record) ==
            {"world", "input_set_sha256", "coordinates", "responses", "installed",
             "world_start_receipt", "observer_restart_receipt", "world_elapsed_seconds"} and
            record["world"] in WORLDS and
            record["input_set_sha256"] == validate_plan(plan),
            "sequential world or input set differs")
    installed = record["installed"]
    require(isinstance(installed, dict) and set(installed) ==
            {"installed_inputs_sha256", "common_inputs_sha256", "binary_sha256",
             "seed_binary_sha256"} and
            installed["installed_inputs_sha256"] ==
            plan["installed_inputs_sha256"][record["world"]] and
            installed["common_inputs_sha256"] == plan["common_inputs_sha256"] and
            all(isinstance(value, str) and HEX64.fullmatch(value)
                for value in installed.values()) and
            isinstance(record["world_start_receipt"], dict) and
            record["world_start_receipt"].get("world") == record["world"] and
            isinstance(record["observer_restart_receipt"], dict) and
            record["observer_restart_receipt"].get("role") == plan["restart_observer"] and
            record["observer_restart_receipt"].get("world") == record["world"] and
            type(record["world_elapsed_seconds"]) in (int, float) and
            0 <= record["world_elapsed_seconds"] < 600,
            "sequential installed inputs or world lifetime differs")
    observed = observed_plan(plan, record["coordinates"])
    responses = record["responses"]
    require(isinstance(responses, dict) and set(responses) == set(requests_for(observed)),
            "sequential response census differs")
    for key, response in responses.items():
        validate_response(key, response, observed)
    for flow in observed["flows"]:
        if flow["id"] == "contract_config_query":
            continue
        stem = flow["id"]
        tx = parse_json(bytes.fromhex(responses[stem + ".transaction"]))["data"]["transaction"]
        block = parse_json(bytes.fromhex(responses[stem + ".block"]))["data"]["block"]
        require(tx["blockHash"] == block["hash"] == flow["block_hash"],
                f"{record['world']}: observed transaction/block coordinate differs")


def semantic_response(key, response):
    """Compare every retained output byte after explicit temporal exclusions."""
    document = parse_json(bytes.fromhex(response))
    payload = document["data"]
    if key.endswith(".status"):
        metrics = dict(payload["metrics"])
        for field in SEQUENTIAL_EXCLUSIONS["status.metrics"]:
            metrics.pop(field, None)
        payload = dict(payload, metrics=metrics)
    elif key.endswith(".transaction"):
        tx = dict(payload["transaction"])
        for field in SEQUENTIAL_EXCLUSIONS["transaction"]:
            tx.pop(field, None)
        if isinstance(tx.get("smartContractResults"), list):
            results = []
            for result in tx["smartContractResults"]:
                require(isinstance(result, dict), "SCR output malformed")
                result = dict(result)
                for field in SEQUENTIAL_EXCLUSIONS["smartContractResult"]:
                    result.pop(field, None)
                results.append(result)
            tx["smartContractResults"] = results
        payload = dict(payload, transaction=tx)
    elif key.endswith(".block"):
        block = dict(payload["block"])
        for field in SEQUENTIAL_EXCLUSIONS["block"]:
            block.pop(field, None)
        payload = dict(payload, block=block)
    return canonical(dict(document, data=payload))


def compare_sequential(plan, captures):
    require(plan["schema"] == 2 and isinstance(captures, dict) and
            set(captures) == set(WORLDS), "missing or extra sequential world")
    bind_transactions(plan)
    for world in WORLDS:
        require(captures[world].get("world") == world, "sequential world label differs")
        validate_one(plan, captures[world])
    keys = set(captures[WORLDS[0]]["responses"])
    semantic_hashes = {world: {} for world in WORLDS}
    raw_hashes = {world: {} for world in WORLDS}
    for key in sorted(keys):
        expected = None
        for world in WORLDS:
            raw = captures[world]["responses"][key]
            raw_hashes[world][key] = digest(bytes.fromhex(raw))
            stable = semantic_response(key, raw)
            if stable is None:
                continue
            semantic_hashes[world][key] = digest(stable)
            if expected is None:
                expected = stable
            else:
                require(stable == expected, f"ordinary parity differs: {key}: upstream vs {world}")
    return {"schema": 2, "status": "PASS", "input_set_sha256": validate_plan(plan),
            "collector_sha256": digest(Path(__file__).read_bytes()),
            "candidate": {key: plan[key] for key in
                          ("upstream_commit", "node_commit", "deploy_commit")},
            "semantic_response_sha256": semantic_hashes, "raw_response_sha256": raw_hashes,
            "excluded": SEQUENTIAL_EXCLUSIONS,
            "exclusion_reasons": SEQUENTIAL_EXCLUSION_REASONS}


def write_seal(output, members):
    output = Path(output)
    require(not output.exists(), "output path already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ordinary-worlds-", dir=output.parent) as tmp:
        stage = Path(tmp)
        for name, raw in members.items():
            (stage / name).write_bytes(raw)
        (stage / "SHA256SUMS").write_text(
            "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(members.items())),
            encoding="utf-8")
        os.rename(stage, output)


def seal_one(output, plan, record):
    validate_one(plan, record)
    write_seal(output, {"PLAN.json": canonical(plan) + b"\n",
                        "WORLD.json": canonical(record) + b"\n"})


def read_one(directory, plan):
    directory = Path(directory)
    require(directory.is_dir() and not directory.is_symlink() and
            {item.name for item in directory.iterdir()} ==
            {"PLAN.json", "WORLD.json", "SHA256SUMS"},
            "sequential world seal missing or extra member")
    members = {name: directory / name for name in ("PLAN.json", "WORLD.json")}
    require(all(path.is_file() and not path.is_symlink() for path in members.values()),
            "sequential world member differs")
    expected = "".join(f"{digest(path.read_bytes())}  {name}\n"
                       for name, path in sorted(members.items()))
    sums = directory / "SHA256SUMS"
    require(sums.is_file() and not sums.is_symlink() and sums.read_text() == expected and
            members["PLAN.json"].read_bytes() == canonical(plan) + b"\n",
            "sequential world seal or common plan differs")
    record = parse_json(members["WORLD.json"].read_bytes())
    validate_one(plan, record)
    return record


def seal_sequential(output, plan, captures):
    result = compare_sequential(plan, captures)
    members = {"PLAN.json": canonical(plan) + b"\n",
               "COMPARISON.json": canonical(result) + b"\n"}
    members.update({world.upper() + ".json": canonical(captures[world]) + b"\n"
                    for world in WORLDS})
    write_seal(output, members)
    return result


def compare(plan, captures):
    input_hash = validate_plan(plan)
    bind_transactions(plan)
    expected = set(requests_for(plan))
    require(isinstance(captures, dict) and set(captures) == set(WORLDS),
            "missing or extra world capture")
    encoded = {}
    for name in WORLDS:
        record = captures[name]
        require(isinstance(record, dict) and record.get("world") == name and
                record.get("input_set_sha256") == input_hash and
                isinstance(record.get("responses"), dict) and
                set(record["responses"]) == expected,
                f"{name}: input set or response census differs")
        encoded[name] = {}
        for key, response in record["responses"].items():
            validate_response(key, response, plan)
            encoded[name][key] = bytes.fromhex(response)
        for flow in plan["flows"]:
            if flow["id"] == "contract_config_query":
                continue
            stem = flow["id"]
            tx = parse_json(encoded[name][stem + ".transaction"])["data"]["transaction"]
            block = parse_json(encoded[name][stem + ".block"])["data"]["block"]
            require(tx["blockHash"] == block["hash"],
                    f"{name}: transaction and block identity differ")
    for key in sorted(expected):
        reference = encoded[WORLDS[0]][key]
        for name in WORLDS[1:]:
            require(encoded[name][key] == reference,
                    f"ordinary parity differs: {key}: upstream vs {name}")
    return {"schema": 1, "status": "PASS", "input_set_sha256": input_hash,
            "collector_sha256": digest(Path(__file__).read_bytes()),
            "candidate": {key: plan[key] for key in
                          ("upstream_commit", "node_commit", "deploy_commit")},
            "response_sha256": {name: {key: digest(raw) for key, raw in sorted(encoded[name].items())}
                                for name in WORLDS}}


def seal(output, plan, captures):
    result = compare(plan, captures)
    output = Path(output)
    require(not output.exists(), "output path already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ordinary-worlds-", dir=output.parent) as tmp:
        stage = Path(tmp)
        members = {"PLAN.json": canonical(plan) + b"\n",
                   "COMPARISON.json": canonical(result) + b"\n"}
        for name in WORLDS:
            members[name.upper() + ".json"] = canonical(captures[name]) + b"\n"
        for name, raw in members.items():
            (stage / name).write_bytes(raw)
        sums = "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(members.items()))
        (stage / "SHA256SUMS").write_text(sums, encoding="utf-8")
        os.rename(stage, output)
    return result


def main(argv):
    require(len(argv) in (4, 5, 6, 7) and argv[0] in
            ("collect", "compare", "collect-one", "compare-sequential", "record-world-start",
             "record-observer-restart", "cleanup-private"),
            "usage: y15_ordinary_worlds.py collect|compare PLAN SOURCE OUTPUT | "
            "record-world-start PLAN WORLD INSTALL_ROOT ROLE_PIDS | "
            "record-observer-restart PLAN WORLD INSTALL_ROOT ROLE NEW_PID STOP_UNIX | "
            "collect-one PLAN WORLD COORDINATES INSTALL_ROOT OUTPUT | "
            "compare-sequential PLAN WORLD_ROOT OUTPUT | "
            "cleanup-private PLAN WORLD INSTALL_ROOT OUTPUT")
    mode, plan_file = argv[:2]
    plan = parse_json(Path(plan_file).read_bytes())
    input_hash = validate_plan(plan)
    bind_transactions(plan)
    if mode == "record-world-start":
        require(len(argv) == 5 and plan["schema"] == 2,
                "record-world-start requires sequential plan")
        _, _, world, install_root, role_pids_file = argv
        receipt = record_world_start(plan, world, install_root,
                                     parse_json(Path(role_pids_file).read_bytes()))
        print(json.dumps({"world": world, "roster_sha256": digest(canonical(receipt))},
                         sort_keys=True))
        return
    if mode == "cleanup-private":
        require(len(argv) == 5 and plan["schema"] == 2,
                "cleanup-private requires sequential plan")
        _, _, world, install_root, output = argv
        print(json.dumps(cleanup_private(plan, world, install_root, output), sort_keys=True))
        return
    if mode == "record-observer-restart":
        require(len(argv) == 7 and plan["schema"] == 2,
                "record-observer-restart requires sequential plan")
        _, _, world, install_root, role, new_pid, stop_unix = argv
        receipt = record_observer_restart(plan, world, install_root, role,
                                          int(new_pid), float(stop_unix))
        print(json.dumps({"world": world, "restart_sha256": digest(canonical(receipt))},
                         sort_keys=True))
        return
    if mode == "collect-one":
        require(len(argv) == 6 and plan["schema"] == 2, "collect-one requires sequential plan")
        _, _, world, coord_file, install_root, output = argv
        coordinates = parse_json(Path(coord_file).read_bytes())
        seal_one(output, plan, capture_one(plan, world, coordinates, install_root))
        print(json.dumps({"world": world, "input_set_sha256": input_hash}, sort_keys=True))
        return
    require(len(argv) == 4, "usage: mode PLAN SOURCE OUTPUT")
    _, _, fixture_dir, output = argv
    if mode == "compare-sequential":
        require(plan["schema"] == 2, "compare-sequential requires sequential plan")
        base = Path(fixture_dir)
        captures = {world: read_one(base / world, plan) for world in WORLDS}
        print(json.dumps(seal_sequential(output, plan, captures), sort_keys=True))
        return
    require(plan["schema"] == 1, "legacy mode requires concurrent plan")
    if mode == "collect":
        require(fixture_dir == "-", "collect takes '-' as fixture argument")
        requests = requests_for(plan)
        captures = {name: {"world": name, "input_set_sha256": input_hash,
                           "responses": fetch_world(plan["worlds"][name]["api"], requests)}
                    for name in WORLDS}
    else:
        base = Path(fixture_dir)
        captures = {name: parse_json((base / (name + ".json")).read_bytes())
                    for name in WORLDS}
    print(json.dumps(seal(output, plan, captures), sort_keys=True))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise SystemExit("ordinary capture refused: " + str(error)) from None
