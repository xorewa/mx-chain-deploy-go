#!/usr/bin/env python3
"""Offline, separate funded Y01 assembly stage and native-tuple seal.

The staging directory has no valid manifest until a native fresh-genesis
inventory for the funded genesis is supplied and independently checked.
OP01's package, selected inventory and builder are never modified.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import os
import tomllib

HERE = Path(__file__).resolve().parent
BUDGET_SHA = "2d89373ec468bdd1db2811070137cedcfe9f4b64a684c6b2f0f89bc02c5144d8"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
CONFIGS = {"nodesSetup.json", "genesis.json", "profile.json", "release.json",
           "drwa-synthetic-inputs.json", "initial-programme.bin",
           "deployment-identity.bin", "drwa.toml", "config_validator.toml",
           "config_observer.toml"}
CANONICAL_NAMES = {"main", "epochs", "rounds", "economics", "ratings", "overlay", "profile"}
CANONICAL_TOOL_FILES = {"cmd/drwasoakcanonicalverify/main.go",
                        "cmd/drwasoakcanonicalverify/main_test.go",
                        "process/drwa/qualSoakCanonicalVerify.go",
                        "process/drwa/qualSoakCanonicalVerify_test.go"}


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    item = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(item)
    return item


funding = load("y01_assembly_funding", "y01_soak_funding.py")
runtime = load("y01_assembly_runtime", "y01_soak_runtime.py")
records = load("y01_assembly_records", "op01-record-common.py")
first_plan = load("y01_assembly_first_plan", "y01_soak_first_plan.py")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seal(raw):
    return {"sha256": sha(raw), "bytes": len(raw)}


def file(root, name):
    need(type(name) is str and name and not name.startswith("/") and
         ".." not in Path(name).parts, "assembly member path differs")
    path = root / name
    need(path.is_file() and not path.is_symlink(), "assembly member missing: " + name)
    return path.read_bytes()


def check_budget(raw, economics, selection):
    need(sha(raw) == BUDGET_SHA, "cited BUDGET_BOUND seal differs")
    budget = json.loads(raw)
    bound = funding.bound(economics, json.loads(selection))
    need(budget.get("schema") == "y01-soak-bound-proposal-v1" and
         budget.get("source_sha256", {}).get("sealed_a1_credits_json") == funding.A1_SHA and
         budget.get("all_calls") == 19 and budget.get("post_01d_calls") == 15 and
         budget.get("max_gas_limit_per_tx") == bound["gas_limit"] and
         budget.get("min_gas_price") == bound["gas_price"] and
         budget.get("per_call_initial_reserve_atomic") == bound["per_call_reserve"] and
         budget.get("all_calls_worst_reserve_atomic") == bound["all_gas_reserve"] and
         budget.get("post_01d_worst_reserve_atomic") == bound["post_gas_reserve"] and
         budget.get("registration_value_atomic") == bound["registration_value"] and
         budget.get("account_1_18_calls_plus_value_worst_atomic") == bound["issuer_required"] and
         budget.get("account_1_shortfall_atomic") == bound["issuer_topup"] and
         budget.get("proposed_soak_only_account_1_balance_atomic") == bound["issuer_required"],
         "cited payer bound differs")
    return budget


def prepare(base, staged, expected_manifest_sha256, budget_raw):
    """Copy a sealed A1 candidate, then add the exact separate soak top-up."""
    base, staged = Path(base), Path(staged)
    raw = file(base, "manifest.json")
    need(type(expected_manifest_sha256) is str and HEX64.fullmatch(expected_manifest_sha256) and
         sha(raw) == expected_manifest_sha256 and not staged.exists() and
         not staged.is_symlink(), "base candidate seal or destination differs")
    original = runtime.selected_manifest(base, raw)
    package = base / "package"
    need(original.get("schema") == "f3-sealed-localnet-manifest-v1" and
         original.get("package_root") == str(package) and
         type(original.get("members")) is dict and
         "soak/funding.json" not in original["members"] and
         original.get("y01_soak_funding") is None,
         "base candidate is not an unmodified A1-funded stage")
    for name, expected in original["members"].items():
        need(type(name) is str and not name.startswith("/") and ".." not in Path(name).parts and
             seal(file(package, name)) == expected,
             "base candidate member seal differs")
    need(not (package / "soak/funding.json").exists(), "base soak funding already installed")
    selection = file(package, "p7/a1-genesis-credits.json")
    economics = file(package, "node/config/economics.toml")
    check_budget(budget_raw, economics, selection)
    tup = json.loads(file(package, "p7/op01-node-tuple.json"))
    need(tup.get("config_sha256", {}).get("genesis.json") ==
         sha(file(package, "node/config/genesis.json")), "base native tuple differs")
    release = json.loads(file(package, "node/config/release.json"))
    need(original.get("node", {}).get("commit") ==
         release.get("native_source", {}).get("node", {}).get("commit") and
         original.get("frozen_operator", {}).get("canonical_deploy_commit") ==
         release.get("native_source", {}).get("deploy", {}).get("commit"),
         "base Node/Deploy source differs")
    shutil.copytree(base, staged, symlinks=True)
    target = staged / "package"
    # The soak override binds absolute staged member paths; update only those
    # exact source-package references and reseal at finalize.
    override = target / "local-overrides.sh"
    before = override.read_text()
    old = str(package)
    need(before.count(old) == 2, "base runtime member paths differ")
    override.write_text(before.replace(old, str(target)))
    record = funding.apply(target)
    need(record["issuer_required"] ==
         json.loads(budget_raw)["proposed_soak_only_account_1_balance_atomic"],
         "funded payer differs from cited budget")
    (staged / "manifest.json").unlink()
    (staged / "Y01_BASE_MANIFEST.json").write_bytes(raw)
    (target / "soak/budget-bound.json").write_bytes(budget_raw)
    preparation = {"schema": "y01-soak-funded-stage-v1",
                   "status": "AWAITING_NATIVE_FRESH_GENESIS; NO SEND",
                   "base_manifest_sha256": sha(raw), "budget_sha256": sha(budget_raw),
                   "funding_sha256": sha(file(target, "soak/funding.json")),
                   "funded_genesis_sha256": sha(file(target, "node/config/genesis.json")),
                   "node_commit": original["node"]["commit"],
                   "deploy_commit": original["frozen_operator"]["canonical_deploy_commit"]}
    (staged / "Y01_PREPARE.json").write_text(json.dumps(preparation, sort_keys=True) + "\n")
    return preparation


def stage_canonical(staged, node_worktree, config_members):
    """Build the tag-only verifier from a clean descendant of the frozen Node.

    The only differences permitted after the candidate commit are the three
    qualification files; neither production Node nor OP01 is rebuilt here.
    """
    staged, node_worktree = Path(staged), Path(node_worktree)
    prep = json.loads(file(staged, "Y01_PREPARE.json"))
    package = staged / "package"
    need(prep.get("status") == "AWAITING_NATIVE_FRESH_GENESIS; NO SEND" and
         not (staged / "manifest.json").exists() and
         type(config_members) is dict and set(config_members) == CANONICAL_NAMES and
         node_worktree.is_dir(), "canonical stage inputs absent")
    base = runtime.selected_manifest(staged, file(staged, "Y01_BASE_MANIFEST.json"), 'Y01_BASE_MANIFEST.json')
    funding_record = json.loads(file(package, "soak/funding.json"))
    for name, member in config_members.items():
        need(type(member) is str and member.startswith("node/config/") and
             member in base.get("members", {}) and
             (sha(file(package, member)) == funding_record.get("economics_sha256")
              if member == "node/config/economics.toml" else
              seal(file(package, member)) == base["members"][member]),
             "canonical effective config member differs: " + name)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=node_worktree,
                          capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain"], cwd=node_worktree,
                            capture_output=True, text=True, timeout=10, check=True).stdout
    signature = subprocess.run(["git", "log", "-1", "--format=%G?"], cwd=node_worktree,
                               capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", prep["node_commit"], head],
                              cwd=node_worktree, capture_output=True, timeout=10, check=False)
    changed = subprocess.run(["git", "diff", "--name-only", prep["node_commit"] + ".." + head],
                             cwd=node_worktree, capture_output=True, text=True, timeout=10,
                             check=True).stdout.splitlines()
    need(HEX40.fullmatch(head) and head != prep["node_commit"] and status == "" and
         signature == "G" and ancestor.returncode == 0 and
         set(changed) == CANONICAL_TOOL_FILES,
         "tag-only Node source is not a signed candidate descendant")
    main = tomllib.loads(file(package, config_members["main"]).decode())
    selected = json.loads(file(package, config_members["profile"]))
    chain_id = main.get("GeneralSettings", {}).get("ChainID")
    trie_depth = main.get("StateTriesConfig", {}).get("MaxStateTrieLevelInMemory")
    byte_limit = selected.get("initial_programme_limits", {}).get("AggregateBytes")
    need(type(chain_id) is str and chain_id == "local-testnet" and
         type(trie_depth) is int and trie_depth > 0 and
         type(byte_limit) is int and 0 < byte_limit <= 1048576,
         "native canonical evidence limits absent")
    target = package / "soak/drwasoakcanonicalverify"
    need(not target.exists() and not target.is_symlink(), "canonical verifier already staged")
    target.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOMAXPROCS="4")
    subprocess.run(["nice", "-n", "15", "go", "build", "-tags", "drwa_soak_qualification",
                    "-o", str(target), "./cmd/drwasoakcanonicalverify"],
                   cwd=node_worktree, env=env, timeout=1800, check=True)
    need(target.is_file() and not target.is_symlink() and os.access(target, os.X_OK) and
         target.stat().st_size > 0,
         "tag-only Node verifier build absent")
    profile = {"scope": "entry329-installed-v1", "chain_id": chain_id,
               "support": {"ProcessorV1": False, "RelayedV3": True,
                           "RegisterMetaESDTPath": False},
               "byte_limit": byte_limit, "trie_depth": trie_depth,
               "op01_manifest_sha256": prep["base_manifest_sha256"],
               "tool_source_commit": head, "command_sha256": sha(target.read_bytes()),
               "config_members": config_members}
    profile_path = package / "soak/canonical-profile.json"
    need(not profile_path.exists() and not profile_path.is_symlink(),
         "canonical profile already staged")
    profile_path.write_text(json.dumps(profile, sort_keys=True) + "\n")
    return profile


def finalize(staged, native, execution=None):
    """Seal only after native fresh-genesis hashes/identity name funded bytes."""
    staged = Path(staged)
    package = staged / "package"
    prep = json.loads(file(staged, "Y01_PREPARE.json"))
    base_raw = file(staged, "Y01_BASE_MANIFEST.json")
    base = runtime.selected_manifest(staged, base_raw, 'Y01_BASE_MANIFEST.json')
    need(prep.get("schema") == "y01-soak-funded-stage-v1" and
         prep.get("status") == "AWAITING_NATIVE_FRESH_GENESIS; NO SEND" and
         prep.get("base_manifest_sha256") == sha(base_raw) and
         prep.get("budget_sha256") == BUDGET_SHA and
         prep.get("funding_sha256") == sha(file(package, "soak/funding.json")) and
         prep.get("funded_genesis_sha256") == sha(file(package, "node/config/genesis.json")) and
         not (staged / "manifest.json").exists(),
         "funded stage or one-time seal differs")
    need(type(native) is dict and native.get("schema") == "y01-native-fresh-genesis-v1" and
         native.get("genesis_sha256") == prep["funded_genesis_sha256"] and
         type(native.get("genesis_shard_hashes")) is dict and
         set(native["genesis_shard_hashes"]) == {"0", "1", "2"} and
         all(type(x) is str and HEX64.fullmatch(x) for x in native["genesis_shard_hashes"].values()) and
         type(native.get("genesis_meta_hash")) is str and HEX64.fullmatch(native["genesis_meta_hash"]) and
         type(native.get("domain_hex")) is str and HEX64.fullmatch(native["domain_hex"]),
         "native funded genesis inventory differs")
    identity = records.fields(file(package, "node/config/deployment-identity.bin"), 6)
    need(identity[:3] == [b"DRWA/DEPLOYMENT-IDENTITY/v1", b"local-testnet", bytes(4)] and
         hashlib.blake2b(identity[3], digest_size=32).digest() == identity[4] and
         identity[4].hex() == native["genesis_meta_hash"] and
         identity[5].hex() == native["domain_hex"],
         "native funded deployment identity differs")
    selected = json.loads(file(package, "p7/op01-node-tuple.json"))
    selected["config_sha256"] = {name: sha(file(package, "node/config/" + name))
                                 for name in CONFIGS}
    selected.update(genesis_meta_hash=native["genesis_meta_hash"],
                    genesis_shard_hash=native["genesis_shard_hashes"]["1"],
                    all_genesis_shard_hashes=native["genesis_shard_hashes"],
                    domain_hex=native["domain_hex"])
    release = json.loads(file(package, "node/config/release.json"))
    need(selected.get("source_tuple") == release.get("native_source") and
         selected.get("binary_members") == release.get("binary_members") and
         selected.get("node_commit") == prep["node_commit"],
         "native source tuple differs")
    (package / "p7/op01-node-tuple.json").write_text(json.dumps(selected, sort_keys=True) + "\n")
    (package / "p7/op01-genesis-hashes.json").write_text(json.dumps(native, sort_keys=True) + "\n")
    names = set(base["members"]) | {"soak/funding.json", "soak/budget-bound.json",
                                    "p7/op01-genesis-hashes.json"}
    if execution is not None:
        need(type(execution) is dict and set(execution) == {"materials", "first_steps"} and
             not any((package / name).exists() for name in
                     ("soak/first-materials.json", "soak/first-steps.json",
                      "soak/op01-four-step.json")),
             "candidate execution material already staged or differs")
        materials = execution["materials"]
        first_steps = execution["first_steps"]
        generated = first_plan.build(
            json.loads(file(package, "p7/op01-four-step.json")), materials,
            json.loads(file(package, "p7/op01-f5-r1-selection.json")),
            file(package, "node/config/initial-programme.bin"),
            file(package, "p7/op01-node-tuple.json"), selected,
            json.loads(file(package, "soak/funding.json")), first_steps)
        for name, value in (("soak/first-materials.json", materials),
                            ("soak/first-steps.json", first_steps),
                            ("soak/op01-four-step.json", generated)):
            (package / name).write_text(json.dumps(value, sort_keys=True) + "\n")
            names.add(name)
    canonical_path = package / "soak/canonical-profile.json"
    canonical_binary = package / "soak/drwasoakcanonicalverify"
    need(canonical_path.exists() == canonical_binary.exists(),
         "tag-only canonical profile/binary incomplete")
    canonical_profile = None
    if canonical_path.exists():
        canonical_profile = json.loads(file(package, "soak/canonical-profile.json"))
        need(canonical_profile.get("op01_manifest_sha256") == prep["base_manifest_sha256"] and
             canonical_profile.get("command_sha256") == sha(file(package, "soak/drwasoakcanonicalverify")) and
             HEX40.fullmatch(canonical_profile.get("tool_source_commit", "")),
             "tag-only canonical source/profile differs")
        names |= {"soak/canonical-profile.json", "soak/drwasoakcanonicalverify"}
    members = {name: seal(file(package, name)) for name in sorted(names)}
    funding_record = funding.verify(package, members)
    selection = runtime.validate_sealed_selection(package, members)
    result = dict(base)
    result.update(package_root=str(package), members=members,
                  y01_soak_funding=funding_record, y01_soak_runtime=selection,
                  y01_soak_budget_sha256=BUDGET_SHA,
                  y01_soak_native_inventory_sha256=members["p7/op01-genesis-hashes.json"]["sha256"])
    if canonical_profile is not None:
        result["soak_canonical"] = canonical_profile
    need(result.get("node", {}).get("commit") == prep["node_commit"] and
         result.get("frozen_operator", {}).get("canonical_deploy_commit") == prep["deploy_commit"] and
         result.get("clock", {}).get("genesis_start") == selected.get("genesis_start"),
         "frozen tuple launch coordinate differs")
    if 'public_path_resolver_sha256' in result:
        resolver = staged / 'public_manifest_paths.py'
        spec = importlib.util.spec_from_file_location('y01_public_projection', resolver)
        paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
        result = paths.public_manifest(result, staged)
    raw = (json.dumps(result, sort_keys=True) + "\n").encode()
    (staged / "manifest.json").write_bytes(raw)
    digest = sha(raw)
    verify(staged, digest)
    return digest


def verify(staged, expected_manifest_sha256):
    staged = Path(staged)
    raw = file(staged, "manifest.json")
    need(type(expected_manifest_sha256) is str and HEX64.fullmatch(expected_manifest_sha256) and
         sha(raw) == expected_manifest_sha256, "frozen soak manifest differs")
    manifest = runtime.selected_manifest(staged, raw)
    package = staged / "package"
    need(manifest.get("package_root") == str(package) and
         manifest.get("y01_soak_budget_sha256") == BUDGET_SHA and
         type(manifest.get("members")) is dict,
         "frozen soak package differs")
    for name, member in manifest["members"].items():
        need(seal(file(package, name)) == member, "frozen soak member differs")
    selected_execution = {"soak/first-materials.json", "soak/first-steps.json",
                          "soak/op01-four-step.json"}
    present = selected_execution & set(manifest["members"])
    need(not present or present == selected_execution,
         "candidate execution material seal incomplete")
    if present:
        selected = json.loads(file(package, "p7/op01-node-tuple.json"))
        rebuilt = first_plan.build(
            json.loads(file(package, "p7/op01-four-step.json")),
            json.loads(file(package, "soak/first-materials.json")),
            json.loads(file(package, "p7/op01-f5-r1-selection.json")),
            file(package, "node/config/initial-programme.bin"),
            file(package, "p7/op01-node-tuple.json"), selected,
            json.loads(file(package, "soak/funding.json")),
            json.loads(file(package, "soak/first-steps.json")))
        need(rebuilt == json.loads(file(package, "soak/op01-four-step.json")),
             "candidate executable OP01 plan differs")
    if "soak_canonical" in manifest:
        need(manifest["soak_canonical"] == json.loads(file(package, "soak/canonical-profile.json")) and
             manifest["soak_canonical"]["command_sha256"] ==
             members_sha(manifest, "soak/drwasoakcanonicalverify"),
             "frozen tag-only verifier differs")
        canonical_gate = load("y01_assembly_canonical_gate", "y01_soak_canonical_gate.py")
        canonical_gate.pinned_command(manifest, package,
                                      package / "soak/drwasoakcanonicalverify")
    need(manifest.get("y01_soak_funding") == funding.verify(package, manifest["members"]) and
         manifest.get("y01_soak_runtime") == runtime.validate_sealed_selection(package, manifest["members"]) and
         sha(file(package, "soak/budget-bound.json")) == BUDGET_SHA,
         "frozen soak funding or runtime differs")
    native = json.loads(file(package, "p7/op01-genesis-hashes.json"))
    selected = json.loads(file(package, "p7/op01-node-tuple.json"))
    identity = records.fields(file(package, "node/config/deployment-identity.bin"), 6)
    need(native.get("genesis_sha256") == sha(file(package, "node/config/genesis.json")) and
         manifest.get("y01_soak_native_inventory_sha256") ==
         sha(file(package, "p7/op01-genesis-hashes.json")) and
         set(selected.get("config_sha256", {})) == CONFIGS and
         all(selected["config_sha256"][name] == sha(file(package, "node/config/" + name))
             for name in CONFIGS) and
         selected.get("genesis_meta_hash") == native.get("genesis_meta_hash") == identity[4].hex() and
         selected.get("domain_hex") == native.get("domain_hex") == identity[5].hex() and
         selected.get("all_genesis_shard_hashes") == native.get("genesis_shard_hashes") and
         selected.get("genesis_shard_hash") == native.get("genesis_shard_hashes", {}).get("1") and
         selected.get("node_commit") == manifest.get("node", {}).get("commit") and
         selected.get("source_tuple") ==
         json.loads(file(package, "node/config/release.json")).get("native_source"),
         "frozen native inventory differs")
    return manifest


def members_sha(manifest, name):
    return manifest.get("members", {}).get(name, {}).get("sha256")


if __name__ == "__main__":
    raise SystemExit("Offline stage/seal library only: no signing or send path")
