"""Offline sequential collection with one reused loopback origin and fixed inputs."""

from contextlib import redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import y15_ordinary_worlds as worlds


FIXTURES = Path(__file__).parent / "testdata" / "y15_ordinary_worlds"
COMMON_BYTES = {
    "genesis": [("node/config/genesis.json", b"synthetic genesis\n"),
                ("node/config/genesisSmartContracts.json", b"synthetic genesis SC\n")],
    "keys": [(f"private/role-{n}.pem", f"synthetic key {n}\n".encode()) for n in range(12)],
    "configs": [("node/config/nodesSetup.json", b"synthetic nodes setup\n"),
                ("node/config/enableRounds.toml", b"synthetic rounds\n"),
                ("node/config/gasSchedules/gasScheduleV9.toml", b"synthetic gas\n")],
    "enable_epochs": [("node/config/enableEpochs.toml", b"synthetic epochs\n")],
    "prestate": [("inputs/prestate.json", b"synthetic prestate\n")],
}


def manifest_for(plan, world):
    payloads = {category: list(rows) for category, rows in COMMON_BYTES.items()}
    world_configs = [("node/config/config_validator.toml", world.encode()),
                     ("node/config/config_observer.toml", world.encode())]
    if world == "node_configured":
        world_configs.extend((name, ("synthetic " + name).encode())
                             for name in sorted(worlds.CONFIGURED_PATHS))
    payloads.update(binary=[("node/node", ("synthetic node " + world).encode())],
                    seed_binary=[("seednode/seednode", b"synthetic seed")],
                    world_configs=world_configs,
                    signed_transactions=[("inputs/signed-transactions.json",
                                          worlds.signed_input_bytes(plan))])
    members = {category: [{"path": path, "sha256": worlds.digest(raw)} for path, raw in rows]
               for category, rows in payloads.items()}
    return {"schema": 1, "world": world, "members": members}, payloads


def write_install(directory, plan, world):
    root = Path(directory)
    root.mkdir()
    manifest, payloads = manifest_for(plan, world)
    for rows in payloads.values():
        for name, raw in rows:
            member = root / name
            member.parent.mkdir(parents=True, exist_ok=True)
            member.write_bytes(raw)
    (root / "INSTALLED_INPUTS.json").write_bytes(worlds.canonical(manifest) + b"\n")
    return root, manifest


def fake_cmdline(install, role):
    kind, number = role.split("-")
    index = int(number)
    key_index = index if kind == "validator" else 11 - index
    return b"\0".join(value.encode() for value in (
        "./node", "-working-directory",
        str(Path(install).resolve() / "node_working_dirs" / f"{kind}{index}"),
        "-sk-index", str(key_index), "--nodes-setup-file",
        str(Path(install).resolve() / "node/config/nodesSetup.json"))) + b"\0"


def write_fake_proc(directory, manifest, install, boot=10000, ticks=1000, hz=100):
    root = Path(directory)
    root.mkdir()
    (root / "stat").write_text(f"btime {boot}\n")
    binary = ("synthetic node " + manifest["world"]).encode()
    for n in range(12):
        process = root / str(1000 + n)
        process.mkdir()
        (process / "stat").write_text(
            f"{1000+n} (node) " + " ".join(["S"] + ["0"] * 18 + [str(ticks)]) + "\n")
        (process / "exe").write_bytes(binary)
        (process / "cmdline").write_bytes(fake_cmdline(install, worlds.ROLES[n]))
    return root, {role: 1000 + n for n, role in enumerate(worlds.ROLES)}


def restart_fake_observer(proc, install, world="upstream", role="observer-2", new_pid=2000, new_ticks=2000):
    old_pid = 1000 + worlds.ROLES.index(role)
    shutil.rmtree(proc / str(old_pid))
    process = proc / str(new_pid)
    process.mkdir()
    (process / "stat").write_text(
        f"{new_pid} (node) " + " ".join(["S"] + ["0"] * 18 + [str(new_ticks)]) + "\n")
    (process / "exe").write_bytes(("synthetic node " + world).encode())
    (process / "cmdline").write_bytes(fake_cmdline(install, role))


def fixture_hash(signed, _):
    source = worlds.parse_json((FIXTURES / "plan.json").read_bytes())
    known = {worlds.canonical(worlds.parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))):
             flow["tx_hash"] for flow in source["flows"] if "encoded_transaction_hex" in flow}
    return known.get(worlds.canonical(signed), hashlib.sha256(worlds.canonical(signed)).hexdigest())


def sequential_fixture():
    original = worlds.parse_json((FIXTURES / "plan.json").read_bytes())
    plan = copy.deepcopy(original)
    plan["schema"] = 2
    plan["restart_observer"] = "observer-2"
    for world in worlds.WORLDS:
        plan["worlds"][world]["api"] = "http://127.0.0.1:10000"
    coordinates = {}
    for flow in plan["flows"]:
        if flow["id"] == "contract_config_query":
            coordinates[flow["id"]] = {"block_hash": flow.pop("block_hash")}
        else:
            coordinates[flow["id"]] = {"block_nonce": flow.pop("block_nonce")}
            raw = json.loads(bytes.fromhex(
                worlds.parse_json((FIXTURES / "upstream.json").read_bytes())
                ["responses"][flow["id"] + ".block"]))
            coordinates[flow["id"]]["block_hash"] = raw["data"]["block"]["hash"]
    plan["genesis_sha256"] = worlds.digest(COMMON_BYTES["genesis"][0][1])
    plan["enable_epochs_sha256"] = worlds.digest(COMMON_BYTES["enable_epochs"][0][1])
    plan["prestate_sha256"] = worlds.digest(COMMON_BYTES["prestate"][0][1])
    first_manifest, _ = manifest_for(plan, "upstream")
    plan["common_inputs_sha256"] = worlds.digest(worlds.canonical({
        key: first_manifest["members"][key] for key in worlds.COMMON_CATEGORIES}))
    plan["installed_inputs_sha256"] = {
        world: worlds.digest(worlds.canonical(manifest_for(plan, world)[0]) + b"\n")
        for world in worlds.WORLDS}
    captures = {}
    addresses = set()
    for flow in plan["flows"]:
        if "encoded_transaction_hex" in flow:
            signed = worlds.parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
            addresses.update((signed["sender"], signed["receiver"]))
    for world in worlds.WORLDS:
        old = worlds.parse_json((FIXTURES / (world + ".json")).read_bytes())
        responses = dict(old["responses"])
        for address in addresses:
            responses["final_account." + address] = worlds.canonical({
                "code": "successful", "data": {"account": {
                    "address": address, "balance": "1000000"}}}).hex()
        captures[world] = {"world": world, "input_set_sha256": worlds.validate_plan(plan),
                           "coordinates": copy.deepcopy(coordinates), "responses": responses,
                           "installed": {
                               "installed_inputs_sha256": plan["installed_inputs_sha256"][world],
                               "common_inputs_sha256": plan["common_inputs_sha256"],
                               "binary_sha256": worlds.digest(("synthetic node " + world).encode()),
                               "seed_binary_sha256": worlds.digest(b"synthetic seed")},
                           "world_start_receipt": {"schema": 1, "world": world,
                               "boot_unix": 10000, "clock_ticks_per_second": 100,
                               "roles": {role: {"pid": 1000+n, "start_ticks": 1000}
                                         for n, role in enumerate(worlds.ROLES)}},
                           "observer_restart_receipt": {"schema": 1, "world": world,
                               "role": "observer-2", "old_pid": 1010,
                               "old_start_ticks": 1000, "stop_unix": 10015,
                               "new_pid": 2000, "new_start_ticks": 2000},
                           "world_elapsed_seconds": 20.0}
    return plan, coordinates, captures


class SequentialWorldsTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(worlds, "native_original_hash", side_effect=fixture_hash)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_collect_one_then_compare_three_sealed_worlds(self):
        plan, coordinates, captures = sequential_fixture()
        self.assertEqual(len({plan["worlds"][w]["api"] for w in worlds.WORLDS}), 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_file = root / "plan.json"
            plan_file.write_bytes(worlds.canonical(plan) + b"\n")
            coord_file = root / "coordinates.json"
            coord_file.write_bytes(worlds.canonical(coordinates) + b"\n")
            for world in worlds.WORLDS:
                install, manifest = write_install(root / (world + "-install"), plan, world)
                proc, role_pids = write_fake_proc(root / (world + "-proc"), manifest, install)
                worlds.record_world_start(plan, world, install, role_pids, proc,
                                          now=10020, hz=100)
                restart_fake_observer(proc, install, world)
                worlds.record_observer_restart(plan, world, install, "observer-2", 2000,
                                               10015, proc, now=10030, hz=100)
                with mock.patch.object(worlds, "fetch_world",
                                       return_value=captures[world]["responses"]) as fetch, \
                        redirect_stdout(io.StringIO()):
                    record = worlds.capture_one(plan, world, coordinates, install, proc,
                                                now=10030, hz=100)
                    worlds.seal_one(root / world, plan, record)
                self.assertEqual(fetch.call_args.args[0], "http://127.0.0.1:10000")
                self.assertEqual(worlds.read_one(root / world, plan), captures[world])
            with redirect_stdout(io.StringIO()):
                worlds.main(["compare-sequential", str(plan_file), str(root),
                             str(root / "comparison")])
            result = worlds.parse_json((root / "comparison" / "COMPARISON.json").read_bytes())
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["input_set_sha256"], worlds.validate_plan(plan))
            self.assertEqual(len(result["semantic_response_sha256"]), 3)
            self.assertIn("post_restart_transfer.status",
                          result["semantic_response_sha256"]["upstream"])

    def test_one_byte_semantic_difference_refused(self):
        plan, _, captures = sequential_fixture()
        key = "esdt_transfer.transaction"
        raw = bytes.fromhex(captures["node_configured"]["responses"][key])
        changed = raw.replace(b'"gasUsed":1234', b'"gasUsed":1235')
        self.assertEqual(sum(a != b for a, b in zip(raw, changed)), 1)
        captures["node_configured"]["responses"][key] = changed.hex()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "comparison"
            with self.assertRaisesRegex(ValueError, "ordinary parity differs: esdt_transfer.transaction"):
                worlds.seal_sequential(output, plan, captures)
            self.assertFalse(output.exists())

    def test_missing_world_or_changed_seal_refused(self):
        plan, _, captures = sequential_fixture()
        with self.assertRaisesRegex(ValueError, "missing or extra sequential world"):
            worlds.compare_sequential(plan, {"upstream": captures["upstream"]})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for world in worlds.WORLDS:
                worlds.seal_one(root / world, plan, captures[world])
            (root / "node_unconfigured" / "WORLD.json").write_bytes(b"{}\n")
            with self.assertRaisesRegex(ValueError, "seal or common plan differs"):
                worlds.read_one(root / "node_unconfigured", plan)
            (root / "node_configured" / "WORLD.json").unlink()
            with self.assertRaisesRegex(ValueError, "seal missing or extra member"):
                worlds.read_one(root / "node_configured", plan)

    def test_changed_common_plan_refused_even_with_recomputed_world_seal(self):
        plan, _, captures = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "upstream"
            worlds.seal_one(output, plan, captures["upstream"])
            changed = copy.deepcopy(plan)
            changed["deploy_commit"] = "f" * 64
            (output / "PLAN.json").write_bytes(worlds.canonical(changed) + b"\n")
            (output / "SHA256SUMS").write_text("".join(
                f"{worlds.digest((output / name).read_bytes())}  {name}\n"
                for name in ("PLAN.json", "WORLD.json")))
            with self.assertRaisesRegex(ValueError, "seal or common plan differs"):
                worlds.read_one(output, plan)

    def test_installed_genesis_keys_configs_transactions_binary_and_prestate_refuse(self):
        plan, coordinates, _ = sequential_fixture()
        for category in ("genesis", "keys", "configs", "enable_epochs", "prestate",
                         "signed_transactions", "binary", "seed_binary", "world_configs"):
            with self.subTest(category=category), tempfile.TemporaryDirectory() as directory:
                install, manifest = write_install(Path(directory) / "install", plan, "upstream")
                member = install / manifest["members"][category][0]["path"]
                member.write_bytes(member.read_bytes() + b"x")
                with mock.patch.object(worlds, "fetch_world") as fetch:
                    with self.assertRaisesRegex(ValueError, "installed input bytes differ"):
                        worlds.capture_one(plan, "upstream", coordinates, install)
                    fetch.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            install, _ = write_install(Path(directory) / "install", plan, "upstream")
            manifest = install / "INSTALLED_INPUTS.json"
            manifest.write_bytes(manifest.read_bytes() + b"x")
            with self.assertRaisesRegex(ValueError, "installed input manifest differs"):
                worlds.capture_one(plan, "upstream", coordinates, install)
        with tempfile.TemporaryDirectory() as directory:
            install, _ = write_install(Path(directory) / "install", plan, "upstream")
            (install / "node/config/unlisted.toml").write_bytes(b"unlisted config")
            with self.assertRaisesRegex(ValueError, "installed input member omitted"):
                worlds.capture_one(plan, "upstream", coordinates, install)

    def test_world_lifetime_missing_changed_process_and_600_seconds_refuse(self):
        plan, coordinates, _ = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            receipt = worlds.record_world_start(plan, "upstream", install, role_pids,
                                                proc, now=10020, hz=100)
            restart_fake_observer(proc, install)
            restart = worlds.record_observer_restart(plan, "upstream", install, "observer-2", 2000,
                                                     10015, proc, now=10030, hz=100)
            binary = worlds.digest(b"synthetic node upstream")
            self.assertEqual(worlds.verify_world_clock(receipt, "upstream", binary,
                                                       proc, now=10030, hz=100,
                                                       restart=restart,
                                                       expected_restart_role="observer-2",
                                                       install_root=install)
                             ["elapsed_seconds"], 20)
            (proc / "1000" / "stat").unlink()
            with mock.patch.object(worlds, "fetch_world") as fetch:
                with self.assertRaisesRegex(ValueError, "world process missing"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                       now=10030, hz=100)
                fetch.assert_not_called()
            (proc / "1000" / "stat").write_text(
                "1000 (node) " + " ".join(["S"] + ["0"] * 18 + ["1001"]) + "\n")
            with mock.patch.object(worlds, "fetch_world") as fetch:
                with self.assertRaisesRegex(ValueError, "start ticks changed"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                       now=10030, hz=100)
                fetch.assert_not_called()
            (proc / "1000" / "stat").write_text(
                "1000 (node) " + " ".join(["S"] + ["0"] * 18 + ["1000"]) + "\n")
            with mock.patch.object(worlds, "fetch_world") as fetch:
                with self.assertRaisesRegex(ValueError, "whole world lifetime exceeded"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                       now=10610, hz=100)

    def test_declared_observer_restart_only_and_no_second_restart(self):
        plan, coordinates, captures = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            worlds.record_world_start(plan, "upstream", install, role_pids,
                                      proc, now=10020, hz=100)
            restart_fake_observer(proc, install)
            with self.assertRaisesRegex(ValueError, "restart receipt missing"):
                worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                   now=10030, hz=100)
            with self.assertRaisesRegex(ValueError, "undeclared observer restart"):
                worlds.record_observer_restart(plan, "upstream", install, "validator-0",
                                               2000, 10015, proc, now=10030, hz=100)
            worlds.record_observer_restart(plan, "upstream", install, "observer-2", 2000,
                                           10015, proc, now=10030, hz=100)
            with mock.patch.object(worlds, "fetch_world",
                                   return_value=captures["upstream"]["responses"]):
                self.assertEqual(worlds.capture_one(plan, "upstream", coordinates, install,
                                                    proc, now=10030, hz=100)["world"],
                                 "upstream")
            with self.assertRaisesRegex(ValueError, "already recorded"):
                worlds.record_observer_restart(plan, "upstream", install, "observer-2",
                                               3000, 10025, proc, now=10040, hz=100)
            shutil.rmtree(proc / "2000")
            with mock.patch.object(worlds, "fetch_world") as fetch:
                with self.assertRaisesRegex(ValueError, "declared observer new process missing"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                       now=10040, hz=100)
                fetch.assert_not_called()
                fetch.assert_not_called()

    def test_swapped_observer_pids_refused_by_sealed_role_identity(self):
        plan, _, _ = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            role_pids["observer-1"], role_pids["observer-2"] = (
                role_pids["observer-2"], role_pids["observer-1"])
            with self.assertRaisesRegex(ValueError, "world process role identity differs"):
                worlds.record_world_start(plan, "upstream", install, role_pids,
                                          proc, now=10020, hz=100)
            self.assertFalse((install / "WORLD_START.json").exists())
            role_pids["observer-1"], role_pids["observer-2"] = (
                role_pids["observer-2"], role_pids["observer-1"])
            worlds.record_world_start(plan, "upstream", install, role_pids,
                                      proc, now=10020, hz=100)
            restart_fake_observer(proc, install, role="observer-2")
            (proc / "2000/cmdline").write_bytes(fake_cmdline(install, "observer-1"))
            with self.assertRaisesRegex(ValueError, "world process role identity differs"):
                worlds.record_observer_restart(plan, "upstream", install,
                                               "observer-2", 2000, 10015, proc,
                                               now=10030, hz=100)
            self.assertFalse((install / "OBSERVER_RESTART.json").exists())

    def test_runplan_relative_commands_accept_sealed_install(self):
        plan, coordinates, captures = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "qualification/step4-ordinary"
            (run / "upstream").mkdir(parents=True)
            install, manifest = write_install(run / "upstream/install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            (run / "PLAN.json").write_bytes(worlds.canonical(plan) + b"\n")
            (install / "ROLE_PIDS.json").write_bytes(worlds.canonical(role_pids) + b"\n")
            (run / "upstream/COORDINATES.json").write_bytes(
                worlds.canonical(coordinates) + b"\n")
            relative = "qualification/step4-ordinary"
            previous = Path.cwd()
            try:
                os.chdir(root)
                self.assertEqual(worlds.verify_installed(
                    plan, "upstream", relative + "/upstream/install")
                    ["installed_inputs_sha256"], plan["installed_inputs_sha256"]["upstream"])
                start = worlds.record_world_start
                with mock.patch.object(worlds, "record_world_start",
                                       side_effect=lambda *args: start(*args, proc_root=proc,
                                                                        now=10020, hz=100)), \
                        redirect_stdout(io.StringIO()):
                    worlds.main(["record-world-start", relative + "/PLAN.json", "upstream",
                                 relative + "/upstream/install",
                                 relative + "/upstream/install/ROLE_PIDS.json"])
                restart_fake_observer(proc, install)
                restart = worlds.record_observer_restart
                with mock.patch.object(worlds, "record_observer_restart",
                                       side_effect=lambda *args: restart(*args, proc_root=proc,
                                                                           now=10030, hz=100)), \
                        redirect_stdout(io.StringIO()):
                    worlds.main(["record-observer-restart", relative + "/PLAN.json",
                                 "upstream", relative + "/upstream/install", "observer-2",
                                 "2000", "10015"])
                capture = worlds.capture_one
                with mock.patch.object(worlds, "capture_one",
                                       side_effect=lambda *args: capture(*args, proc_root=proc,
                                                                          now=10030, hz=100)), \
                        mock.patch.object(worlds, "fetch_world",
                                          return_value=captures["upstream"]["responses"]), \
                        redirect_stdout(io.StringIO()):
                    worlds.main(["collect-one", relative + "/PLAN.json", "upstream",
                                 relative + "/upstream/COORDINATES.json",
                                 relative + "/upstream/install",
                                 relative + "/captures/upstream"])
                self.assertTrue((run / "captures/upstream/SHA256SUMS").is_file())
                with redirect_stdout(io.StringIO()):
                    worlds.main(["cleanup-private", relative + "/PLAN.json", "upstream",
                                 relative + "/upstream/install", relative + "/cleanup/upstream"])
                self.assertTrue((run / "cleanup/upstream/CLEANUP.json").is_file())
                self.assertNotIn(str(root).encode(),
                                 (run / "cleanup/upstream/CLEANUP.json").read_bytes())
            finally:
                os.chdir(previous)

    def test_observed_transaction_block_link_and_account_identity_refuse(self):
        plan, _, captures = sequential_fixture()
        record = captures["node_configured"]
        key = "esdt_issue.transaction"
        tx = worlds.parse_json(bytes.fromhex(record["responses"][key]))
        tx["data"]["transaction"]["blockHash"] = "f" * 64
        record["responses"][key] = worlds.canonical(tx).hex()
        with self.assertRaisesRegex(ValueError, "observed transaction/block coordinate differs"):
            worlds.validate_one(plan, record)
        _, _, captures = sequential_fixture()
        record = captures["node_configured"]
        key = next(name for name in record["responses"] if name.startswith("final_account."))
        account = worlds.parse_json(bytes.fromhex(record["responses"][key]))
        account["data"]["account"]["address"] = "different-address"
        record["responses"][key] = worlds.canonical(account).hex()
        with self.assertRaisesRegex(ValueError, "finalized balance missing"):
            worlds.validate_one(plan, record)

    def test_status_excludes_only_named_metrics(self):
        plan, _, captures = sequential_fixture()
        key = "post_restart_transfer.status"
        status = worlds.parse_json(bytes.fromhex(captures["node_configured"]["responses"][key]))
        status["data"]["metrics"]["erd_nonce"] = 900
        captures["node_configured"]["responses"][key] = worlds.canonical(status).hex()
        self.assertEqual(worlds.compare_sequential(plan, captures)["status"], "PASS")
        status["data"]["metrics"]["unlisted_health"] = "different"
        captures["node_configured"]["responses"][key] = worlds.canonical(status).hex()
        with self.assertRaisesRegex(ValueError, "ordinary parity differs: post_restart_transfer.status"):
            worlds.compare_sequential(plan, captures)

    def test_collection_finishing_after_world_deadline_refuses(self):
        plan, coordinates, captures = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            worlds.record_world_start(plan, "upstream", install, role_pids,
                                      proc, now=10020, hz=100)
            restart_fake_observer(proc, install)
            worlds.record_observer_restart(plan, "upstream", install, "observer-2", 2000,
                                           10015, proc, now=10030, hz=100)
            with mock.patch.object(worlds.time, "time", side_effect=(10030, 10610)), \
                    mock.patch.object(worlds, "fetch_world",
                                      return_value=captures["upstream"]["responses"]):
                with self.assertRaisesRegex(ValueError, "whole world lifetime exceeded"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc, hz=100)

    def test_running_node_binary_mismatch_refused_before_api_read(self):
        plan, coordinates, _ = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            proc, role_pids = write_fake_proc(root / "proc", manifest, install)
            worlds.record_world_start(plan, "upstream", install, role_pids,
                                      proc, now=10020, hz=100)
            restart_fake_observer(proc, install)
            worlds.record_observer_restart(plan, "upstream", install, "observer-2", 2000,
                                           10015, proc, now=10030, hz=100)
            (proc / "1000" / "exe").write_bytes(b"different binary")
            with mock.patch.object(worlds, "fetch_world") as fetch:
                with self.assertRaisesRegex(ValueError, "world process binary differs"):
                    worlds.capture_one(plan, "upstream", coordinates, install, proc,
                                       now=10030, hz=100)
                fetch.assert_not_called()

    def test_cleanup_deletes_only_sealed_keys_and_genesis_and_records_absence(self):
        plan, _, _ = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            output = root / "cleanup"
            receipt = worlds.cleanup_private(plan, "upstream", install, output)
            self.assertTrue(receipt["absence_verified"])
            self.assertEqual(len(receipt["deleted"]["keys"]), 12)
            for category in ("keys", "genesis"):
                for row in manifest["members"][category]:
                    self.assertFalse((install / row["path"]).exists())
            self.assertTrue((install / manifest["members"]["binary"][0]["path"]).is_file())
            self.assertEqual(worlds.parse_json((output / "CLEANUP.json").read_bytes()), receipt)
            self.assertNotIn(b"private/", (output / "CLEANUP.json").read_bytes())

    def test_cleanup_refuses_changed_key_without_deletion(self):
        plan, _, _ = sequential_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            install, manifest = write_install(root / "install", plan, "upstream")
            key = install / manifest["members"]["keys"][0]["path"]
            key.write_bytes(key.read_bytes() + b"changed")
            with self.assertRaisesRegex(ValueError, "installed input bytes differ"):
                worlds.cleanup_private(plan, "upstream", install, root / "cleanup")
            self.assertTrue(key.exists())
            self.assertFalse((root / "cleanup").exists())

    def test_temporal_fields_excluded_but_state_root_and_block_body_retained(self):
        plan, _, captures = sequential_fixture()
        transaction_key = "esdt_issue.transaction"
        block_key = "esdt_issue.block"
        world = captures["node_configured"]
        tx = worlds.parse_json(bytes.fromhex(world["responses"][transaction_key]))
        block = worlds.parse_json(bytes.fromhex(world["responses"][block_key]))
        new_hash = "f" * 64
        tx["data"]["transaction"]["blockHash"] = new_hash
        block["data"]["block"].update(hash=new_hash, headerHash="e" * 64,
                                        nonce=123, timestamp=1234567890)
        world["coordinates"]["esdt_issue"].update(block_hash=new_hash, block_nonce=123)
        world["responses"][transaction_key] = worlds.canonical(tx).hex()
        world["responses"][block_key] = worlds.canonical(block).hex()
        self.assertEqual(worlds.compare_sequential(plan, captures)["status"], "PASS")
        block["data"]["block"]["stateRootHash"] = "changed"
        world["responses"][block_key] = worlds.canonical(block).hex()
        with self.assertRaisesRegex(ValueError, "ordinary parity differs: esdt_issue.block"):
            worlds.compare_sequential(plan, captures)

    def test_one_unit_of_final_balance_difference_refused(self):
        plan, _, captures = sequential_fixture()
        key = next(name for name in captures["upstream"]["responses"]
                   if name.startswith("final_account."))
        raw = bytes.fromhex(captures["node_configured"]["responses"][key])
        changed = raw.replace(b'"balance":"1000000"', b'"balance":"1000001"')
        self.assertEqual(sum(a != b for a, b in zip(raw, changed)), 1)
        captures["node_configured"]["responses"][key] = changed.hex()
        with self.assertRaisesRegex(ValueError, "ordinary parity differs: final_account"):
            worlds.compare_sequential(plan, captures)

    def test_sequential_plan_and_coordinates_guard(self):
        plan, coords, captures = sequential_fixture()
        plan["worlds"]["node_configured"]["api"] = "http://127.0.0.1:10002"
        with self.assertRaisesRegex(ValueError, "same loopback origin"):
            worlds.validate_plan(plan)
        plan["worlds"]["node_configured"]["api"] = "http://127.0.0.1:10000"
        coords["esdt_issue"]["block_nonce"] = -1
        with self.assertRaisesRegex(ValueError, "transaction block coordinate missing"):
            worlds.observed_plan(plan, coords)
        coords["esdt_issue"]["block_nonce"] = 1
        captures["upstream"]["input_set_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "input set differs"):
            worlds.validate_one(plan, captures["upstream"])


if __name__ == "__main__":
    unittest.main()
