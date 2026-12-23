"""SYNTHETIC-FIXTURE: sealed run using actual Node marker-test lines."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import sp224_runtime_check as gate


# Copied byte-for-byte from TestQualSP224EvaluatedHeaderTimeMarker at Node
# 341ed7c58b9 (test-only child of the e36fb0d marker producer).
NODE_MARKER_LINES = (
    'INFO [2026-12-22 13:37:11.870]   DRWA_SP224_TIME_V1 {"schema":"drwa-sp224-time-v1","hash":"1de57fed36210d882703e8aa834bf0bff5931529b91b4bac9527433907fa8a9b","shard":0,"epoch":11,"round":30,"nonce":52,"timestamp_ms":1234567}',
    'INFO [2026-12-22 13:37:11.870]   DRWA_SP224_TIME_V1 {"schema":"drwa-sp224-time-v1","hash":"2dcd32ac8b385cc4aadfca86c4bd56c34972d9bcb111c4d5ee047565b044e470","shard":1,"epoch":11,"round":30,"nonce":52,"timestamp_ms":1234567}',
    'INFO [2026-12-22 13:37:11.870]   DRWA_SP224_TIME_V1 {"schema":"drwa-sp224-time-v1","hash":"da2408ee79c65785ca70a7e5fcd77309814d55540639c8a2dcde31904a940b10","shard":2,"epoch":11,"round":30,"nonce":52,"timestamp_ms":1234567}',
    'INFO [2026-12-22 13:37:11.870]   DRWA_SP224_TIME_V1 {"schema":"drwa-sp224-time-v1","hash":"d04d5a315964a1bafb782335534503c5c2f8774f94ad206a2f5fe92b31ce813b","shard":4294967295,"epoch":11,"round":30,"nonce":52,"timestamp_ms":1234567}',
)
# Full path and typed-time lines emitted by the encoded V3 shard fixture.
NODE_PATH_PAIR_LINES = (
    'INFO [2026-12-22 14:08:00.165]   DRWA_SP224_PATH_V1 {"schema":"drwa-sp224-path-v1","hash":"3eda9251a9c94fad217e8220a39c57c81b3892932ebfbf0d18624374d7e563c1","shard":0,"epoch":12,"round":500,"nonce":1,"path":"scheduled"}',
    'INFO [2026-12-22 14:08:00.165]   DRWA_SP224_TIME_V1 {"schema":"drwa-sp224-time-v1","hash":"3eda9251a9c94fad217e8220a39c57c81b3892932ebfbf0d18624374d7e563c1","shard":0,"epoch":12,"round":500,"nonce":1,"timestamp_ms":1000}',
    'INFO [2026-12-22 14:08:00.165]   DRWA_SP224_PATH_V1 {"schema":"drwa-sp224-path-v1","hash":"3eda9251a9c94fad217e8220a39c57c81b3892932ebfbf0d18624374d7e563c1","shard":0,"epoch":12,"round":500,"nonce":1,"path":"proposal"}',
)
NODE = "a" * 40  # SYNTHETIC-FIXTURE pair, never a claimed run identity
DEPLOY = "b" * 40


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n")


def final_header(event):
    return {"hash": event["hash"], "nonce": event["nonce"],
            "epoch": event["epoch"], "round": event["round"],
            "time_ms": event["timestamp_ms"],
            "root_hash": hashlib.sha256(event["hash"].encode()).hexdigest(),
            "status": "final"}


class RunFixture:
    def __init__(self, parent):
        self.package = parent / "package"
        self.run = parent / "run"
        self.package.mkdir()
        self.run.mkdir()
        cfg = self.package / "pinned" / "config"
        cfg.mkdir(parents=True)
        configs = {"drwa.toml": "DRWAEnforcementEnableEpoch = 11\n",
                   "enableEpochs.toml": "[EnableEpochs]\nSupernovaEnableEpoch = 11\n",
                   "enableRounds.toml": '[RoundActivations.SupernovaEnableRound]\nRound = "30"\n'}
        files = {}
        for name, content in configs.items():
            path = cfg / name
            path.write_text(content)
            files["pinned/config/" + name] = gate.sha(path.read_bytes())
        tree = "".join(f"{path.relative_to(cfg)} {gate.sha(path.read_bytes())}\n"
                       for path in sorted(cfg.rglob("*")) if path.is_file())
        self.pin = {"soak_scope": "entry329-installed-v1", "node_commit": NODE,
                    "deploy_commit": DEPLOY, "node_binary_sha256": "c" * 64,
                    "deploy_binary_sha256": "d" * 64, "config_sha256": gate.sha(tree.encode()),
                    "files": files}
        write_json(self.package / "PIN.json", self.pin)
        self.run_record = {k: self.pin[k] for k in ("soak_scope", "node_commit", "deploy_commit",
                           "node_binary_sha256", "deploy_binary_sha256", "config_sha256")}
        self.run_record.update(start_ms=0, stop_ms=2000000000000)
        write_json(self.run / "RUN.json", self.run_record)
        self.roles = []
        self.role_chain = {}
        for chain in gate.CHAINS:
            for role in (("observer3", "validator3") if chain == "meta" else
                         ("observer" + chain, "validator" + chain)):
                self.roles.append({"id": role})
                self.role_chain[role] = chain
        manifest = {"node": {"commit": NODE},
                    "frozen_operator": {"canonical_deploy_commit": DEPLOY},
                    "roles": self.roles}
        write_json(self.run / "manifest.json", manifest)
        self.manifest_hash = gate.sha((self.run / "manifest.json").read_bytes())
        self.native_lines = dict(zip(gate.CHAINS, NODE_MARKER_LINES))
        self.native = {chain: json.loads(line.split(gate.MARKER.decode(), 1)[1])
                       for chain, line in self.native_lines.items()}
        self.headers = {}
        for chain in gate.CHAINS:
            prior = {"hash": hashlib.sha256(("before-" + chain).encode()).hexdigest(),
                     "nonce": 51, "epoch": 10, "round": 29, "time_ms": 1234000,
                     "root_hash": hashlib.sha256(("root-" + chain).encode()).hexdigest(),
                     "status": "final"}
            self.headers[chain] = [prior, final_header(self.native[chain])]
        self.history = {"schema": "y01-final-commit-history-v1",
                        "manifest_sha256": self.manifest_hash,
                        "chains": {chain: {"headers": rows} for chain, rows in self.headers.items()}}
        operations = []
        for i, ident in enumerate(gate.STEPS):
            chain = gate.CHAINS[i % 4]
            selected = self.headers[chain][1]
            nodes = {role: {} for role, current in self.role_chain.items() if current == chain}
            operations.append({"id": ident, "chain": chain, "nodes": nodes,
                               "block": {k: selected[k] for k in
                                         ("nonce", "hash", "root_hash", "time_ms")}})
        self.receipt = {"schema": "y01-receipt-equality-v1",
                        "manifest_sha256": self.manifest_hash,
                        "roles": self.roles, "node_logs": {}, "operations": operations}
        self.restart = {"schema": "y01-ext3-persisted-observer-restart-v1",
                        "manifest_sha256": self.manifest_hash, "role": "observer3",
                        "mode": "persisted", "status": "success", "old_pid": 12,
                        "new_pid": 34, "persisted_anchor": "SYNTHETIC-FIXTURE",
                        "restart_at_ms": 1234200, "resumed_at_ms": 1234300,
                        "pre_stop_final": {k: self.headers["meta"][0][k] for k in ("hash", "nonce")},
                        "resumed_final": {k: self.headers["meta"][1][k] for k in ("hash", "nonce")}}
        self.markers = {role: [copy.deepcopy(self.native[chain])]
                        for role, chain in self.role_chain.items()}
        self.paths = {role: [self.path_event(chain, "scheduled"),
                             self.path_event(chain, "proposal")]
                      for role, chain in self.role_chain.items()}
        self.obs = {"manifest_sha256": self.manifest_hash,
                    "start_ms": 0, "stop_ms": 2000000000000}
        self.save()

    def path_event(self, chain, path):
        event = self.native[chain]
        return {k: event[k] for k in ("hash", "shard", "epoch", "round", "nonce")} | {
            "schema": "drwa-sp224-path-v1", "path": path}

    def save(self):
        for role, events in self.markers.items():
            chain = self.role_chain[role]
            raw_lines = []
            prefix = self.native_lines[chain].split(gate.MARKER.decode(), 1)[0].encode()
            if self.paths[role]:
                raw_lines.append(prefix + gate.PATH_MARKER +
                                 json.dumps(self.paths[role][0], separators=(",", ":")).encode())
            for event in events:
                if event == self.native[chain]:
                    raw_lines.append(self.native_lines[chain].encode())
                else:
                    raw_lines.append(prefix + gate.MARKER + json.dumps(event, sort_keys=True).encode())
            for event in self.paths[role][1:]:
                raw_lines.append(prefix + gate.PATH_MARKER +
                                 json.dumps(event, separators=(",", ":")).encode())
            path = self.run / "nodes" / role / "logs" / "run.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = b"\n".join(raw_lines) + b"\n" if raw_lines else b"no native marker\n"
            path.write_bytes(raw)
            self.receipt["node_logs"][role] = [{"artifact": str(path.relative_to(self.run)),
                                                   "sha256": gate.sha(raw)}]
        for field, name, value in (("commit_history_capture", "history.json", self.history),
                                   ("receipt_equality_capture", "receipts.json", self.receipt),
                                   ("ext3_restart", "restart.json", self.restart)):
            path = self.run / name
            write_json(path, value)
            self.obs[field] = {"artifact": name, "sha256": gate.sha(path.read_bytes())}
        write_json(self.run / "OBSERVATIONS.json", self.obs)


class SP224RuntimeCheckTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.fixture = RunFixture(Path(self.temp.name))

    def tearDown(self):
        self.temp.cleanup()

    def result(self):
        return gate.evaluate(self.fixture.package, self.fixture.run)

    def assert_fails(self, criterion):
        self.fixture.save()
        self.assertEqual(self.result()[criterion]["status"], "FAIL")

    def test_real_node_marker_lines_bind_four_selected_chains(self):
        self.assertEqual(hashlib.sha256(("\n".join(NODE_MARKER_LINES) + "\n").encode()).hexdigest(),
                         "fcf801d63e6f7d349d91ee664906e516cf428524a20e604fe1201d546d171a02")
        result = self.result()
        for key in ("selected_v3_header", "supernova_activation",
                    "validator_agreement", "retained_restart"):
            self.assertEqual(result[key]["status"], "PASS", key)
        self.assertEqual(result["scheduled_handoff"]["status"], "PASS")
        for key in ("sp222_canonical_original_result", "closed_receiving_route",
                    "f06_authentic_expiry", "ordinary_enabled_disabled"):
            self.assertEqual(result[key]["status"], "NOT EVALUABLE")
        self.assertEqual(gate.main([str(self.fixture.package), str(self.fixture.run)]), 0)

    def test_encoded_node_path_lines_bind_one_header_in_order(self):
        self.assertEqual(hashlib.sha256(("\n".join(NODE_PATH_PAIR_LINES) + "\n").encode()).hexdigest(),
                         "a0bcb294776ba49b6e637154aeb7ce847fc2c61f39189f27f196b4588fa01fce")
        scheduled = json.loads(NODE_PATH_PAIR_LINES[0].split(gate.PATH_MARKER.decode(), 1)[1])
        typed = json.loads(NODE_PATH_PAIR_LINES[1].split(gate.MARKER.decode(), 1)[1])
        proposal = json.loads(NODE_PATH_PAIR_LINES[2].split(gate.PATH_MARKER.decode(), 1)[1])
        self.assertEqual((scheduled["path"], proposal["path"]), ("scheduled", "proposal"))
        self.assertEqual(self._path_coordinate(scheduled), self._path_coordinate(typed))
        self.assertEqual(self._path_coordinate(scheduled), self._path_coordinate(proposal))
        self.assertEqual(typed["timestamp_ms"], 1000)

    @staticmethod
    def _path_coordinate(event):
        return {k: event[k] for k in ("hash", "shard", "epoch", "round", "nonce")}

    def test_all_native_markers_absent_fails_each_evaluable_row(self):
        for role in self.fixture.markers:
            self.fixture.markers[role] = []
        self.fixture.save()
        for key in ("selected_v3_header", "supernova_activation", "scheduled_handoff",
                    "validator_agreement", "retained_restart"):
            self.assertEqual(self.result()[key]["status"], "FAIL", key)

    def test_first_active_every_emitted_field_is_bound(self):
        for field in ("hash", "shard", "epoch", "round", "nonce", "timestamp_ms"):
            with self.subTest(field=field):
                original = self.fixture.markers["observer0"][0][field]
                self.fixture.markers["observer0"][0][field] = ("0" * 64 if field == "hash" else original + 1)
                self.assert_fails("supernova_activation")
                self.fixture.markers["observer0"][0][field] = original

    def test_pre_activation_typed_marker_refuses(self):
        prior = self.fixture.headers["0"][0]
        event = copy.deepcopy(self.fixture.native["0"])
        event.update(hash=prior["hash"], epoch=prior["epoch"], round=prior["round"],
                     nonce=prior["nonce"], timestamp_ms=prior["time_ms"])
        self.fixture.markers["observer0"].append(event)
        self.assert_fails("supernova_activation")

    def test_validator_disagreement_and_restart_peer_field_refuse(self):
        self.fixture.markers["validator0"][0]["timestamp_ms"] += 1
        self.assert_fails("validator_agreement")
        self.fixture.markers["validator0"][0]["timestamp_ms"] -= 1
        for field in ("hash", "shard", "epoch", "round", "nonce", "timestamp_ms"):
            with self.subTest(field=field):
                original = self.fixture.markers["validator3"][0][field]
                changed = "0" * 64 if field == "hash" else (0 if field == "shard" else original + 1)
                self.fixture.markers["validator3"][0][field] = changed
                try:
                    self.assert_fails("retained_restart")
                finally:
                    self.fixture.markers["validator3"][0][field] = original

    def test_restart_pid_and_foreign_role_refuse(self):
        self.fixture.restart["new_pid"] = self.fixture.restart["old_pid"]
        self.assert_fails("retained_restart")
        self.fixture.restart["new_pid"] = 34
        event = self.fixture.markers["validator3"].pop()
        self.fixture.markers["validator0"].append(event)
        self.assert_fails("retained_restart")

    def test_absent_or_duplicated_native_line_cannot_prove_scheduled_path(self):
        self.fixture.markers["observer0"].append(copy.deepcopy(self.fixture.markers["observer0"][0]))
        self.fixture.save()
        self.assertEqual(self.result()["scheduled_handoff"]["status"], "FAIL")
        self.fixture.markers["observer0"].pop()
        self.fixture.markers["observer0"] = []
        self.assert_fails("selected_v3_header")

    def test_scheduled_path_missing_wrong_or_reversed_refuses(self):
        role = "observer0"
        original = copy.deepcopy(self.fixture.paths[role])
        self.fixture.paths[role] = [original[1]]
        self.assert_fails("scheduled_handoff")
        self.fixture.paths[role] = copy.deepcopy(original)
        self.fixture.paths[role][0]["path"] = "proposal"
        self.assert_fails("scheduled_handoff")
        self.fixture.paths[role] = list(reversed(copy.deepcopy(original)))
        self.assert_fails("scheduled_handoff")
        self.fixture.paths[role] = copy.deepcopy(original)
        self.fixture.paths[role][0]["round"] += 1
        self.assert_fails("scheduled_handoff")

    def test_malformed_or_extra_marker_field_refuses(self):
        self.fixture.markers["observer0"][0]["phase"] = "proposal"
        self.fixture.save()
        with self.assertRaisesRegex(ValueError, "malformed native time marker"):
            self.result()
        self.fixture.markers["observer0"][0]["round"] = self.fixture.native["0"]["round"]
        del self.fixture.markers["observer0"][0]["nonce"]
        self.fixture.save()
        with self.assertRaisesRegex(ValueError, "malformed native time marker"):
            self.result()
        del self.fixture.markers["observer0"][0]["phase"]
        self.fixture.markers["observer0"][0]["round"] = True
        self.fixture.save()
        with self.assertRaisesRegex(ValueError, "malformed native time marker"):
            self.result()

    def test_conflicting_repeated_marker_refuses(self):
        changed = copy.deepcopy(self.fixture.markers["observer0"][0])
        changed["round"] += 1
        self.fixture.markers["observer0"].append(changed)
        self.fixture.save()
        with self.assertRaisesRegex(ValueError, "conflicting repeated marker"):
            self.result()

    def test_native_log_timestamp_outside_run_refuses(self):
        self.fixture.native_lines["0"] = self.fixture.native_lines["0"].replace(
            "2026-12-22 13:37:11.870", "2040-12-22 13:37:11.870")
        self.fixture.save()
        with self.assertRaisesRegex(ValueError, "outside supervised run"):
            self.result()

    def test_restart_requires_marker_emitted_after_resumption(self):
        self.fixture.native_lines["meta"] = self.fixture.native_lines["meta"].replace(
            "2026-12-22 13:37:11.870", "1970-01-01 05:45:00.000")
        self.assert_fails("retained_restart")
        self.assertEqual(self.result()["selected_v3_header"]["status"], "PASS")

    def test_changed_final_header_and_exact_pair_refuse(self):
        self.fixture.headers["0"][1]["time_ms"] += 1
        self.assert_fails("selected_v3_header")
        self.fixture.headers["0"][1]["time_ms"] -= 1
        self.fixture.run_record["deploy_commit"] = "f" * 40
        write_json(self.fixture.run / "RUN.json", self.fixture.run_record)
        with self.assertRaisesRegex(ValueError, "exact pair"):
            self.result()

    def test_seal_and_path_refuse(self):
        self.fixture.obs["commit_history_capture"]["sha256"] = "0" * 64
        write_json(self.fixture.run / "OBSERVATIONS.json", self.fixture.obs)
        with self.assertRaisesRegex(ValueError, "digest differs"):
            self.result()
        self.fixture.obs["commit_history_capture"]["sha256"] = gate.sha(
            (self.fixture.run / "history.json").read_bytes())
        self.fixture.obs["commit_history_capture"]["artifact"] = "../history.json"
        write_json(self.fixture.run / "OBSERVATIONS.json", self.fixture.obs)
        with self.assertRaisesRegex(ValueError, "outside run or absent"):
            self.result()

    def test_config_tree_and_member_pin_refuse(self):
        path = self.fixture.package / "pinned" / "config" / "enableRounds.toml"
        path.write_text('[RoundActivations.SupernovaEnableRound]\nRound = "31"\n')
        with self.assertRaisesRegex(ValueError, "config tree pin differs"):
            self.result()


if __name__ == "__main__":
    unittest.main()
