"""Offline proof fixtures for the prospective paired ALLSFT V3 floor."""
import base64
import copy
import importlib.util
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

LIFECYCLE = Path(__file__).resolve().parent / "lifecycle"
sys.path.insert(0, str(LIFECYCLE))
import sp218_observations as obs


def wire(value):
    return base64.b64encode(bytes.fromhex(value)).decode()


def point(arm, shard, nonce=30, epoch=2, round_number=40):
    prior, current, carrier, projected, executed = (
        f"{value + arm + nonce + obs.SHARDS.index(shard):064x}" for value in (100, 200, 300, 400, 500)
    )
    header = dict(hash=current, nonce=nonce, shard=shard, status="on-chain",
                  stateRootHash=projected, epoch=epoch, round=round_number, prevBlockHash=prior)
    later = dict(header, hash=carrier, nonce=nonce+1, round=round_number+1, prevBlockHash=current)
    result = dict(baseExecutionResult=dict(headerHash=wire(current), headerNonce=nonce, rootHash=wire(executed)))

    def native(block, results):
        row = dict(nonce=block["nonce"], epoch=block["epoch"], round=block["round"],
                   prevHash=wire(block["prevBlockHash"]))
        if shard == obs.META:
            return dict(row, epochChangeProposed=False,
                        executionResults=[dict(executionResult=r) for r in results])
        return dict(row, shardID=shard, timestampMs=1, executionResults=results)

    return dict(block=header, status=dict(erd_shard_id=shard, erd_highest_final_nonce=nonce),
                rootProof=dict(status=dict(erd_shard_id=shard, erd_highest_final_nonce=nonce+1),
                               headers=[dict(block=copy.deepcopy(header), native=native(header, [])),
                                        dict(block=later, native=native(later, [result]))]))


class FinalizedV3ALLSFTTests(unittest.TestCase):
    def setUp(self):
        self.common = {
            "enableEpochs.toml": "[EnableEpochs]\nSupernovaEnableEpoch = 2\n",
            "enableRounds.toml": '[RoundActivations.SupernovaEnableRound]\nRound = "40"\n',
        }
        self.overlay = ("DRWAEnforcementEnableEpoch = 2\n[DRWASyntheticLifecycle]\n"
                        "ClassifiedSyntheticQualification = true\n")
        self.config = {"epoch": 2, "round": 40}

    def test_preparation_uses_the_explicit_selector_before_source_access(self):
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            git = sandbox / "git"
            # Stop at prepare.sh's first source lookup. All native inputs are
            # deliberately absent and no assembly output can be created.
            git.write_text("#!/bin/sh\nprintf 'source lookup reached\\n' >&2\nexit 73\n")
            git.chmod(0o700)
            target = sandbox / "assembly"
            script = LIFECYCLE.parent / "prepare.sh"
            for name, status, stderr in (
                (obs.FINALIZED_V3_ALLSFT, 73, "source lookup reached\n"),
                ("allsft-roles", 73, "source lookup reached\n"),
                (obs.FINALIZED_V3_ALLSFT+"-unknown", 2, "unknown ordinary observation segment\n"),
                (" ", 2, "unknown ordinary observation segment\n"),
                ("--help", 2, "unknown ordinary observation segment\n"),
            ):
                with self.subTest(name=name):
                    result = subprocess.run(["/bin/bash",str(script),str(target),*[str(sandbox/"absent")]*5],
                                            env={"PATH": f"{sandbox}:/usr/bin:/bin", "DRWA_SP218_SEGMENT": name,
                                                 "DRWA_ORDINARY_TRANSACTIONS": "1"},
                                            text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, status)
                    self.assertEqual(result.stderr, stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(target.exists())

    def test_explicit_selector_keeps_existing_operations_and_budgets(self):
        before = obs.segment("allsft-roles")
        selected = obs.segment(obs.FINALIZED_V3_ALLSFT)
        self.assertEqual(selected, {**before, "name": obs.FINALIZED_V3_ALLSFT, "finalized_v3": True})
        self.assertNotIn(obs.FINALIZED_V3_ALLSFT, obs.segments())
        self.assertEqual(len(selected["steps"]), 7)
        self.assertEqual(len(selected["wallets"]), 4)
        self.assertEqual((selected["seconds"], selected["planning_seconds"], obs.GUARDIAN_DELAY),
                         (338, 220, 1))
        spec = importlib.util.spec_from_file_location("session", LIFECYCLE/"sp218-session.py")
        session = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(session)
        self.assertEqual(session.procedure_deadline(0, 600, 320, selected), 540)
        with self.assertRaisesRegex(ValueError, "^ordinary procedure budget insufficient before funding$"):
            session.procedure_deadline(0, 600, 321, selected)

    def test_config_must_match_both_pins_and_candidate_enforcement(self):
        candidate = {**self.common, "drwa.toml": self.overlay}
        self.assertEqual(obs.v3_config(self.common, False), self.config)
        self.assertEqual(obs.v3_config(candidate, True), self.config)
        for path, old, new, message in (
            ("enableEpochs.toml", "2", "3", "finalized V3 activation coordinate differs"),
            ("enableRounds.toml", '"40"', '"41"', "finalized V3 activation coordinate differs"),
            ("drwa.toml", "2", "3", "candidate synthetic enforcement input differs"),
            ("drwa.toml", "true", "false", "candidate synthetic enforcement input differs"),
        ):
            with self.subTest(path=path, new=new), self.assertRaisesRegex(obs.ObservationFailure, f"^{message}$"):
                obs.v3_config({**candidate, path: candidate[path].replace(old, new)}, True)
        with self.assertRaisesRegex(obs.ObservationFailure, "^finalized V3 configuration roster differs$"):
            obs.v3_config(self.common, True)

    def test_every_arm_requires_four_independently_final_coordinates(self):
        for arm in (0, 1000):
            with self.subTest(arm=arm):
                rows = [point(arm, shard) for shard in obs.SHARDS]
                floor = obs.finalized_v3_floor(rows, self.config)
                self.assertEqual(floor, {str(shard): {"nonce": row["block"]["nonce"], "hash": row["block"]["hash"]}
                                         for shard, row in zip(obs.SHARDS, rows)})
                for i, shard in enumerate(obs.SHARDS):
                    changed = copy.deepcopy(rows)
                    native = changed[i]["rootProof"]["headers"][0]["native"]
                    native.pop("epochChangeProposed" if shard == obs.META else "timestampMs")
                    native.pop("executionResults")
                    native["rootHash"] = wire("a"*64)
                    with self.subTest(shard=shard), self.assertRaisesRegex(
                            obs.ObservationFailure, "^finalized V3 execution result required$"):
                        obs.finalized_v3_floor(changed, self.config)
                for changed in (rows[:-1], [rows[0], *rows[:-1]]):
                    with self.assertRaisesRegex(obs.ObservationFailure, "^finalized V3 shard roster differs$"):
                        obs.finalized_v3_floor(changed, self.config)

    def test_early_nonfinal_missing_or_ambiguous_proof_refuses(self):
        for shard in obs.SHARDS:
            intact = point(0, shard)
            self.assertEqual(obs.verify_v3_read(intact, self.config)["hash"], intact["block"]["hash"])
            for changed in (point(0, shard, epoch=1), point(0, shard, round_number=39)):
                with self.assertRaisesRegex(obs.ObservationFailure, "^read precedes selected native activation$"):
                    obs.verify_v3_read(changed, self.config)
            for fault in ("nonfinal", "missing", "ambiguous", "wrong-nonce"):
                row = copy.deepcopy(intact)
                proof = row["rootProof"]
                results = proof["headers"][1]["native"]["executionResults"]
                if fault == "nonfinal":
                    proof["status"]["erd_highest_final_nonce"] -= 1
                elif fault == "missing":
                    results.clear()
                elif fault == "ambiguous":
                    results.append(copy.deepcopy(results[0]))
                else:
                    result = results[0]["executionResult"] if shard == obs.META else results[0]
                    result["baseExecutionResult"]["headerNonce"] -= 1
                with self.subTest(shard=shard, fault=fault), self.assertRaisesRegex(
                        obs.ObservationFailure, "^finalized V3 execution result required$"):
                    obs.verify_v3_read(row, self.config)

    def test_read_cannot_regress_or_replace_same_nonce_floor(self):
        rows = [point(0, shard) for shard in obs.SHARDS]
        floor = obs.finalized_v3_floor(rows, self.config)
        for shard in obs.SHARDS:
            self.assertEqual(obs.verify_v3_read(point(0, shard, nonce=31), self.config, floor)["nonce"], 31)
            for row in (point(0, shard, nonce=29), point(1000, shard)):
                with self.assertRaisesRegex(obs.ObservationFailure, "^read precedes finalized V3 floor$"):
                    obs.verify_v3_read(row, self.config, floor)

    def test_floor_is_first_single_and_bound_to_the_frozen_manifest(self):
        selected = obs.segment(obs.FINALIZED_V3_ALLSFT)
        manifest_hash = "a"*64
        floor = {"kind": "sp218-v3-floor", "manifest_sha256": manifest_hash}
        funded = {"kind": "sp218-funding", "funding": [{"row": {"history": {"hash": manifest_hash}}}]}
        submission = {"kind": "sp218-submitted", "hash": manifest_hash}
        observations = [{"kind": "sp218-observation", "id": step["id"], "row": {}}
                        for step in selected["steps"]]
        terminal = {"kind": "sp218-segment", "name": selected["name"], "status": "PASS",
                    "manifest_sha256": manifest_hash}
        rest = [funded, *observations, terminal]
        self.assertEqual(obs.transcript_rows([floor, submission, *rest], selected, manifest_hash)[0], funded)
        for rows in ([submission, *rest], [submission, floor, *rest],
                     [floor, floor, submission, *rest],
                     [{**floor, "manifest_sha256": "b"*64}, submission, *rest]):
            with self.assertRaisesRegex(obs.ObservationFailure, "^finalized V3 floor must precede every submission$"):
                obs.transcript_rows(rows, selected, manifest_hash)
