"""Offline execution-coordinate and native proof consumer controls."""
import base64
import copy
import json
import hashlib
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_sp218_r41_outcomes import BINDINGS, H, failure_fixture, obs


def replacement():
    _, row = failure_fixture(process="success", historical="success")
    leg = row["canonical_legs"][0]
    epoch = 4
    row["history"]["logs"] = leg["history"]["logs"] = None
    block = leg["block"]
    block["miniBlocks"][0]["transactions"][0]["logs"] = None
    block.update(epoch=epoch, round=40, stateRootHash=H("7"), receiptsHash="")
    block["prevBlockHash"] = H("6")
    carrier = dict(hash=H("b"), nonce=3, shard=0, status="on-chain", round=41, epoch=epoch,
                   prevBlockHash=block["hash"])
    result = dict(headerHash=block["hash"], headerNonce=block["nonce"], headerEpoch=epoch,
                  headerRound=block["round"], rootHash=H("3"))
    carrier["executionResults"] = [result]
    leg["execution_block"] = carrier
    leg["execution_status"] = dict(erd_shard_id=0, erd_highest_final_nonce=3)

    def native_hash(value):
        return base64.b64encode(bytes.fromhex(value)).decode()

    native_result = dict(result, headerHash=native_hash(result["headerHash"]),
                         rootHash=native_hash(result["rootHash"]))
    leg["execution_native_header"] = dict(
        nonce=3, shardID=0, round=41, epoch=epoch, prevHash=native_hash(block["hash"]),
        executionResults=[dict(baseExecutionResult=native_result, receiptsHash=native_hash(H("1")))])
    row["guardianReplacement"] = {
        "coordinate": dict(shard=0, rootHash=H("3"),
                           executed=dict(hash=block["hash"], nonce=2, round=40, epoch=epoch),
                           carrier=dict(hash=carrier["hash"], nonce=3, round=41, epoch=epoch)),
        "carrierBytes": "AQI=",
        "proof": {"test-marker": "checked by the native proof command"},
    }
    step = next(s for s in obs.segment("guardian-active")["steps"] if s["id"] == "guardian.replace")
    bindings = dict(BINDINGS, **{"$address:same": bytes.fromhex(H("a")), "$address:remote1": bytes.fromhex(H("b"))})
    return step, row, bindings


class RootedGuardianProofTest(unittest.TestCase):
    def test_proof_command_consumes_exact_execution_root_and_epoch(self):
        step, row, bindings = replacement()
        helper = Path("sealed-driver") / "sp218-guardian-proof"
        with patch.object(obs.subprocess, "run", return_value=CompletedProcess([], 0)) as verifier:
            obs.verify_guardian_replacement(step, row, bindings, helper)
        (argv,), options = verifier.call_args
        self.assertEqual(argv, [str(helper)])
        self.assertEqual(json.loads(options["input"]), dict(
            **row["guardianReplacement"]["coordinate"], account=H("a"), guardian=H("b"),
            service="ordinary-replacement", carrierBytes="AQI=", proof=row["guardianReplacement"]["proof"]))

        def coordinate(field, value):
            return lambda data: data["guardianReplacement"]["coordinate"].update({field: value})

        def leg(data):
            return data["canonical_legs"][0]

        negatives = [
            ("missing proof", lambda data: data.pop("guardianReplacement")),
            ("preceding public root", coordinate("rootHash", H("7"))),
            ("late epoch", lambda data: data["guardianReplacement"]["coordinate"]["executed"].update(epoch=5)),
            ("missing carrier bytes", lambda data: data["guardianReplacement"].pop("carrierBytes")),
        ]
        cases = [(name, mutate, obs.GUARDIAN_PROOF_ERROR) for name, mutate in negatives] + [
            ("unfinal carrier", lambda data: leg(data)["execution_status"].update(erd_highest_final_nonce=2),
             "native observer not final"),
            ("absent native carrier", lambda data: leg(data).pop("execution_native_header"),
             "native execution receipt commitment unavailable"),
            ("conflicting carrier", lambda data: leg(data)["execution_block"]["executionResults"].append(
                copy.deepcopy(leg(data)["execution_block"]["executionResults"][0])),
             "native execution receipt commitment unavailable"),
        ]
        for name, mutate, message in cases:
            with self.subTest(name=name):
                step, row, bindings = replacement()
                mutate(row)
                with patch.object(obs.subprocess, "run") as verifier, self.assertRaisesRegex(obs.ObservationFailure, f"^{message}$"):
                    obs.verify_guardian_replacement(step, row, bindings)
                verifier.assert_not_called()

        step, row, bindings = replacement()
        with patch.object(obs.subprocess, "run", return_value=CompletedProcess([], 1)):
            with self.assertRaisesRegex(obs.ObservationFailure, obs.GUARDIAN_PROOF_ERROR):
                obs.verify_guardian_replacement(step, row, bindings)

    def test_proof_runtime_is_needed_only_for_the_immediate_replacement_segment(self):
        required = [name for name, selected in obs.segments().items()
                    if any(step["id"] == obs.IMMEDIATE_GUARDIAN for step in selected["steps"])]
        self.assertEqual(required, ["guardian-active"])

    def test_native_proof_helper_requires_exact_executable_inventory_member(self):
        error = "^native immediate guardian proof verifier is not sealed$"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / "ordinary-runner-source/packages/multiversx-execution-driver"
            driver.mkdir(parents=True)
            binary = driver / "sp218-guardian-proof"
            roster = root / "ordinary-runtime.sha256"
            raw = b"inert test fixture"
            record = hashlib.sha256(raw).hexdigest() + "  " + binary.relative_to(root).as_posix() + "\n"

            def bind(data):
                roster.write_bytes(data.encode())
                return {"ordinary_runtime_sha256": hashlib.sha256(data.encode()).hexdigest()}

            manifest = bind(record)
            for content in (None, b"wrong executable"):
                if content is not None:
                    binary.write_bytes(content)
                    binary.chmod(0o700)
                with self.assertRaisesRegex(obs.ObservationFailure, error):
                    obs.guardian_verifier_path(root, manifest)
            binary.write_bytes(raw)
            self.assertEqual(obs.guardian_verifier_path(root, manifest), binary)
            with self.assertRaisesRegex(obs.ObservationFailure, error):
                obs.guardian_verifier_path(root, {"ordinary_runtime_sha256": H("5")})
            with self.assertRaisesRegex(obs.ObservationFailure, error):
                obs.guardian_verifier_path(root, bind(record + record))

    def test_proof_codecs_must_match_both_native_configs(self):
        valid = '[Hasher]\n Type = "blake2b"\n\n[Marshalizer]\n Type = "gogo protobuf"\n'
        obs.guardian_proof_config(valid)
        for invalid in (
            valid.replace("blake2b", "sha256"), valid.replace("gogo protobuf", "json"),
            valid + '\n[Hasher]\n Type = "blake2b"\n',
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(obs.ObservationFailure, obs.GUARDIAN_PROOF_ERROR):
                obs.guardian_proof_config(invalid)
