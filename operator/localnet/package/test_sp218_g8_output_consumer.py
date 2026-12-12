"""Exercise the offline report comparison with synthetic ordinary observations."""
import base64
import copy
import unittest

from test_sp218_r41_outcomes import BINDINGS, H, NETWORK, failure_fixture, obs


def replace_terminal_field(row, field, value):
    leg = row["canonical_legs"][0]
    row["history"][field] = copy.deepcopy(value)
    leg["history"][field] = copy.deepcopy(value)
    leg["block"]["miniBlocks"][0]["transactions"][0][field] = copy.deepcopy(value)


class G8OutputConsumerTest(unittest.TestCase):
    def report(self, step, row):
        results = obs.verify_segment_steps(
            {"steps": [step]}, [{"id": step["id"], "row": row}],
            dict(BINDINGS), dict(NETWORK), ["same"],
        )
        return {"segment": "synthetic-ordinary-comparison", "wallets": ["ordinary"],
                "network": dict(NETWORK), "funding": [], "results": results}

    def test_valid_reports_refuse_each_differing_canonical_output(self):
        # A6190, A6194–6195. Each changed arm passes native-shaped raw
        # observation validation; refusal must come from the paired consumer.
        step, reference = failure_fixture()
        events = [
            {"identifier": "signalError", "address": "ordinary", "data": "YQ=="},
            {"identifier": "writeLog", "address": "destination", "data": "Yg=="},
        ]
        logs = {"events": events}
        replace_terminal_field(reference, "logs", logs)
        reference["ordered_logs"] = [logs]
        reference_before = copy.deepcopy(reference)
        expected = self.report(step, reference)
        self.assertEqual([step["id"]], [key for key, _ in expected["results"]])
        expected_output = expected["results"][0][1]["result"]
        self.assertEqual(expected_output["ordered_logs"], [logs])
        self.assertEqual(expected_output["receipt_commitments"], [H("1")])
        self.assertEqual(expected_output["history"]["returnMessage"], "synthetic refusal")
        self.assertTrue(obs.compare_segment_results(expected, self.report(step, copy.deepcopy(reference))))

        event_cases = (
            ("event bytes", [{"identifier": "signalError", "address": "ordinary", "data": "Yw=="}, events[1]]),
            ("event order", list(reversed(events))),
            ("event destination", [events[0], {**events[1], "address": "other"}]),
        )
        for name, different_events in event_cases:
            with self.subTest(name=name):
                changed = copy.deepcopy(reference)
                changed_logs = {"events": different_events}
                replace_terminal_field(changed, "logs", changed_logs)
                changed["ordered_logs"] = [changed_logs]
                self.assert_only_output_differs(step, changed, expected, "ordered_logs", [changed_logs])

        changed = copy.deepcopy(reference)
        changed["canonical_legs"][0]["block"]["receiptsHash"] = H("7")
        changed["receipt_commitments"] = [H("7")]
        self.assert_only_output_differs(step, changed, expected, "receipt_commitments", [H("7")])

        changed = copy.deepcopy(reference)
        replace_terminal_field(changed, "returnMessage", "different native refusal detail")
        history = {**expected_output["history"], "returnMessage": "different native refusal detail"}
        self.assert_only_output_differs(step, changed, expected, "history", history)
        self.assertEqual(reference, reference_before)
        self.assertTrue(obs.compare_segment_results(expected, self.report(step, reference)))

    def test_v3_report_compares_each_arm_native_receipt(self):
        # A6194. Bind an ordinary fixture to its V3 execution result before
        # comparing reports. The carrying headers may differ across arms.
        step, reference = failure_fixture()
        candidate = copy.deepcopy(reference)
        self.attach_v3_receipt(reference, carrier_hash=H("3"), commitment=H("5"))
        self.attach_v3_receipt(candidate, carrier_hash=H("4"), commitment=H("5"))
        reference_before = copy.deepcopy(reference)
        candidate_before = copy.deepcopy(candidate)

        expected = self.report(step, reference)
        self.assertEqual(expected["results"][0][1]["result"]["receipt_commitments"], [H("5")])
        self.assertEqual(expected, self.report(step, candidate))
        self.assertTrue(obs.compare_segment_results(expected, self.report(step, candidate)))

        different = copy.deepcopy(candidate)
        self.attach_v3_receipt(different, carrier_hash=H("4"), commitment=H("6"))
        self.assert_only_output_differs(step, different, expected, "receipt_commitments", [H("6")])

        # The comparison cannot use the reported commitment when its native
        # source is missing, even though the ordinary transaction is intact.
        no_native_source = copy.deepcopy(candidate)
        del no_native_source["canonical_legs"][0]["execution_native_header"]
        with self.assertRaisesRegex(obs.ObservationFailure, "^native execution receipt commitment unavailable$"):
            self.report(step, no_native_source)
        self.assertEqual(reference, reference_before)
        self.assertEqual(candidate, candidate_before)

    @staticmethod
    def attach_v3_receipt(row, *, carrier_hash, commitment):
        def wire(digest):
            return base64.b64encode(bytes.fromhex(digest)).decode()

        leg = row["canonical_legs"][0]
        block = leg["block"]
        block.pop("receiptsHash", None)
        block.update(round=20, epoch=3)
        projection = dict(headerHash=block["hash"], headerNonce=block["nonce"],
                          headerRound=block["round"], headerEpoch=block["epoch"], rootHash=H("9"))
        execution = dict(hash=carrier_hash, nonce=3, round=21, epoch=3, shard=0,
                         status="on-chain", prevBlockHash=block["hash"], executionResults=[projection])
        native = dict(nonce=execution["nonce"], round=execution["round"], epoch=execution["epoch"],
                      shardID=execution["shard"], prevHash=wire(block["hash"]))
        base = {**projection, "headerHash": wire(block["hash"]), "rootHash": wire(projection["rootHash"])}
        native["executionResults"] = [dict(baseExecutionResult=base, receiptsHash=wire(commitment))]
        leg.update(execution_block=execution,
                   execution_status={"erd_shard_id": 0, "erd_highest_final_nonce": execution["nonce"]},
                   execution_native_header=native)
        row["receipt_commitments"] = [commitment]

    def assert_only_output_differs(self, step, changed, expected, field, value):
        snapshot = copy.deepcopy(changed)
        checked = self.report(step, changed)
        exact = copy.deepcopy(expected)
        exact["results"][0][1]["result"][field] = value
        self.assertEqual(checked, exact)
        with self.assertRaisesRegex(obs.ObservationFailure, "^matched ordinary segment equivalence differs: results$"):
            obs.compare_segment_results(expected, checked)
        self.assertEqual(changed, snapshot)
