"""Exercise the offline report comparison with synthetic ordinary observations."""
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

    def assert_only_output_differs(self, step, changed, expected, field, value):
        snapshot = copy.deepcopy(changed)
        checked = self.report(step, changed)
        exact = copy.deepcopy(expected)
        exact["results"][0][1]["result"][field] = value
        self.assertEqual(checked, exact)
        with self.assertRaisesRegex(obs.ObservationFailure, "^matched ordinary segment equivalence differs: results$"):
            obs.compare_segment_results(expected, checked)
        self.assertEqual(changed, snapshot)
