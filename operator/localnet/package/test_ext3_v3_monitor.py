"""The selected live monitor must wait for every role beyond V3 activation."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).parent / "templates" / "monitor.py"
spec = importlib.util.spec_from_file_location("ext3_monitor", path)
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)
selection = {"activation_epoch": 2, "activation_round": 40, "minimum_rounds_per_role": 20}
roles = [f"observer{i}" for i in range(4)] + [f"validator{i}" for i in range(8)]


class V3RehearsalMonitorTests(unittest.TestCase):
    def test_all_twelve_roles_must_pass_twenty_v3_rounds(self):
        first = {}
        self.assertFalse(monitor.v3_rehearsal_progress(first, {r: (1, 39) for r in roles}, selection))
        self.assertEqual(first, {})
        self.assertFalse(monitor.v3_rehearsal_progress(first, {r: (2, 40) for r in roles}, selection))
        self.assertFalse(monitor.v3_rehearsal_progress(first, {r: (2, 60) if r != "observer3" else (2, 59)
                                                            for r in roles}, selection))
        self.assertTrue(monitor.v3_rehearsal_progress(first, {r: (2, 60) for r in roles}, selection))

    def test_late_role_gets_its_own_full_window(self):
        first = {}
        first_sample = {r: (2, 40) if r != "validator7" else (1, 39) for r in roles}
        self.assertFalse(monitor.v3_rehearsal_progress(first, first_sample, selection))
        self.assertFalse(monitor.v3_rehearsal_progress(first, {r: (2, 60) for r in roles}, selection))
        self.assertTrue(monitor.v3_rehearsal_progress(first, {r: (2, 80) for r in roles}, selection))

    def test_missing_role_or_changed_selection_refuses(self):
        with self.assertRaises(ValueError):
            monitor.v3_rehearsal_progress({}, {r: (2, 60) for r in roles[:-1]}, selection)
        with self.assertRaises(ValueError):
            monitor.v3_rehearsal_progress({}, {r: (2, 60) for r in roles}, selection | {"minimum_rounds_per_role": 19})


if __name__ == "__main__":
    unittest.main()
