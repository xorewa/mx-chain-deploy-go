import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('binder', Path(__file__).with_name('op01-bind-run-timing.py'))
binder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binder)


class BindTimingTest(unittest.TestCase):
    def test_both_modes_and_drift_refusal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for mode, values in binder.REPLACEMENTS.items():
                source, target = root / (mode + '-source'), root / (mode + '-target')
                source.mkdir()
                for name, (old, new) in values.items():
                    (source / name).write_text(old + '\n')
                binder.bind(mode, source, target)
                for name, (old, new) in values.items():
                    self.assertEqual((target / name).read_text(), new + '\n')
                    self.assertEqual((source / name).read_text(), old + '\n')
                (source / list(values)[0]).write_text('drift')
                with self.assertRaises(AssertionError):
                    binder.bind(mode, source, root / (mode + '-other'))


if __name__ == '__main__':
    unittest.main()
