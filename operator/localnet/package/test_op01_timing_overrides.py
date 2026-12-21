import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('write_overrides', Path(__file__).with_name('write-overrides.py'))
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)


class OP01TimingOverridesTest(unittest.TestCase):
    def test_only_op01_selects_extended_lifetime(self):
        with tempfile.TemporaryDirectory() as temp:
            assembly = Path(temp)
            (assembly / 'package').mkdir()
            writer.generate(assembly)
            ordinary = (assembly / 'package/local-overrides.sh').read_text()
            self.assertIn('export LOCALNET_MAX_SECONDS=600\n', ordinary)
            writer.generate(assembly, op01_timing=True)
            op01 = (assembly / 'package/local-overrides.sh').read_text()
            self.assertIn('export LOCALNET_MAX_SECONDS=3600\n', op01)
            self.assertNotIn('export LOCALNET_MAX_SECONDS=600\n', op01)
            self.assertEqual(op01.replace('LOCALNET_MAX_SECONDS=3600', 'LOCALNET_MAX_SECONDS=600'), ordinary)


if __name__ == '__main__':
    unittest.main()
