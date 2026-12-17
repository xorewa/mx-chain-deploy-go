import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp218_select_issuer import select

ISSUER = "erd1dxhrfnuaehlw908ml3jca8ltjzmml9nzadaqsr4hv6yngx22dmxq8c6hf5"
LABEL = "SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)"


class SelectedIssuerTest(unittest.TestCase):
    def test_explicit_public_issuer_is_fresh_and_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "config"
            config.mkdir()
            (config / "genesis.json").write_text(json.dumps([
                {"address": "owner", "balance": "10"},
                {"address": "legacy-issuer", "balance": "10"}]))
            selected = root / "signers.json"
            selected.write_text(json.dumps({"schema": "sp218-synthetic-public-signers-r1", "label": LABEL,
                "addresses": {"issuer": {"address": ISSUER, "shard": 0}}}))
            pin = hashlib.sha256(selected.read_bytes()).hexdigest()
            output = select(config, selected, pin)
            self.assertEqual(json.loads(output.read_bytes()),
                             {"schema": "sp218-synthetic-issuer-v1", "issuer": ISSUER})
            with self.assertRaises(FileExistsError):
                select(config, selected, pin)
            output.unlink()
            with self.assertRaisesRegex(ValueError, "hash differs"):
                select(config, selected, "0" * 64)
            (config / "genesis.json").write_text(json.dumps([
                {"address": "owner", "balance": "10"},
                {"address": ISSUER, "balance": "0"}]))
            with self.assertRaisesRegex(ValueError, "fresh genesis"):
                select(config, selected, pin)
            (config / "genesis.json").write_text('[]')
            with self.assertRaisesRegex(ValueError, "fresh genesis"):
                select(config, selected, pin)


if __name__ == "__main__":
    unittest.main()
