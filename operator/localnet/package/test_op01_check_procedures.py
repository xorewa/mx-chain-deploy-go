import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("op01_check", HERE / "op01-check-procedures.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class ProcedureInventory(unittest.TestCase):
    def test_exact_archive_and_mutated_member(self):
        with tempfile.TemporaryDirectory() as temp:
            package = Path(temp)
            target = package / "p7/procedures"
            target.mkdir(parents=True)
            inventory = json.loads((HERE / "OP01_PROCEDURE_INVENTORY.json").read_bytes())
            (package / "p7/op01-procedure-inventory.json").write_bytes(
                (HERE / "OP01_PROCEDURE_INVENTORY.json").read_bytes())
            for name in inventory["members"]:
                shutil.copyfile(HERE / name, target / name)
            checker.check(package)
            path = target / "op01-breg.py"
            path.write_bytes(path.read_bytes() + b"\n# changed\n")
            with self.assertRaisesRegex(ValueError, "procedure differs"):
                checker.check(package)
            self.assertNotEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                                inventory["members"]["op01-breg.py"])


if __name__ == "__main__":
    unittest.main()
