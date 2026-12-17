"""An explicit pair clock must replace the generator's wall-clock default."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).resolve().parent / "sp218_clock.py"


class ClockTests(unittest.TestCase):
    def test_fixed_future_clock_is_byte_replayable_and_refuses_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"nodesSetup.json"
            path.write_text('{"startTime":101,"other":true}\n')
            selected=int(time.time())+7200
            def run(value):
                return subprocess.run([sys.executable,"-I","-B",str(SCRIPT),str(path),value],
                                      capture_output=True,text=True)
            first=run(str(selected))
            self.assertEqual(first.returncode,0,first.stderr)
            body=path.read_bytes()
            self.assertEqual(json.loads(body)["startTime"],selected)
            second=run(str(selected))
            self.assertEqual(second.returncode,0,second.stderr)
            self.assertEqual(path.read_bytes(),body)
            for bad in ("0","-1","later",str(int(time.time())-1)):
                self.assertNotEqual(run(bad).returncode,0)
                self.assertEqual(path.read_bytes(),body)


if __name__ == "__main__": unittest.main()
