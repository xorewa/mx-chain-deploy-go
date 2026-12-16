"""Offline clock test for the admitted SP2-13 kit; no network role is launched."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


LAUNCH = Path(__file__).with_name("launch.sh")


def write(path, body, executable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    if executable:
        path.chmod(0o755)


class LaunchClockTests(unittest.TestCase):
    def run_kit(self, window, preflight_delay=""):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            genesis = 1000
            clock = root / "virtual-clock"
            clock.write_text("700")
            complete_marker = root / "complete-clock"
            session_marker = root / "session-clock"
            manifest = root / "build/c22n33/manifest.json"
            write(manifest, json.dumps({"clock": {"genesis_start": genesis,
                                                 "operator_window": window}}))
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            attempt = root / "evidence/f_lanes/f1-sp213-localnet-20261207/attempt-29"
            admission = f"manifest_sha256={digest}\n"
            write(attempt / "ADMIT.txt", admission)
            write(attempt.parent / "ADMIT.txt", admission)
            write(attempt / "SEALED.txt", (f"manifest_sha256={digest}\n"
                                                  f"native_identity={'a' * 64}\n"
                                                  "package_path=build/c22n33\n"
                                                  "genesis_start=1000\n"
                                                  "operator_window=760..985\n"))
            write(root / "build/sp213-kit/c34/kitlib.py", "")
            write(root / "build/sp213-kit/c34/f1window.py", "print('F1_OK')\n")
            package = root / "build/claude-sp213-composed-20261207/operator/localnet/package"
            write(package / "staged-window.py", "import os\nfrom pathlib import Path\n"
                                                  "Path(os.environ['COMPLETE_MARKER']).write_text("
                                                  "Path(os.environ['FAKE_CLOCK']).read_text())\n")
            write(package / "run.sh", "#!/bin/bash\n"
                                      "if [ \"$1\" = preflight ] && [ -n \"${PREFLIGHT_DELAY:-}\" ]; then "
                                      "sleep \"$PREFLIGHT_DELAY\"; fi\n"
                                      "if [ \"$1\" = session ]; then "
                                      "date +%s > \"$SESSION_MARKER\"; fi\n", True)
            fake_bin = root / "fake-bin"
            write(fake_bin / "date", "#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\n"
                                      "print(Path(os.environ['FAKE_CLOCK']).read_text().strip() "
                                      "if sys.argv[1:] == ['+%s'] else 'virtual-time')\n", True)
            write(fake_bin / "sleep", "#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\n"
                                       "p=Path(os.environ['FAKE_CLOCK'])\n"
                                       "p.write_text(str(int(p.read_text())+int(sys.argv[1])))\n", True)
            scratch = root / "scratch"
            scratch.mkdir()
            env = dict(os.environ, DRWA_PROGRAMME_ROOT=str(root), FAKE_CLOCK=str(clock),
                       COMPLETE_MARKER=str(complete_marker), SESSION_MARKER=str(session_marker),
                       PREFLIGHT_DELAY=str(preflight_delay),
                       PATH=f"{fake_bin}:{os.environ['PATH']}")
            result = subprocess.run(["bash", str(LAUNCH), str(scratch), "29", "c22n33", "none"],
                                    env=env, text=True, capture_output=True, timeout=15)
            complete = complete_marker.read_text() if complete_marker.exists() else None
            session = session_marker.read_text().strip() if session_marker.exists() else None
            return result, complete, session

    def test_admitted_assembly_starts_at_genesis_minus_sixty(self):
        result, complete, session = self.run_kit([760, 985])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(complete, "760")
        self.assertEqual(session, "940")

    def test_mismatched_window_refuses_before_completion_or_launch(self):
        result, complete, session = self.run_kit([759, 985])
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(complete)
        self.assertIsNone(session)

    def test_preflight_that_misses_target_never_starts_a_session(self):
        result, complete, session = self.run_kit([760, 985], preflight_delay=181)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(complete, "760")
        self.assertIsNone(session)


if __name__ == "__main__":
    unittest.main()
