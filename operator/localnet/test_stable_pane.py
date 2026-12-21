"""No-node regression for numeric tmux pane reuse in a D16 session."""
import os
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from launch_startup_view import STABLE_PANE_TMUX, INNER


class NativeStartGuardTests(unittest.TestCase):
    def test_start_refuses_dispatched_but_dead_role_and_still_shuts_down(self):
        with tempfile.TemporaryDirectory(prefix="x59-start-guard-") as directory:
            root=Path(directory); out=root/'out'; out.mkdir()
            marker=root/'health-called'
            guard={"executable": os.path.realpath('/usr/bin/python3'), "cwd": str(root),
                   "roles": [{"id":"validator0","working_directory":str(root/'validator0')}]}
            steps=[{"name":"start","argv":["/bin/true"],"cwd":str(root),"timeout":5},
                   {"name":"health","argv":["/usr/bin/touch",str(marker)],"cwd":str(root),"timeout":5},
                   {"name":"shutdown","argv":["/bin/true"],"cwd":str(root),"timeout":5}]
            resolver = Path(__file__).with_name('public_manifest_paths.py')
            shutil.copyfile(resolver, root / resolver.name)
            plan=root/'plan.json'; plan.write_text(json.dumps({"steps":steps,"out":str(out),"work":str(root),
                                                "assembly":str(root),"public_path_resolver_sha256":
                                                hashlib.sha256(resolver.read_bytes()).hexdigest(),
                                                "native_role_guard":guard}))
            failed=subprocess.run(['/usr/bin/python3','-I','-B','-c',INNER,str(plan)],capture_output=True,text=True,timeout=10)
            self.assertEqual(failed.returncode,1,failed.stderr)
            result=json.loads((out/'RESULT.json').read_text())['results']
            self.assertEqual([(v['name'],v['exit']) for v in result],[('start',1),('shutdown',0)])
            self.assertEqual(result[0]['native_role_guard']['missing'],['validator0'])
            self.assertFalse(marker.exists())
            role=subprocess.Popen(['/usr/bin/python3','-I','-B','-c','import time; time.sleep(20)',
                                   '-working-directory',str(root/'validator0')],cwd=root,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                passed=subprocess.run(['/usr/bin/python3','-I','-B','-c',INNER,str(plan)],capture_output=True,text=True,timeout=10)
                self.assertEqual(passed.returncode,0,passed.stderr)
                result=json.loads((out/'RESULT.json').read_text())['results']
                self.assertEqual([(v['name'],v['exit']) for v in result],
                                 [('start',0),('health',0),('shutdown',0)])
                self.assertTrue(marker.exists())
            finally:
                role.terminate(); role.wait(timeout=5)


@unittest.skipUnless(shutil.which("tmux") == "/usr/bin/tmux", "operator tmux unavailable")
class StablePaneTests(unittest.TestCase):
    def test_exited_role_does_not_redirect_next_role_to_stale_index(self):
        with tempfile.TemporaryDirectory(prefix="x59-pane-") as directory:
            root = Path(directory)
            wrapper = root / "tmux"
            wrapper.write_text(STABLE_PANE_TMUX)
            wrapper.chmod(0o700)
            socket = root / "operator.sock"
            env = os.environ | {
                "PATH": str(root) + ":/usr/bin:/bin",
                "TMUX_SOCKET": str(socket),
                "DRWA_TMUX_PANE_STATE": str(root / "pane-state"),
            }

            def tmux(*args):
                return subprocess.run(
                    ["tmux", "-f", "/dev/null", "-S", str(socket), *args],
                    env=env, capture_output=True, text=True, timeout=10,
                )

            short = subprocess.run(["tmux", "-V"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(short.returncode, 0, short.stderr)
            self.assertTrue(short.stdout.startswith("tmux "))

            self.assertEqual(tmux("new-session", "-d", "-s", "sp2-runtime").returncode, 0)
            try:
                self.assertEqual(tmux("send-keys", "-t", "sp2-runtime:0.0", "exec sleep 30", "C-m").returncode, 0)
                self.assertEqual(tmux("split-window", "-t", "sp2-runtime:0").returncode, 0)
                self.assertEqual(tmux("send-keys", "-t", "sp2-runtime:0.1", "exec true", "C-m").returncode, 0)
                for _ in range(100):
                    panes = tmux("list-panes", "-t", "sp2-runtime:0", "-F", "#{pane_index}:#{pane_id}")
                    if panes.returncode == 0 and len(panes.stdout.splitlines()) == 1:
                        break
                    time.sleep(0.05)
                self.assertEqual(panes.returncode, 0)
                self.assertEqual(len(panes.stdout.splitlines()), 1)

                self.assertEqual(tmux("split-window", "-t", "sp2-runtime:0").returncode, 0)
                panes = tmux("list-panes", "-t", "sp2-runtime:0", "-F", "#{pane_index}:#{pane_id}")
                self.assertEqual(len(panes.stdout.splitlines()), 2)
                self.assertTrue(panes.stdout.splitlines()[-1].startswith("1:%"))
                sent = tmux("send-keys", "-t", "sp2-runtime:0.2", "exec sleep 30", "C-m")
                self.assertEqual(sent.returncode, 0, sent.stderr)
                selected = None
                for _ in range(20):
                    selected = tmux("display-message", "-p", "-t", "sp2-runtime:0.1", "#{pane_current_command}")
                    if selected.returncode == 0 and selected.stdout.strip() == "sleep":
                        break
                    time.sleep(0.05)
                self.assertEqual(selected.returncode, 0, selected.stderr)
                self.assertEqual(selected.stdout.strip(), "sleep")
            finally:
                tmux("kill-server")
