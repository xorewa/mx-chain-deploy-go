"""Offline lock-transition controls; no Node build, network or transaction."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


class RepinNodeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.node = base / "node"
        self.node.mkdir()
        git(self.node, "init", "-q")
        (self.node / "source.txt").write_text("old\n")
        git(self.node, "add", ".")
        git(self.node, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "old")
        self.old = git(self.node, "rev-parse", "HEAD")
        (self.node / "source.txt").write_text("new\n")
        git(self.node, "add", ".")
        git(self.node, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "new")
        self.new = git(self.node, "rev-parse", "HEAD")
        self.tree = git(self.node, "rev-parse", "HEAD^{tree}")

        self.deploy = base / "deploy"
        package = self.deploy / "operator/localnet/package"
        package.mkdir(parents=True)
        workflow = self.deploy / ".github/workflows/drwa-deploy-ci.yml"
        workflow.parent.mkdir(parents=True)
        shutil.copyfile(HERE / "repin_node.sh", package / "repin_node.sh")
        (package / "node-pin.json").write_text(json.dumps({
            "branch": "drwa/sp2/old", "commit": self.old,
            "repository": "https://github.com/xorewa/mx-chain-go",
            "status": "old", "tree": git(self.node, "rev-parse", self.old + "^{tree}"),
        }, indent=2) + "\n")
        old_version = "v0.0.0-20261221000000-" + self.old[:12]
        (self.deploy / "go.mod").write_text(
            "module example.invalid/deploy\n\nreplace github.com/multiversx/mx-chain-go => "
            "github.com/xorewa/mx-chain-go " + old_version + "\n")
        (self.deploy / "go.sum").write_text(
            f"github.com/xorewa/mx-chain-go {old_version} h1:old\n"
            f"github.com/xorewa/mx-chain-go {old_version}/go.mod h1:old\n")
        workflow.write_text("locks:\n" + "".join(
            "          " + hashlib.sha256((self.deploy / name).read_bytes()).hexdigest()
            + "  " + name + "\n" for name in ("go.mod", "go.sum")))
        (package / "repin.sh").write_text('''#!/usr/bin/env bash
set -euo pipefail
python3 - "$(dirname "$0")" "$2" "$3" <<'PY'
import hashlib, json, os, pathlib, re, sys
package, branch, new = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
root = package.parents[2]
pin_path = package / 'node-pin.json'
pin = json.loads(pin_path.read_text())
old_version = re.search(r'github.com/xorewa/mx-chain-go (v0\\.0\\.0-[0-9]{14}-[0-9a-f]{12})',
                        (root / 'go.mod').read_text()).group(1)
new_version = 'v0.0.0-20261222000000-' + new[:12]
if not os.environ.get('TEST_LEAVE_PIN'):
    pin.update(branch=branch, commit=new)
pin_path.write_text(json.dumps(pin, indent=2) + '\\n')
mod = root / 'go.mod'
if not os.environ.get('TEST_LEAVE_MOD'):
    mod.write_text(mod.read_text().replace(old_version, new_version))
summation = root / 'go.sum'
if not os.environ.get('TEST_LEAVE_SUM'):
    summation.write_text(summation.read_text().replace(old_version, new_version))
workflow = root / '.github/workflows/drwa-deploy-ci.yml'
text = workflow.read_text()
if not os.environ.get('TEST_LEAVE_CI'):
    for name in ('go.mod', 'go.sum'):
        digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
        text = re.sub(r'(?m)^          [0-9a-f]{64}  ' + name + r'$',
                      '          ' + digest + '  ' + name, text)
    workflow.write_text(text)
PY
''')
        git(self.deploy, "init", "-q")
        git(self.deploy, "add", ".")
        git(self.deploy, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def run_repin(self, **extra):
        env = dict(os.environ, **extra)
        return subprocess.run(["bash", str(self.deploy / "operator/localnet/package/repin_node.sh"),
                               str(self.node), "drwa/sp2/new", self.new,
                               str(Path(self.temp.name) / "proxy")],
                              text=True, capture_output=True, env=env)

    def test_repin_updates_all_active_pins_and_tree(self):
        result = self.run_repin()
        self.assertEqual(result.returncode, 0, result.stderr)
        pin = json.loads((self.deploy / "operator/localnet/package/node-pin.json").read_text())
        self.assertEqual((pin["commit"], pin["tree"]), (self.new, self.tree))
        self.assertIn("old SHA is absent", result.stdout)
        self.assertNotIn(self.old[:12], (self.deploy / "go.mod").read_text())
        self.assertNotIn(self.old[:12], (self.deploy / "go.sum").read_text())

    def test_uninventoried_pin_refuses_before_mutation(self):
        (self.deploy / "other.lock").write_text("node=" + self.old + "\n")
        git(self.deploy, "add", "other.lock")
        result = self.run_repin()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("inventory differs", result.stderr)
        self.assertEqual(json.loads((self.deploy / "operator/localnet/package/node-pin.json").read_text())["commit"],
                         self.old)

    def test_missed_sum_pin_refuses(self):
        result = self.run_repin(TEST_LEAVE_SUM="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("go.sum checksums", result.stderr)

    def test_missed_node_pin_refuses(self):
        result = self.run_repin(TEST_LEAVE_PIN="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("new Node pin", result.stderr)

    def test_missed_module_replacement_refuses(self):
        result = self.run_repin(TEST_LEAVE_MOD="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("go.mod replacement", result.stderr)

    def test_missed_ci_digest_refuses(self):
        result = self.run_repin(TEST_LEAVE_CI="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CI lock digest", result.stderr)


if __name__ == "__main__":
    unittest.main()
