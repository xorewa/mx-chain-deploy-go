import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class OrdinaryRunnerTest(unittest.TestCase):
    def test_monitor_default_and_sealed_ordinary(self):
        # Detached synthetic commands, no node, transaction or native receipt.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            health = root / 'pinned/node-source/scripts/testnet/health.sh'
            health.parent.mkdir(parents=True)
            health.write_text('echo health\n')
            (root / 'monitor.py').write_text('print("visibility")\n')
            shutil.copyfile(HERE / 'templates/monitor.sh', root / 'monitor.sh')
            manifest = root / 'manifest.json'
            manifest.write_text('{}')
            def observe():
                return subprocess.check_output(['/bin/bash', str(root / 'monitor.sh')], text=True).splitlines()
            self.assertEqual(observe(), ['health', 'visibility'])
            runner = root / 'run-ordinary.sh'
            runner.write_text('echo synthetic-ordinary\n')
            source = root / 'ordinary-runner-source'
            source.mkdir()
            package = source / 'package.json'
            package.write_text('{"type":"module"}')
            dependency = source / 'node_modules/.pnpm/example/node_modules/example'
            dependency.mkdir(parents=True)
            (dependency / 'package.json').write_text('{"name":"example","exports":"./index.js"}')
            (dependency / 'index.js').write_text('export default 1;')
            alternate = source / 'node_modules/.pnpm/example/node_modules/alternate'
            alternate.mkdir()
            (alternate / 'package.json').write_text('{"name":"alternate"}')
            link = source / 'node_modules/example'
            link.symlink_to('.pnpm/example/node_modules/example', target_is_directory=True)
            helper = root / 'ordinary-runtime-inventory.py'
            shutil.copyfile(HERE / 'lifecycle/ordinary-runtime-inventory.py', helper)
            subprocess.run(['python3', '-I', '-B', str(helper), 'create', str(root)], check=True)
            inventory_json = root / 'ordinary-runtime-inventory.json'
            members = json.loads(inventory_json.read_text())['members']
            self.assertEqual(members['package.json'], {'kind': 'file',
                'sha256': hashlib.sha256(package.read_bytes()).hexdigest(), 'bytes': package.stat().st_size})
            self.assertEqual(members['node_modules/example'],
                {'kind': 'link', 'target': '.pnpm/example/node_modules/example'})
            self.assertEqual(members['node_modules/.pnpm/example/node_modules/example/index.js']['kind'], 'file')
            inventory = root / 'ordinary-runtime.sha256'
            inventory.write_text(''.join(
                f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
                for p in (runner, helper, inventory_json)))
            manifest.write_text(json.dumps({'ordinary_runtime_sha256': hashlib.sha256(inventory.read_bytes()).hexdigest()}))
            self.assertEqual(observe(), ['health', 'visibility', 'synthetic-ordinary'])

            # Inert fixture variation only: never import or execute either module.
            def assert_refused():
                result = subprocess.run(['/bin/bash', str(root / 'monitor.sh')],
                                        text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertIn('ordinary runtime census differs', result.stderr)

            with self.subTest('changed resolution link'):
                original_target = link.readlink()
                link.unlink()
                link.symlink_to('.pnpm/example/node_modules/alternate', target_is_directory=True)
                assert_refused()
                link.unlink()
                link.symlink_to(original_target, target_is_directory=True)
            with self.subTest('changed package metadata'):
                original_package = package.read_bytes()
                package.write_text('{"type":"commonjs"}')
                assert_refused()
                package.write_bytes(original_package)
            self.assertEqual(observe(), ['health', 'visibility', 'synthetic-ordinary'])


class OrdinaryRuntimeSealTest(unittest.TestCase):
    def test_sp213_procedure_is_copied_and_sealed_with_the_ordinary_runtime(self):
        # Runs the sealing tail of build-ordinary-runner.sh (from the SP2-13 copy to the inventory) on a synthetic
        # assembly; the SDK install and build before it need the pinned material source and are not run here.
        script = (HERE / 'lifecycle/build-ordinary-runner.sh').read_text()
        tail = script[script.index('# SP2-13 OP-05 and composed-fault procedures'):]
        with tempfile.TemporaryDirectory() as directory:
            assembly = Path(directory).resolve()
            for name in ('run-ordinary.sh', 'ordinary-runtime-inventory.py'):
                shutil.copyfile(HERE / 'lifecycle' / name, assembly / name)
            node = assembly / 'synthetic-node'
            node.write_text('synthetic node\n')
            (assembly / 'ordinary-runner-node.txt').write_text(str(node) + '\n')
            (assembly / 'ordinary-runner-source').mkdir()
            (assembly / 'ordinary-runner-source/member.mjs').write_text('synthetic\n')
            subprocess.run(['/bin/bash', '-c', 'set -euo pipefail\n' + tail], check=True,
                           env={'PATH': '/usr/bin:/bin', 'here': str(HERE / 'lifecycle'), 'assembly': str(assembly)})
            names = sorted(p.name for p in assembly.glob('*.py'))
            self.assertEqual(names, ['composed_fault.py', 'ordinary-runtime-inventory.py', 'restart_procedure.py',
                                     'role_restart.py'])
            listed = {line.split('  ', 1)[1]: line.split('  ', 1)[0]
                      for line in (assembly / 'ordinary-runtime.sha256').read_text().splitlines()}
            for name in ('role_restart.py', 'restart_procedure.py', 'composed_fault.py'):
                self.assertEqual(listed.get(name), hashlib.sha256((HERE / 'lifecycle' / name).read_bytes()).hexdigest())
            # The runner entry copies are sealed through the ordinary-runner-source listing (the build copies
            # ordinary-composed.mjs and ordinary-composed-core.mjs into the driver package before this tail).
            self.assertIn('ordinary-{esdt,balance,observation,canonical,assert,composed,composed-core}.mjs', script)
            subprocess.run(['sha256sum', '--check', '--status', 'ordinary-runtime.sha256'], cwd=assembly, check=True)
