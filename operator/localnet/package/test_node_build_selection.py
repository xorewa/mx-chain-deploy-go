"""Detached positive build-selection checks using inert, unexecuted Go fixtures."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import node_build_selection as selection


class BuildSelectionTests(unittest.TestCase):
    def test_selected_signed_source(self):
        commit = 'a'*40
        tree = 'b'*40
        pin = json.dumps({'commit': commit})
        lock = ('replace github.com/multiversx/mx-chain-go => github.com/xorewa/mx-chain-go '
                'v0.0.0-19700101000000-aaaaaaaaaaaa')
        with patch.object(selection, 'git', side_effect=[pin, commit, '0', lock,
                                                        'G\n'+selection.SIGNER, tree]) as git:
            self.assertEqual(selection.selected_signed_source('node', commit, 'deploy'),
                             {'commit': commit, 'tree': tree})
            self.assertEqual(git.call_args_list[0].args,
                             ('deploy', 'show', 'HEAD:operator/localnet/package/node-pin.json'))
            self.assertEqual(git.call_args_list[3].args, ('deploy', 'show', 'HEAD:go.mod'))
            self.assertEqual(git.call_args_list[4].args, ('node', 'show', '-s', '--format=%G?%n%GF', commit))

    def test_actual_ordinary_and_qualification_builds_and_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/'node-source'
            cmd = source/'cmd/node'
            owner = source/'process/drwa/d16qualification'
            host = source/'node'
            cmd.mkdir(parents=True)
            owner.mkdir(parents=True)
            host.mkdir(parents=True)
            (root/'components').mkdir()
            (source/'go.mod').write_text('module github.com/multiversx/mx-chain-go\n\ngo 1.23\n')
            (cmd/'main.go').write_text(
                'package main\nimport "'+selection.OWNER+'"\n'
                'import nodehost "github.com/multiversx/mx-chain-go/node"\n'
                'var appVersion string\nfunc main(){ println(d16qualification.Enabled, nodehost.ReceiptSchema, appVersion) }\n')
            (owner/'enabled.go').write_text('//go:build '+selection.TAG+'\n\n'
                                            'package d16qualification\nconst Enabled = true\n')
            (host/'drwaD16Receipt_linux.go').write_text('//go:build '+selection.TAG+' && linux\n\n'
                                                       'package node\nconst ReceiptSchema = "fixture"\n')
            (host/'drwaD16Receipt_disabled.go').write_text('//go:build !'+selection.TAG+' || !linux\n\n'
                                                          'package node\nconst ReceiptSchema = "ordinary"\n')
            (owner/'disabled.go').write_text('//go:build !'+selection.TAG+'\n\n'
                                             'package d16qualification\nconst Enabled = false\n')
            # Give the fixture its own real VCS root. Go's normal auto-VCS
            # discovery must not inherit the surrounding workspace's Git marker.
            # This is a synthetic test-only commit, never a signed source claim.
            selection.git(source, 'init', '--quiet', '--template=')
            selection.git(source, 'add', '--all')
            subprocess.run(['git', '-C', str(source), '-c', 'user.name=Detached fixture',
                            '-c', 'user.email=fixture@example.invalid', 'commit',
                            '--quiet', '--no-gpg-sign', '-m', 'Inert build selection fixture'],
                           check=True)
            self.assertEqual(Path(selection.git(cmd, 'rev-parse', '--show-toplevel')), source.resolve())
            self.assertEqual(selection.git(source, 'status', '--porcelain'), '')
            node_identity = {'commit': selection.git(source, 'rev-parse', 'HEAD'),
                             'tree': selection.git(source, 'rev-parse', 'HEAD^{tree}')}
            # No executable is invoked. The ordinary selection has no receipt or tag.
            binary = root/'components/node'
            selection.main(['fixture', node_identity['commit'], str(root), 'ordinary'])
            ordinary_identity = selection.artifact_identity(binary)
            ordinary_info = selection.go_output(source, 'version', '-m', str(binary))
            self.assertNotIn('-tags=', ordinary_info)
            self.assert_fixture_revision(source, ordinary_info, node_identity)
            self.assertFalse((root/'node-build-selection.json').exists())
            ordinary_owner = json.loads(selection.go_output(source, 'list', '-json', selection.OWNER))
            self.assertEqual(ordinary_owner['GoFiles'], ['disabled.go'])
            ordinary_host = json.loads(selection.go_output(source, 'list', '-json', './node'))
            self.assertEqual(ordinary_host['GoFiles'], ['drwaD16Receipt_disabled.go'])
            self.check_static_fixture(source, binary, node_identity, None)

            with patch.object(selection, 'selected_signed_source', return_value=node_identity):
                selection.main(['fixture', node_identity['commit'], str(root), selection.QUALIFICATION])
            receipt = json.loads((root/'node-build-selection.json').read_text())
            identity = {'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                        'bytes': binary.stat().st_size}
            self.assertNotEqual(identity, ordinary_identity)
            self.assert_fixture_revision(source, selection.go_output(source, 'version', '-m', str(binary)),
                                         node_identity)
            expected = {'command': selection.COMMAND, 'build_tag': selection.TAG,
                        'member': 'node/node', 'executable': identity, 'node': node_identity,
                        'signature': 'G', 'signer_fingerprint': selection.SIGNER,
                        'scope': 'QUALIFICATION-ONLY-NOT-ADMITTED'}
            self.assertEqual(receipt, expected)
            release = {'native_source': {'node': node_identity},
                       'binary_members': {'node': {'binary_sha256': identity['sha256'],
                                                   'bytes': identity['bytes']}}}
            # Exercise the same static release+member binding as sealing and staged verification.
            self.assertEqual(selection.bound_selection(receipt, release, node_identity, identity),
                             expected)
            copied = root/'copied-node'
            shutil.copyfile(binary, copied)
            self.assertEqual(selection.executable_selection(source, copied),
                             {key: expected[key] for key in ('command', 'build_tag', 'member', 'executable')})
            self.check_static_fixture(source, binary, node_identity, receipt)
            (host/'drwaD16Receipt_linux.go').rename(host/'receipt_renamed.go')
            with self.assertRaisesRegex(ValueError, 'qualification-only native owner'):
                selection.selected_native_owner(source)

    def assert_fixture_revision(self, source, info, node_identity):
        # The established CI job explicitly disables VCS stamps; leave its
        # flags untouched. Normal Go invocation must stamp this fixture's revision.
        if '-buildvcs=false' not in selection.go_output(source, 'env', 'GOFLAGS').split():
            self.assertIn('\tbuild\tvcs=git', info.splitlines())
            self.assertIn('\tbuild\tvcs.revision='+node_identity['commit'], info.splitlines())
            self.assertIn('\tbuild\tvcs.modified=false', info.splitlines())

    def check_static_fixture(self, source, binary, identity, receipt):
        # Reuse existing package fixtures; fixed historical clock, no admission,
        # stage/window completion, namespace, native configuration or execution.
        import test_package
        from test_native_vm_artifacts import fixture_artifacts
        from test_public_receipts import populate_fixture_members, fixture_receipts
        fixture = test_package.PackageTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        # The real assembler places the selected source under this assembly.
        # Keep the synthetic build outside, but seal against that same selected
        # path shape so the public manifest has no host source operand.
        selected_source = fixture.root / 'pinned/node-source'
        selected_source.mkdir(parents=True)
        fixture_artifacts(fixture.root/'fixture-modules', fixture.pkg/'native-vm')
        fixture.config_fixture(qualification=receipt is not None)
        populate_fixture_members(fixture.pkg)
        for name in ('initial-programme.bin', 'deployment-identity.bin'):
            (fixture.cfg/name).write_bytes(b'inert fixture')
        genesis = int(time.time())+3000 if receipt is not None else 1500000000
        (fixture.cfg/'nodesSetup.json').write_text(json.dumps({'startTime': genesis}))
        for name in ('node/termui', 'seednode/seednode', 'proxy/proxy', 'filegen/filegen'):
            member = fixture.pkg/name
            member.parent.mkdir(exist_ok=True)
            member.write_bytes(b'inert fixture')
        shutil.copyfile(binary, fixture.pkg/'node/node')
        mode = 'ordinary'
        if receipt is not None:
            (fixture.root/'pinned').mkdir(exist_ok=True)
            (fixture.root/'pinned/node-build-selection.json').write_text(json.dumps(receipt))
            mode = selection.QUALIFICATION
        sources = fixture.root/'sources.json'
        sources.write_text(json.dumps({name: identity for name in ('node','deploy','proxy','material')}))
        for name in ('monitor.py','monitor.sh'):
            (fixture.root/name).write_text('inert fixture')
        for script, args in (('make-profile.py', (fixture.pkg, sources)),
                             ('seal-package.py', (fixture.root, selected_source, mode))):
            result = test_package.run(script, *args)
            self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((fixture.root/'manifest.json').read_text())
        self.assertEqual(manifest.get('node_build_selection'), receipt)
        self.assertEqual(manifest['clock']['operator_window'],
                         [genesis-(1200 if receipt is not None else 240), genesis-15])
        self.assertEqual(manifest['members']['node/node'], selection.artifact_identity(binary))
        fixture_receipts(fixture.root, manifest)
        stage = test_package.load('staged_window', 'staged-window.py')
        static = stage.seal_record(fixture.root)
        self.assertEqual(stage.selected_start_target(static), genesis-(120 if receipt is not None else 45))
        self.assertEqual(static.get('node_build_selection'), receipt)
        self.assertEqual(static['status'], 'SEALED-ONLY-UNADMITTED')
        if receipt is not None:
            sealed = stage.stage(fixture.root)
            self.assertLess(sealed['sealed_unix'], genesis-1200)
            with self.assertRaises(ValueError):
                stage.complete(fixture.root)


if __name__ == '__main__':
    unittest.main()
