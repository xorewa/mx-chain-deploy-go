"""Offline receipt-seal tests. No node or network service is launched."""
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).with_name('launch_startup_view.py')
spec = importlib.util.spec_from_file_location('r8_operator', SOURCE)
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)
sys.path.insert(0, str(SOURCE.parent / 'package'))
from node_build_selection import NATIVE_RECEIPT_CONTRACT, require_native_receipt_contract


class NativeReceiptSeal(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        roles = []
        issued = {}
        receipts = []
        for prefix, count in (('observer', 4), ('validator', 8)):
            for index in range(count):
                role = f'{prefix}{index}'
                logs = root / role / 'logs'
                logs.mkdir(parents=True)
                file = logs / 'node.log'
                lines = [operator.NATIVE_OBSERVATION_PREFIX + json.dumps({
                    'phase': phase, 'binding': {'role': role, 'startup_record_sha256': 'a' * 64}
                }, separators=(',', ':')) for phase in operator.NATIVE_PHASES]
                file.write_text('\n'.join(lines) + '\n')
                info = file.stat()
                role_record = {'id': role, 'view_logs': str(logs),
                               'working_directory': '/sealed/' + role}
                roles.append(role_record)
                grant = {'subject': {'start_ticks': index + 1, 'pid': index + 100}}
                grant_sha = hashlib.sha256((json.dumps(grant, indent=2) + '\n').encode()).hexdigest()
                issued[role] = {'host_pid': index + 1000, 'grant': grant}
                for phase, line in zip(operator.NATIVE_PHASES, lines):
                    receipts.append({'role': role, 'host_pid': index + 1000, 'start_ticks': index + 1,
                                     'inside_pid': index + 100, 'writer_fds': {(info.st_dev, info.st_ino)},
                                     'grant_sha256': grant_sha, 'phase': phase, 'line': line,
                                     'wire_sha256': hashlib.sha256(line.encode()).hexdigest()})
        collector = operator.NativeReceiptCollector(root, roles, {'node_binary': '/unused'})
        self.addCleanup(collector.sock.close)
        collector.receipts = receipts
        return collector, issued, root

    def test_complete_twelve_role_seal(self):
        collector, issued, root = self.fixture()
        sealed = collector.seal(issued, root, 'b' * 64, 'c' * 64)
        aggregate = json.loads(Path(sealed['path']).read_text())
        self.assertEqual(12, len(aggregate['roles']))
        self.assertEqual(60, sum(len(role['phases']) for role in aggregate['roles']))
        self.assertTrue(all(role['accepted_grant_sha256'] == hashlib.sha256(
            (json.dumps(issued[role['role']]['grant'], indent=2) + '\n').encode()).hexdigest()
            for role in aggregate['roles']))
        self.assertTrue(all(role['writer'] == 'configured-file-logger' and
                            all(len(phase['selected_log_sha256']) == 64 for phase in role['phases'])
                            for role in aggregate['roles']))
        self.assertTrue(aggregate['native_grant_acceptance_established'])
        self.assertTrue(aggregate['aggregate_output_origin_established'])
        self.assertEqual(sealed['sha256'], hashlib.sha256(Path(sealed['path']).read_bytes()).hexdigest())

    def test_missing_receipt_refuses_aggregate(self):
        collector, issued, root = self.fixture()
        collector.receipts.pop()
        with self.assertRaisesRegex(ValueError, 'complete authenticated native receipt roster unavailable'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)
        self.assertFalse((root / 'NATIVE_D16_AGGREGATE.json').exists())

    def test_eleven_role_roster_refuses_even_when_internally_complete(self):
        collector, issued, root = self.fixture()
        collector.roles.pop('observer3')
        issued.pop('observer3')
        collector.receipts = [r for r in collector.receipts if r['role'] != 'observer3']
        collector.role_count = 11
        with self.assertRaisesRegex(ValueError, 'complete authenticated native receipt roster unavailable'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)
        self.assertFalse((root / 'NATIVE_D16_AGGREGATE.json').exists())

    def test_wrong_grant_or_writer_refuses_aggregate(self):
        collector, issued, root = self.fixture()
        collector.receipts[0]['grant_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'grant acceptance differs'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)
        collector.receipts[0]['grant_sha256'] = hashlib.sha256(
            (json.dumps(issued[collector.receipts[0]['role']]['grant'], indent=2) + '\n').encode()).hexdigest()
        collector.receipts[0]['writer_fds'] = {(0, 0)}
        with self.assertRaisesRegex(ValueError, 'selected log writer or bytes differ'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)
        self.assertFalse((root / 'NATIVE_D16_AGGREGATE.json').exists())

    def test_duplicate_phase_refuses_even_with_sixty_receipts(self):
        collector, issued, root = self.fixture()
        collector.receipts[1]['phase'] = collector.receipts[0]['phase']
        with self.assertRaisesRegex(ValueError, 'phase sequence incomplete or duplicated'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)
        self.assertFalse((root / 'NATIVE_D16_AGGREGATE.json').exists())

    def test_duplicate_json_field_refuses(self):
        with self.assertRaisesRegex(ValueError, 'duplicate native receipt field'):
            operator._unique_json('{"role":"observer0","role":"observer1"}')

    def test_native_receipt_frame_refuses_suffix_or_extra_line(self):
        for raw in (b'{}\nextra', b'{}\n\n', b'{}', b''):
            sender, receiver = socket.socketpair()
            with self.subTest(raw=raw), sender, receiver:
                if raw:
                    sender.sendall(raw)
                sender.shutdown(socket.SHUT_WR)
                with self.assertRaisesRegex(ValueError, 'native receipt frame differs'):
                    operator._native_receipt_wire(receiver)

    def test_unselected_kernel_peer_refuses_before_payload(self):
        collector, _, _ = self.fixture()
        sender, receiver = socket.socketpair()
        with sender, receiver:
            with self.assertRaisesRegex(ValueError, 'sender is not a selected child'):
                collector._read(receiver, -1)

    def test_unexpected_inspection_failure_invalidates_aggregate(self):
        collector, issued, root = self.fixture()
        collector._read = lambda _connection, _pid: (_ for _ in ()).throw(RuntimeError('inspection failed'))
        collector.start(0)
        with socket.socket(socket.AF_UNIX) as sender:
            sender.connect(str(collector.path))
        collector.close()
        self.assertIn('inspection failed', collector.errors)
        with self.assertRaisesRegex(ValueError, 'complete authenticated native receipt roster unavailable'):
            collector.seal(issued, root, 'b' * 64, 'c' * 64)

    def test_selected_log_search_crosses_read_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'node.log'
            raw = b'x' * 65535 + b'observation\n'
            file.write_bytes(raw)
            found, digest = operator._selected_log_contains(file, 'observation')
            self.assertTrue(found)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            self.assertFalse(operator._selected_log_contains(file, 'absent')[0])

    def test_static_seal_refuses_missing_receipt_contract(self):
        with self.assertRaisesRegex(ValueError, 'sealed D16 native receipt contract unavailable'):
            require_native_receipt_contract({'node_build_selection': {}})
        require_native_receipt_contract({'node_build_selection': {},
                                         'd16_native_receipt_contract': NATIVE_RECEIPT_CONTRACT})

    def test_long_assembly_path_still_binds_native_socket(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        admission = Path(temporary.name) / ('x' * 90)
        admission.mkdir()
        self.assertGreater(len(str(admission / operator.NATIVE_RECEIPT_SOCKET)), 108)
        collector = operator.NativeReceiptCollector(admission, [], {'node_binary': '/unused'})
        self.addCleanup(collector.sock.close)
        self.assertTrue(collector.path.is_socket())

    def test_kernel_peer_and_open_log_writer_are_observed(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        wd = root / 'observer1'
        logs = wd / 'logs'
        logs.mkdir(parents=True)
        role = {'id': 'observer1', 'working_directory': str(wd), 'view_logs': str(logs), 'cwd': str(Path.cwd())}
        collector = operator.NativeReceiptCollector(root, [role],
                                                   {'node_binary': sys.executable, 'startup_record_sha256': 'a' * 64})
        self.addCleanup(collector.sock.close)
        line = operator.NATIVE_OBSERVATION_PREFIX + json.dumps({
            'phase': 'pre_genesis_original_store',
            'binding': {'role': 'observer1', 'startup_record_sha256': 'a' * 64}}, separators=(',', ':'))
        script = '''import json,os,socket,sys,time
wd,path,line=sys.argv[sys.argv.index('-working-directory')+1:]
with open(wd+'/logs/node.log','w') as log:
 log.write(line+'\\n'); log.flush()
 message={'schema':'drwa-d16-native-role-receipt-v1','role':'observer1',
 'accepted_grant_sha256':'0'*64,'process_pid':os.getpid(),
 'writer':'configured-file-logger','writer_directory':wd+'/logs','observation_line':line}
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
  conn.connect(path); conn.sendall((json.dumps(message)+'\\n').encode())
 time.sleep(1)
'''
        argv = [sys.executable, '-c', script, '-working-directory', str(wd), str(collector.path), line]
        role['argv'] = ['nice', '-n', '10'] + argv
        child = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: child.kill() if child.poll() is None else None)
        collector.sock.settimeout(2)
        connection, _ = collector.sock.accept()
        with connection:
            receipt = collector._read(connection, child.pid)
        self.assertEqual('observer1', receipt['role'])
        self.assertEqual(child.pid, receipt['host_pid'])
        self.assertEqual(line, receipt['line'])
        self.assertEqual(1, len(receipt['writer_fds']))
        child.wait(timeout=3)
        child_error = child.stderr.read().decode()
        child.stderr.close()
        self.assertEqual(0, child.returncode, child_error)


    def test_read_only_log_holder_is_not_a_writer(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        wd = root / 'observer1'
        logs = wd / 'logs'
        logs.mkdir(parents=True)
        role = {'id': 'observer1', 'working_directory': str(wd), 'view_logs': str(logs), 'cwd': str(Path.cwd())}
        collector = operator.NativeReceiptCollector(root, [role],
                                                   {'node_binary': sys.executable, 'startup_record_sha256': 'a' * 64})
        self.addCleanup(collector.sock.close)
        line = operator.NATIVE_OBSERVATION_PREFIX + json.dumps({
            'phase': 'pre_genesis_original_store',
            'binding': {'role': 'observer1', 'startup_record_sha256': 'a' * 64}}, separators=(',', ':'))
        script = '''import json,os,socket,sys,time
wd,path,line=sys.argv[sys.argv.index('-working-directory')+1:]
with open(wd+'/logs/node.log','w') as initial:
 initial.write(line+'\\n')
with open(wd+'/logs/node.log','r') as log:
 message={'schema':'drwa-d16-native-role-receipt-v1','role':'observer1',
 'accepted_grant_sha256':'0'*64,'process_pid':os.getpid(),
 'writer':'configured-file-logger','writer_directory':wd+'/logs','observation_line':line}
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
  conn.connect(path); conn.sendall((json.dumps(message)+'\\n').encode())
 time.sleep(1)
'''
        argv = [sys.executable, '-c', script, '-working-directory', str(wd), str(collector.path), line]
        role['argv'] = ['nice', '-n', '10'] + argv
        child = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: child.kill() if child.poll() is None else None)
        collector.sock.settimeout(2)
        connection, _ = collector.sock.accept()
        with connection:
            with self.assertRaisesRegex(ValueError, 'no selected file logger'):
                collector._read(connection, child.pid)
        child.wait(timeout=3)
        child_error = child.stderr.read().decode()
        child.stderr.close()
        self.assertEqual(0, child.returncode, child_error)


if __name__ == '__main__':
    unittest.main()
