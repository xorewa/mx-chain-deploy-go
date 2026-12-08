"""Offline tests of the SP2-13 OP-05 procedure and its exit check: an in-memory synthetic chain and a fake
restart_role. No node, transaction, signal or network."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rp = load('restart_procedure_under_test', 'lifecycle/restart_procedure.py')
META = rp.META


def hx(label):
    """A 64-hex fixture hash for a readable label."""
    return hashlib.sha256(label.encode()).hexdigest()


SENDER, RECEIVER = 'erd1' + 's' * 58, 'erd1' + 'r' * 58
SHARDS = {0: {'observers': [{'id': 'observer0', 'port': 10000}], 'validators': [{'id': 'validator2', 'port': 9502},
                                                                                  {'id': 'validator3', 'port': 9503}]},
          1: {'observers': [{'id': 'observer1', 'port': 10001}], 'validators': [{'id': 'validator4', 'port': 9504},
                                                                                  {'id': 'validator5', 'port': 9505}]},
          META: {'observers': [{'id': 'observer3', 'port': 10003}], 'validators': [{'id': 'validator0', 'port': 9500}]}}
PORT_SHARD = {r['port']: s for s, g in SHARDS.items() for r in g['observers'] + g['validators']}

# mx-chain-logger-go v1.2.0, the node file logger's PlainFormatter (constants.go, plainFormatter.go,
# commonConverters.go): formatPlainString, formatArgsNoAnsi, message padded to 40, [logger name] padded to 20.
FORMAT_PLAIN_STRING = "%s[%s] %s %s %s %s\n"
FORMAT_ARG = "%s = %s "
# mx-chain-go 5123176d1f process/sync/storageBootstrap/baseStorageBootstrapper.go, logger "process/sync":
#   L223-230 log.Debug("storageBootstrapper.loadBlocks", "LastHeader", ..., "LastCrossNotarizedHeaders", ...,
#            "LastSelfNotarizedHeaders", ..., "HighestFinalBlockNonce", headerInfo.HighestFinalBlockNonce,
#            "NodesCoordinatorConfigKey", ..., "EpochStartTriggerConfigKey", ...)
#   L130     log.Debug("Load blocks does nothing as start from genesis")
#   L132-136 log.LogIfError(err, "function", "storageBootstrapper.loadBlocks", "operation", "SaveLastRound")
LOADED_MESSAGE = "storageBootstrapper.loadBlocks"
GENESIS_MESSAGE = "Load blocks does nothing as start from genesis"


def plain_line(level, message, *args, logger='process/sync'):
    rendered = ''.join(FORMAT_ARG % (args[i - 1], args[i]) for i in range(1, len(args), 2))
    # The level in its 5-character upstream form ("INFO ", "DEBUG"), as in the attempt-25 node logs.
    return FORMAT_PLAIN_STRING % (level.ljust(5), '2026-12-07 10:00:00.000', ('[%s]' % logger).ljust(20),
                                  '[0/1/12/(END_ROUND)]', message.ljust(40), rendered)


# The shard and meta commit records (shardblock.go L1351, metablock.go L1437), logger "process/block".
COMMITTED_MESSAGES = ('shard block has been committed successfully', 'meta block has been committed successfully')
HEADER_HASH = 'a1' * 32


def committed_line(nonce, digest=HEADER_HASH, epoch=0, shard=1, kind=0):
    return plain_line('INFO', COMMITTED_MESSAGES[kind], 'epoch', str(epoch), 'shard', str(shard),
                      'round', str(nonce + 1), 'nonce', str(nonce), 'hash', digest, logger='process/block')


def loaded_line(final, nonce=None, digest=HEADER_HASH, epoch=0, shard=1):
    header = 'shard %d, nonce %d, epoch %d, hash %s' % (shard, final if nonce is None else nonce, epoch, digest)
    return plain_line('DEBUG', LOADED_MESSAGE, 'LastHeader', header,
                      'LastCrossNotarizedHeaders', '[shard 4294967295, nonce 7, epoch 0, hash 0b]',
                      'LastSelfNotarizedHeaders', '[]', 'HighestFinalBlockNonce', str(final),
                      'NodesCoordinatorConfigKey', '0c', 'EpochStartTriggerConfigKey', '0d')


class World:
    """Synthetic public DTOs in the native API shapes; finals and blocks advance with the fake clock."""

    def __init__(self):
        self.t = 0.0
        self.phase = 'started'             # started -> advancing (every shard final advances with the clock)
        self.requests = []
        self.final = {0: 20, 1: 30, META: 40}
        self.ignore_block_nonce = False
        self.head_mismatch = False
        self.root_mismatch = False
        self.block_edit = None             # (port or None, nonce, function(block)) applied to one block read
        self.account_edit = None           # function(response) applied to every account read
        self.stopped = set()               # ports that serve no status (a stopped role)
        self.sender = {'address': SENDER, 'nonce': 5, 'balance': str(10 ** 18)}
        self.receiver = {'address': RECEIVER, 'nonce': 0, 'balance': '500'}

    def sleep(self, seconds):
        self.t += seconds
        if self.phase == 'advancing':
            for shard in self.final:
                self.final[shard] += 1

    def complete(self):
        self.phase = 'advancing'
        self.final[1] = 33

    def block(self, port, nonce):
        shard = PORT_SHARD[port]
        if nonce > self.final[shard] + 1:
            return None
        block_hash = hx('h%d-%d' % (shard, nonce))
        root = hx('r%d-%d' % (shard, nonce))
        if self.head_mismatch and port == 9504:
            block_hash = hx('fork%d-%d' % (shard, nonce))
        if self.root_mismatch and port == 9500:
            root = hx('fork-root%d-%d' % (shard, nonce))
        block = {'hash': block_hash, 'nonce': nonce, 'round': nonce + 100, 'shard': shard, 'stateRootHash': root}
        if self.block_edit and self.block_edit[0] in (None, port) and self.block_edit[1] == nonce:
            self.block_edit[2](block)
        return block

    def get(self, port, path):
        assert type(port) is int and path.startswith('/'), (port, path)
        self.requests.append((port, path))
        shard = PORT_SHARD[port]
        if path == '/node/status':
            if port in self.stopped:
                return None
            return {'metrics': {'erd_shard_id': shard, 'erd_nonce': self.final[shard] + 1,
                                'erd_highest_final_nonce': self.final[shard], 'erd_is_syncing': 0}}
        if path.startswith('/block/by-nonce/'):
            block = self.block(port, int(path.split('/')[3].split('?')[0]))
            return None if block is None else {'block': block}
        if path.startswith('/address/'):
            address, _, query = path[len('/address/'):].partition('?')
            account = {SENDER: self.sender, RECEIVER: self.receiver}.get(address, {'address': address, 'nonce': 0,
                                                                                    'balance': '1'})
            nonce = int(query.split('=')[1]) if query and not self.ignore_block_nonce else self.final[shard] + 1
            block = self.block(port, nonce)
            response = {'account': dict(account),
                        'blockInfo': {'nonce': nonce, 'hash': block.get('hash'),
                                      'rootHash': block.get('stateRootHash', hx('root-of-unreadable-block'))}}
            if self.account_edit:
                self.account_edit(response)
            return response
        raise AssertionError(path)


class Harness:
    def __init__(self, world=None):
        self.world = world or World()
        self.restarts = []
        self.log = None   # default: the upstream loadBlocks line with the role's own pre-stop final nonce
        self.original = None   # default: the original process's last commit is the loaded header
        self.on_restart = None
        self.restart_cost = 0
        self.shutdown = (True, [])
        self.budget = None
        self.role_bound = None

    def restart_role(self, role_id):
        self.restarts.append(role_id)
        if self.on_restart:
            self.on_restart(role_id)
        port = {r['id']: r['port'] for g in SHARDS.values() for r in g['observers'] + g['validators']}[role_id]
        shard = PORT_SHARD[port]
        before = {'erd_shard_id': shard, 'erd_highest_final_nonce': self.world.final[shard]}
        self.world.stopped.add(port)
        self.world.t += self.restart_cost / 2
        self.world.stopped.discard(port)
        self.world.t += self.restart_cost / 2
        evidence = {'role': role_id, 'old_pid': 100, 'new_pid': 200, 'persisted_anchor': 'synthetic',
                    'status_before': before, 'status_after': dict(before), 'log_directory': 'logs',
                    'logs_before': ['old.log'], 'original_log': 'old.log'}
        return evidence

    def restart_log(self, evidence):
        if self.log is not None:
            return self.log
        return loaded_line(evidence['status_before']['erd_highest_final_nonce'])

    def original_log(self, evidence):
        if isinstance(self.original, Exception):
            raise self.original
        if self.original is not None:
            return self.original
        return committed_line(evidence['status_before']['erd_highest_final_nonce'])

    def context(self):
        return rp.Context(rp.Chain(self.world.get), SHARDS, self.restart_role, self.restart_log,
                          clock=lambda: self.world.t, sleep=self.world.sleep, emit=lambda line: None,
                          settle_seconds=10, original_log=self.original_log,
                          budget=self.budget, role_bound_seconds=self.role_bound,
                          restart_timing=lambda: {'synthetic': True}, stop_replacements=self.stop_replacements)

    def stop_replacements(self):
        self.stops = getattr(self, 'stops', 0) + 1
        if isinstance(self.shutdown, Exception):
            raise self.shutdown
        return self.shutdown


class ReloadCheckTests(unittest.TestCase):
    def assertStatus(self, checks, cid, status):
        self.assertIn(cid, checks)
        self.assertEqual(checks[cid]['status'], status, checks[cid])

    def test_reload_check_against_the_upstream_format(self):
        self.assertEqual(rp.GENESIS_ONLY, GENESIS_MESSAGE)
        commit = committed_line(9)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(9), 9, commit)['status'], rp.PASS)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(10), 9, commit)['status'], rp.FAIL)  # not stored
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(0, 9), 0, commit)['status'], rp.FAIL)
        both = loaded_line(9) + plain_line('DEBUG', GENESIS_MESSAGE)
        self.assertEqual(rp.reload_check('r', 'r', both, 9, commit)['status'], rp.FAIL)
        self.assertEqual(rp.reload_check('r', 'r', None, 9, commit)['status'], rp.FAIL)
        # The LogIfError field form of the same name is not a load, nor is another logger's line.
        error = plain_line('ERROR', 'error', 'function', LOADED_MESSAGE, 'operation', 'SaveLastRound',
                           'HighestFinalBlockNonce', '9')
        self.assertEqual(rp.reload_check('r', 'r', error, 9, commit)['status'], rp.FAIL)
        other = loaded_line(9).replace('[process/sync]', '[process/other] ')
        self.assertEqual(rp.reload_check('r', 'r', other, 9, commit)['status'], rp.FAIL)
        # A commit record of another logger, or another message, is not the original's commit.
        for text in (commit.replace('[process/block]', '[process/other]'),
                     commit.replace('has been committed successfully', 'has been proposed')):
            self.assertEqual(rp.reload_check('r', 'r', loaded_line(9), 9, text)['status'], rp.FAIL)
        # The metachain's own commit record is one too.
        meta = committed_line(9, shard=4294967295, kind=1)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(9, shard=4294967295), 9, meta)['status'], rp.PASS)

    # Attempt 25, observer0 (evidence attempt-25/role-logs/observer0): the original process's last commit
    # (mx-chain-go-2026-12-08-02-18-57.log line 727, after SIGINT at 02:22:21.028) and the replacement's
    # loadBlocks record (mx-chain-go-2026-12-08-02-22-30.log line 65); status final nonce 46 before the stop.
    A25_COMMIT = ('INFO [2026-12-08 02:22:24.633] [process/block]      [0/2/56/(END_ROUND)] shard block has been '
                  'committed successfully epoch = 2 shard = 0 round = 56 nonce = 55 hash = '
                  '99b09b6295454647f92080fca56e05b40e058b40db877c45b05a8dd6d7076632 \n')
    A25_LOADED = ('DEBUG[2026-12-08 02:22:33.049] [process/sync]       [0/0/0/]       storageBootstrapper.loadBlocks'
                  '           LastHeader = shard 0, nonce 55, epoch 2, hash '
                  '99b09b6295454647f92080fca56e05b40e058b40db877c45b05a8dd6d7076632 LastCrossNotarizedHeaders = '
                  '[shard 4294967295, nonce 54, epoch 0, hash '
                  'bf9c06ab1dd216713c68bdc34bf5fa21ee10db40b6d9a81e1525accd1569a0bd] LastSelfNotarizedHeaders = '
                  '[shard 0, nonce 52, epoch 0, hash '
                  '22354f6976e8587f87e538c8f2eaf885ac5b54fcd92807eb05c46df3c907f4f4] HighestFinalBlockNonce = 52 '
                  'NodesCoordinatorConfigKey = a37383c2bdb6f3cdc2d549833406411af63441ae9ed4b062b7a6c1b334f663627f96'
                  'ff7baba51b72e351fa990489bd0e EpochStartTriggerConfigKey = 3334 \n')
    A25_EARLIER = ('INFO [2026-12-08 02:22:24.033] [process/block]      [0/2/55/(END_ROUND)] shard block has been '
                   'committed successfully epoch = 2 shard = 0 round = 55 nonce = 54 hash = '
                   '16b49a60a6bc7338e47498e9f97e31096e9124bc4180115d3b996b95b8233e68 \n')

    def test_attempt_25_shape_passes(self):
        got = rp.reload_check('r', 'observer0', self.A25_LOADED, 46, self.A25_EARLIER + self.A25_COMMIT)
        self.assertEqual(got['status'], rp.PASS, got)
        self.assertEqual(got['observed']['loaded'], {'shard': 0, 'nonce': 55, 'epoch': 2, 'final': 52,
                                                     'hash': '99b09b6295454647f92080fca56e05b40e058b40db877c45b05a8dd6d7076632'})
        self.assertEqual(got['observed']['original_last_commit']['nonce'], 55)
        # The predicate before this correction refused it: 52 above the pre-stop final nonce 46.
        self.assertFalse(1 <= 52 <= 46)

    def test_below_the_pre_stop_final_nonce_fails(self):
        for before in (53, 55):
            got = rp.reload_check('r', 'observer0', self.A25_LOADED, before, self.A25_COMMIT)
            self.assertEqual(got['status'], rp.FAIL, before)
        self.assertEqual(rp.reload_check('r', 'observer0', self.A25_LOADED, 52, self.A25_COMMIT)['status'], rp.PASS)
        # The lower bound 1 stays: a final nonce of 0 never passes, whatever was read before the stop.
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(0, 9), 0, committed_line(9))['status'], rp.FAIL)

    def test_above_the_last_commit_fails(self):
        # The loaded final nonce above the original's last commit, with the header otherwise bound to it.
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(10, 9), 9, committed_line(9))['status'], rp.FAIL)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(9, 9), 9, committed_line(9))['status'], rp.PASS)
        # Only the last commit counts: an earlier, higher one does not lift the bound.
        late = committed_line(12, 'b2' * 32) + committed_line(9)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(10, 9), 9, late)['status'], rp.FAIL)

    def test_a_missing_or_unreadable_original_record_fails(self):
        for original in (None, '', self.A25_LOADED, plain_line('INFO', 'terminating at user\'s signal...',
                                                               logger='node')):
            got = rp.reload_check('r', 'observer0', self.A25_LOADED, 46, original)
            self.assertEqual(got['status'], rp.FAIL, original)
            self.assertIsNone(got['observed']['original_last_commit'])
        # A commit record of the wrong form (hash not 64 hex) is no record.
        short = self.A25_COMMIT.replace('99b09b62', '99b09b6')
        self.assertEqual(rp.reload_check('r', 'observer0', self.A25_LOADED, 46, short)['status'], rp.FAIL)
        # A pre-stop final nonce that is absent or not an integer is never defaulted.
        for before in (None, '46', 46.0, True, -1):
            got = rp.reload_check('r', 'observer0', self.A25_LOADED, before, self.A25_COMMIT)
            self.assertEqual(got['status'], rp.FAIL, before)

    def test_a_header_mismatch_fails(self):
        commit = self.A25_COMMIT
        for name, loaded in (('hash', self.A25_LOADED.replace('hash 99b09b62', 'hash 99b09b63')),
                             ('nonce', self.A25_LOADED.replace('shard 0, nonce 55', 'shard 0, nonce 54')),
                             ('epoch', self.A25_LOADED.replace('nonce 55, epoch 2', 'nonce 55, epoch 3')),
                             ('shard', self.A25_LOADED.replace('LastHeader = shard 0', 'LastHeader = shard 1'))):
            with self.subTest(name):
                self.assertEqual(rp.reload_check('r', 'observer0', loaded, 46, commit)['status'], rp.FAIL)
        # The loaded header is an earlier commit than the original's last one: never accepted.
        self.assertEqual(rp.reload_check('r', 'observer0', self.A25_LOADED, 46,
                                         self.A25_COMMIT + self.A25_EARLIER)['status'], rp.FAIL)
        # Only the first loadBlocks record of the new log counts, as before this correction.
        wrong_first = self.A25_LOADED.replace('hash 99b09b62', 'hash 99b09b63') + self.A25_LOADED
        self.assertEqual(rp.reload_check('r', 'observer0', wrong_first, 46, commit)['status'], rp.FAIL)
        # A LastHeader not of the upstream display form is no record.
        bare = self.A25_LOADED.replace('LastHeader = shard 0, nonce 55, epoch 2, hash ', 'LastHeader = ')
        self.assertEqual(rp.reload_check('r', 'observer0', bare, 46, commit)['status'], rp.FAIL)
        # Nor is a header of another field that happens to equal the last commit: only LastHeader binds.
        last = 'shard 0, nonce 55, epoch 2, hash 99b09b6295454647f92080fca56e05b40e058b40db877c45b05a8dd6d7076632'
        other_field = loaded_line(52).replace(loaded_line(52).split('LastHeader = ')[1].split(' LastCross')[0],
                                              'none').replace("LastSelfNotarizedHeaders = []",
                                                              'LastSelfNotarizedHeaders = [%s]' % last)
        self.assertIn('LastHeader = none LastCross', other_field)
        self.assertIn('[%s]' % last, other_field)
        self.assertEqual(rp.reload_check('r', 'observer0', other_field, 46, commit)['status'], rp.FAIL)
        # A LastHeader with anything before its upstream display form is not of that form.
        prefixed = self.A25_LOADED.replace('LastHeader = shard 0,', 'LastHeader = x shard 0,')
        self.assertEqual(rp.reload_check('r', 'observer0', prefixed, 46, commit)['status'], rp.FAIL)


class LastRecordTests(unittest.TestCase):
    """F27-01: the record is the one its marker locates (the original's last commit, the new log's first load),
    parsed as a whole line; when that record is malformed, truncated or undecodable, the check refuses and never
    falls back to another, well-formed record."""

    VALID = ReloadCheckTests.A25_COMMIT        # nonce 55, the header the replacement loaded
    LOADED = ReloadCheckTests.A25_LOADED

    def check(self, original, loaded=None):
        return rp.reload_check('r', 'observer0', loaded or self.LOADED, 46, original)

    def test_the_well_formed_last_commit_passes(self):
        self.assertEqual(self.check(ReloadCheckTests.A25_EARLIER + self.VALID)['status'], rp.PASS)

    def test_a_malformed_latest_commit_after_a_valid_one_refuses(self):
        later = self.VALID.replace('[2026-12-08 02:22:24.633]', '[2026-12-08 02:22:25.233]')
        corruptions = {
            'hash not 64 hex': later.replace('hash = 99b09b62', 'hash = 99b09b6'),
            'nonce not a number': later.replace('nonce = 55', 'nonce = 5x'),
            'field missing': later.replace('round = 56 ', ''),
            'fields reordered': later.replace('epoch = 2 shard = 0', 'shard = 0 epoch = 2'),
            'text appended': later.replace(' \n', ' trailing \n'),
            'replacement character': later.replace('round = 56', 'round = 5\ufffd'),
            'logger changed': later.replace('[process/block]', '[process/blocx]'),
            'level changed': later.replace('INFO [', 'WARN ['),
            'message truncated': later.replace('shard block has been committed successfully',
                                               'block has been committed successfully'),
        }
        for name, bad in corruptions.items():
            with self.subTest(name):
                self.assertNotEqual(bad, later)
                got = self.check(self.VALID + bad)
                self.assertEqual(got['status'], rp.FAIL, got)
                self.assertIsNone(got['observed']['original_last_commit'])
                self.assertEqual(got['observed']['original_reason'],
                                 'the last commit record of the original process is malformed')

    def test_a_truncated_final_line_refuses(self):
        for name, text in (('last commit cut', self.VALID + self.VALID[:60]),
                           ('only commit without newline', self.VALID[:-1]),
                           ('a later other line cut', self.VALID + 'INFO [2026-12-08 02:22:25.0')):
            with self.subTest(name):
                got = self.check(text)
                self.assertEqual(got['status'], rp.FAIL, got)
                self.assertEqual(got['observed']['original_reason'],
                                 'original record empty or its final line truncated')

    def test_an_undecodable_original_log_refuses(self):
        h = Harness()
        h.original = UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'invalid start byte')
        checks, _ = Op05Tests.run_op05(None, h)
        got = checks['observer0.reload_from_storage']
        self.assertEqual(got['status'], rp.FAIL)
        self.assertTrue(got['observed']['original_record_error'].startswith('UnicodeDecodeError'))

    def test_a_malformed_first_load_record_refuses_even_with_a_valid_later_one(self):
        bad = self.LOADED.replace('nonce 55, epoch 2', 'nonce 5x, epoch 2')
        got = self.check(self.VALID, bad + self.LOADED)
        self.assertEqual(got['status'], rp.FAIL, got)
        self.assertEqual(got['observed']['loaded_reason'],
                         'the first storageBootstrapper.loadBlocks record is malformed')
        # A load record still being written (no newline yet) is not a record.
        self.assertEqual(self.check(self.VALID, self.LOADED[:-1])['observed']['loaded_reason'],
                         'no storageBootstrapper.loadBlocks record')

    def test_the_log_if_error_field_line_is_not_the_load_record(self):
        error = plain_line('ERROR', 'error', 'function', LOADED_MESSAGE, 'operation', 'SaveLastRound')
        self.assertEqual(self.check(self.VALID, error + self.LOADED)['status'], rp.PASS)

    def test_an_unreadable_new_log_is_retried_within_the_bound_then_refuses(self):
        h = Harness()
        ctx = h.context()
        reads = []
        def flaky(evidence):
            reads.append(1)
            if len(reads) == 1:
                raise UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'invalid start byte')
            return loaded_line(evidence['status_before']['erd_highest_final_nonce'])
        ctx.restart_log = flaky
        got = rp.restart_checked(ctx, 'observer0', 'observer0.')[0][-1]
        self.assertEqual(got['status'], rp.PASS, got)
        self.assertEqual(len(reads), 2)
        def broken(evidence):
            raise UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'invalid start byte')
        ctx.restart_log = broken
        got = rp.restart_checked(ctx, 'observer0', 'observer0.')[0][-1]
        self.assertEqual(got['status'], rp.FAIL)
        self.assertTrue(got['observed']['new_log_error'].startswith('UnicodeDecodeError'))


class Op05Tests(unittest.TestCase):
    def run_op05(self, h):
        h.world.complete()
        checks, roles = rp.op05(h.context(), {0: SENDER, 1: RECEIVER})
        return {c['id']: c for c in checks}, roles

    def test_one_observer_and_one_validator_per_shard(self):
        h = Harness()
        checks, roles = self.run_op05(h)
        self.assertEqual(h.restarts, ['observer0', 'validator2', 'observer1', 'validator4', 'observer3', 'validator0'])
        self.assertEqual(rp.overall(list(checks.values())), rp.PASS, [c for c in checks.values() if c['status'] != 'PASS'])
        self.assertIn('reconciliation.shard_%d' % META, checks)
        self.assertEqual(checks['observer0.shard_agreement']['observed']['probe'], SENDER)
        self.assertIsNone(checks['observer3.shard_agreement']['observed']['probe'])

    def test_head_mismatch_stops_op05(self):
        h = Harness()
        h.world.head_mismatch = True
        checks, _ = self.run_op05(h)
        self.assertEqual(checks['observer1.shard_agreement']['status'], rp.FAIL)
        self.assertEqual(h.restarts, ['observer0', 'validator2', 'observer1'])

    def test_not_reloaded_is_fail(self):
        h = Harness()
        h.log = ''
        checks, _ = self.run_op05(h)
        self.assertEqual(checks['observer0.reload_from_storage']['status'], rp.FAIL)

    def test_an_unreadable_or_absent_original_record_fails_the_role(self):
        h = Harness()
        h.original = OSError('log unreadable')
        checks, _ = self.run_op05(h)
        got = checks['observer0.reload_from_storage']
        self.assertEqual(got['status'], rp.FAIL)
        self.assertEqual(got['observed']['original_record_error'], 'OSError: log unreadable')
        ctx = Harness().context()
        ctx.original_log = None
        got = rp.restart_checked(ctx, 'observer0', 'observer0.')[0][-1]
        self.assertEqual((got['id'], got['status']), ('observer0.reload_from_storage', rp.FAIL))
        self.assertEqual(got['observed']['original_record_error'], 'LookupError: no original process record')

    def test_a_missing_pre_stop_status_final_nonce_is_never_defaulted(self):
        h = Harness()
        real = h.restart_role
        def without_final(role_id):
            evidence = real(role_id)
            evidence['status_before'] = {'erd_shard_id': evidence['status_before']['erd_shard_id']}
            return evidence
        h.restart_role = without_final
        ctx = h.context()
        # A record that a defaulted pre-stop value of 0 would pass (max(1, 0) <= 1 <= 1, header bound).
        ctx.restart_log = lambda evidence: loaded_line(1, 1)
        ctx.original_log = lambda evidence: committed_line(1)
        self.assertEqual(rp.reload_check('r', 'r', loaded_line(1, 1), 0, committed_line(1))['status'], rp.PASS)
        got = rp.restart_checked(ctx, 'observer0', 'observer0.')[0][-1]
        self.assertEqual(got['status'], rp.FAIL)
        self.assertIsNone(got['observed']['pre_stop_final_nonce'])


class ReviewDefectTests(unittest.TestCase):
    """Independent review of 3ce35a2073 / c2d0b0ef7b, defects 2-5."""

    def assertStatus(self, checks, cid, status):
        self.assertIn(cid, checks)
        self.assertEqual(checks[cid]['status'], status, checks[cid])

    # Defect 2: every compared field validated, metachain explicit.
    def agreement(self, world, shard, probe, nodes=None):
        nodes = nodes if nodes is not None else [r for r in SHARDS[shard]['observers'] + SHARDS[shard]['validators']]
        clock = {'t': 0}
        def sleep(seconds):
            clock['t'] += seconds
        return rp.shard_agreement(rp.Chain(world.get), shard, nodes, 0, lambda: clock['t'], sleep, 3, probe)

    def test_agreement_validates_every_compared_field(self):
        ok, observed = self.agreement(World(), 1, RECEIVER)
        self.assertTrue(ok, observed)
        self.assertEqual(observed['heads']['observer1'], {'shard': 1, 'nonce': 30, 'round': 130,
                                                          'hash': hx('h1-30'), 'stateRootHash': hx('r1-30')})
        self.assertEqual(set(observed['accounts']['validator4']),
                         {'address', 'nonce', 'balance', 'blockNonce', 'blockHash', 'rootHash'})
        block_cases = {'missing state root': lambda b: b.pop('stateRootHash'),
                       'empty state root': lambda b: b.update(stateRootHash=''),
                       'missing round': lambda b: b.pop('round'),
                       'non-hex hash': lambda b: b.update(hash='h1-30'),
                       'wrong shard': lambda b: b.update(shard=0),
                       'wrong nonce': lambda b: b.update(nonce=29)}
        for name, edit in block_cases.items():
            with self.subTest(name):
                world = World()
                world.block_edit = (9505, 30, edit)
                ok, observed = self.agreement(world, 1, RECEIVER)
                self.assertFalse(ok)
                self.assertIsNone(observed['heads']['validator5'])
        account_cases = {'missing root hash': lambda r: r['blockInfo'].pop('rootHash'),
                         'empty block hash': lambda r: r['blockInfo'].update(hash=''),
                         'other address': lambda r: r['account'].update(address=SENDER),
                         'missing balance': lambda r: r['account'].pop('balance'),
                         'non-decimal balance': lambda r: r['account'].update(balance='-1'),
                         'missing nonce': lambda r: r['account'].pop('nonce')}
        for name, edit in account_cases.items():
            with self.subTest(name):
                world = World()
                world.account_edit = edit
                self.assertFalse(self.agreement(world, 1, RECEIVER)[0])
        world = World()
        world.root_mismatch = True             # validator0, a metachain validator, on another state root
        ok, observed = self.agreement(world, META, None)
        self.assertFalse(ok)
        self.assertNotEqual(observed['heads']['validator0']['stateRootHash'],
                            observed['heads']['observer3']['stateRootHash'])

    def test_agreement_metachain_case_is_explicit(self):
        ok, observed = self.agreement(World(), META, None)
        self.assertTrue(ok, observed)
        self.assertEqual((observed['probe'], observed['accounts']), (None, {}))
        self.assertEqual(observed['heads']['observer3']['shard'], META)
        for shard, probe in ((META, SENDER), (1, None)):
            with self.subTest(shard=shard):
                ok, observed = self.agreement(World(), shard, probe)
                self.assertFalse(ok)
                self.assertIn('metachain has no probe account', observed['reason'])
        self.assertEqual(self.agreement(World(), 1, RECEIVER, nodes=[])[1]['reason'], 'no node of shard 1')
        world = World()
        original = world.get
        def other_shard(port, path):
            data = original(port, path)
            if path == '/node/status' and port == 9500:
                data['metrics']['erd_shard_id'] = 0
            return data
        world.get = other_shard
        self.assertFalse(self.agreement(world, META, None)[0])

    def test_op05_probes_cover_every_execution_shard(self):
        h = Harness()
        h.world.complete()
        checks = {c['id']: c for c in rp.op05(h.context(), {0: SENDER})[0]}
        self.assertStatus(checks, 'probes', rp.FAIL)
        self.assertEqual(checks['probes']['observed']['unprobed'], [1])
        checks = {c['id']: c for c in rp.op05(h.context(), {0: SENDER, 1: RECEIVER, META: SENDER})[0]}
        self.assertStatus(checks, 'probes', rp.FAIL)
        self.assertEqual(h.restarts, [])

    # Defect 3: a missing role fails, never skipped.
    def test_missing_role_fails_op05_before_any_restart(self):
        cases = {
            'metachain without validator': {**SHARDS, META: {'observers': SHARDS[META]['observers'], 'validators': []}},
            'shard without observer': {**SHARDS, 1: {'observers': [], 'validators': SHARDS[1]['validators']}},
            'no metachain': {k: v for k, v in SHARDS.items() if k != META},
            'metachain only': {META: SHARDS[META]},
        }
        for name, shards in cases.items():
            with self.subTest(name):
                h = Harness()
                ctx = h.context()
                ctx.shards = shards
                checks = {c['id']: c for c in rp.op05(ctx, {0: SENDER, 1: RECEIVER})[0]}
                self.assertStatus(checks, 'topology', rp.FAIL)
                self.assertEqual(rp.overall(list(checks.values())), rp.FAIL)
                self.assertEqual(h.restarts, [])


class Pre10FindingTests(unittest.TestCase):
    """Pre10 attempt-14/15 review: replacement shutdown ownership, the exit check and recorded failures."""

    def assertStatus(self, checks, cid, status):
        self.assertIn(cid, checks)
        self.assertEqual(checks[cid]['status'], status, checks[cid])

    # Finding 1: the procedure stops its replacements on success and on failure; a failed stop fails it.
    def test_op05_stops_replacements_on_success_and_failure(self):
        h = Harness()
        h.world.complete()
        h.shutdown = (True, [{'role': 'observer0', 'graceful': True}])
        checks = {c['id']: c for c in rp.op05(h.context(), {0: SENDER, 1: RECEIVER})[0]}
        self.assertStatus(checks, 'replacement_shutdown', rp.PASS)
        self.assertEqual(rp.overall(list(checks.values())), rp.PASS)
        for outcome in ((False, [{'role': 'observer0', 'graceful': False}]), RuntimeError('process layer')):
            with self.subTest(outcome=repr(outcome)):
                h = Harness()
                h.world.complete()
                h.shutdown = outcome
                checks = {c['id']: c for c in rp.op05(h.context(), {0: SENDER, 1: RECEIVER})[0]}
                self.assertStatus(checks, 'replacement_shutdown', rp.FAIL)
                self.assertEqual(rp.overall(list(checks.values())), rp.FAIL)
        h = Harness()
        h.world.complete()
        h.world.head_mismatch = True                     # the procedure fails mid-way
        checks = {c['id']: c for c in rp.op05(h.context(), {0: SENDER, 1: RECEIVER})[0]}
        self.assertEqual((h.stops, checks['replacement_shutdown']['status']), (1, rp.PASS))

    def test_op05_stops_replacements_after_an_unexpected_error(self):
        h = Harness()
        h.world.complete()
        def broken(role_id):
            raise KeyError('unexpected')
        ctx = h.context()
        ctx.restart_role = broken
        ctx.chain = None                                 # an unexpected failure outside restart_role
        checks = {c['id']: c for c in rp.op05(ctx, {0: SENDER, 1: RECEIVER})[0]}   # recorded, never an escape
        self.assertStatus(checks, 'procedure_error', rp.FAIL)
        self.assertIn('AttributeError', checks['procedure_error']['observed']['error'])
        self.assertEqual(h.stops, 1)

    def test_exit_check_finds_any_package_runtime_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package, proc = root / 'pkg', root / 'proc'
            (package / 'node').mkdir(parents=True)
            proc.mkdir()
            def process(pid, comm, cwd, argv):
                entry = proc / str(pid)
                entry.mkdir()
                (entry / 'comm').write_text(comm + '\n')
                (entry / 'cwd').symlink_to(cwd)
                (entry / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv) + b'\0')
            process(10, 'bash', package / 'node', ['bash'])                       # not a runtime image
            process(11, 'node', root, ['/usr/bin/node', 'unrelated.js'])           # unrelated node
            (root / 'pkg-other').mkdir()
            process(14, 'node', root / 'pkg-other', ['./node'])                   # a sibling directory, not inside
            (proc / 'self').mkdir()
            clock = {'t': 0}
            def sleep(seconds):
                clock['t'] += seconds
            checks = rp.exit_check(package, clock=lambda: clock['t'], sleep=sleep, proc_root=proc)
            self.assertEqual(checks[0]['status'], rp.PASS, checks)
            process(12, 'timeout', package / 'node', ['/usr/bin/timeout', '600s', './node'])
            process(13, 'termui', root, [str(package / 'node/termui'), '--address', '127.0.0.1:10001'])
            checks = rp.exit_check(package, clock=lambda: clock['t'], sleep=sleep, proc_root=proc)
            self.assertEqual(checks[0]['status'], rp.FAIL)
            self.assertEqual([r['pid'] for r in sorted(checks[0]['observed']['remaining'], key=lambda r: r['pid'])],
                             [12, 13])
            self.assertGreaterEqual(clock['t'], 20)               # waited its bound before failing

    def test_a_malformed_http_reply_is_an_unavailable_read(self):
        import http.client
        from unittest import mock
        class Opener:
            def open(self, url, timeout):
                raise http.client.IncompleteRead(b'{"code"')
        with mock.patch.object(rp.urllib.request, 'build_opener', return_value=Opener()):
            self.assertIsNone(rp.loopback_get(10000, '/node/status'))

    def test_main_writes_a_result_on_every_exit_path(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp) / 'assembly'
            assembly.mkdir()
            (assembly / 'member').write_text('synthetic\n')
            inventory = assembly / 'ordinary-runtime.sha256'
            inventory.write_text(hashlib.sha256(b'synthetic\n').hexdigest() + '  member\n')
            manifest = {'ordinary_runtime_sha256': hashlib.sha256(inventory.read_bytes()).hexdigest(),
                        'package_root': str(Path(tmp) / 'package')}
            (assembly / 'manifest.json').write_text(json.dumps(manifest))
            sha = hashlib.sha256((assembly / 'manifest.json').read_bytes()).hexdigest()
            with mock.patch.object(rp, 'run_op05', side_effect=TimeoutError('status read')), \
                    mock.patch('builtins.print'):
                out = Path(tmp) / 'op05'
                self.assertEqual(rp.main(['op05', str(assembly), sha, str(out)]), 1)
                result = json.loads((out / 'OP05_RESTART.json').read_text())
                self.assertEqual(result['status'], rp.FAIL)
                self.assertIn('TimeoutError', json.dumps(result))
            # Another manifest, or another runtime inventory, refuses before any evidence is written.
            for mode in ('op05', 'exit'):
                with self.subTest(mode), self.assertRaises(SystemExit) as ctx:
                    rp.main([mode, str(assembly), '0' * 64, str(Path(tmp) / 'refused')])
                self.assertEqual(str(ctx.exception), 'manifest digest differs')
            (assembly / 'manifest.json').write_text(json.dumps(dict(manifest, ordinary_runtime_sha256='0' * 64)))
            changed = hashlib.sha256((assembly / 'manifest.json').read_bytes()).hexdigest()
            with self.assertRaises(SystemExit) as ctx:
                rp.main(['op05', str(assembly), changed, str(Path(tmp) / 'refused')])
            self.assertEqual(str(ctx.exception), 'sealed ordinary runtime inventory differs')
            self.assertFalse((Path(tmp) / 'refused').exists())
            (assembly / 'manifest.json').write_text(json.dumps(manifest))
            # Only OP-05 and the exit check are procedures of this module.
            with self.assertRaises(SystemExit):
                rp.main(['op10', str(assembly), sha, str(Path(tmp) / 'op10')])
            with mock.patch.object(rp, 'exit_check', side_effect=PermissionError('proc')), \
                    mock.patch('builtins.print'):
                out = Path(tmp) / 'exit'
                self.assertEqual(rp.main(['exit', str(assembly), sha, str(out)]), 1)
                self.assertIn('PermissionError', (out / 'SP213_EXIT.json').read_text())


class ProbePreconditionTests(unittest.TestCase):
    def test_one_probe_per_execution_shard_and_none_for_the_metachain(self):
        shards = {0: {}, 1: {}, 2: {}, rp.META: {}}
        self.assertIsNone(rp.probe_precondition(shards, {0: 'a', 1: 'b', 2: 'c'}))
        failed = rp.probe_precondition(shards, {1: 'b', 2: 'c'})
        self.assertEqual((failed['id'], failed['status'], failed['observed']),
                         ('probes', rp.FAIL, {'unprobed': [0], 'metachain_probe': None}))
        failed = rp.probe_precondition(shards, {0: 'a', 1: 'b', 2: 'c', rp.META: 'm'})
        self.assertEqual(failed['observed'], {'unprobed': [], 'metachain_probe': 'm'})


class LivePreconditionTests(unittest.TestCase):
    """The preconditions only running nodes can show (dry preflight P06, P07, P10): each is evaluated by the live
    op05 before any role is touched, and its failure is a recorded FAIL that ends the procedure."""

    def test_p10_every_planned_role_is_checked_before_the_first_restart(self):
        h = Harness()
        h.world.complete()
        seen = []

        def refuse(role_ids):
            seen.append(list(role_ids))
            raise rp.RestartRefused('working directory differs from the sealed role: validator6')
        ctx = h.context()
        ctx.check_roles = refuse
        checks, roles = rp.op05(ctx, {0: SENDER, 1: RECEIVER})
        by_id = {c['id']: c for c in checks}
        self.assertEqual(by_id['roles']['status'], rp.FAIL)
        self.assertIn('validator6', by_id['roles']['observed']['reason'])
        self.assertEqual(rp.overall(checks), rp.FAIL)
        self.assertEqual((h.restarts, roles), ([], []))
        self.assertEqual(seen, [[role['id'] for _, role in rp.restart_plan(SHARDS)[0]]])
        self.assertIn('replacement_shutdown', by_id)
        # Passing, the same check lets the restarts begin.
        h = Harness()
        h.world.complete()
        ctx = h.context()
        ctx.check_roles = lambda role_ids: None
        rp.op05(ctx, {0: SENDER, 1: RECEIVER})
        self.assertNotEqual(h.restarts, [])

    def test_only_the_sealed_part_of_the_role_set_is_restarted(self):
        for part in ([(0, 'observer'), (0, 'validator')], [(1, 'observer'), (1, 'validator'), (META, 'observer'),
                                                          (META, 'validator')]):
            with self.subTest(part=part):
                h = Harness()
                h.world.complete()
                ctx = h.context()
                ctx.selected_roles = part
                checked = []
                ctx.check_roles = checked.append
                checks, roles = rp.op05(ctx, {0: SENDER, 1: RECEIVER})
                expected = [role['id'] for shard, role in rp.restart_plan(SHARDS)[0]
                            if (shard, role['id'].rstrip('0123456789')) in part]
                self.assertEqual(h.restarts, expected)
                self.assertEqual(checked, [expected])
                self.assertEqual([r['role'] for r in roles], expected)
                # Every shard is still reconciled after the restarts of this part.
                self.assertEqual(sorted(c['id'] for c in checks if c['id'].startswith('reconciliation.shard_')),
                                 sorted('reconciliation.shard_%s' % s for s in SHARDS))
        # A sealed role the plan does not hold is a FAIL before any role.
        h = Harness()
        h.world.complete()
        ctx = h.context()
        ctx.selected_roles = [(0, 'observer'), (7, 'validator')]
        checks = {c['id']: c for c in rp.op05(ctx, {0: SENDER, 1: RECEIVER})[0]}
        self.assertEqual(checks['role_set']['status'], rp.FAIL)
        self.assertEqual(h.restarts, [])

    def test_p06_no_running_node_is_a_failed_session_before_any_role(self):
        # The real process table: no process of this synthetic package runs, so the start times are unavailable.
        import os
        fixture = load('role_restart_fixture_p06', 'test_role_restart.py')
        with tempfile.TemporaryDirectory() as tmp:
            fx = fixture.Fixture(Path(os.path.realpath(tmp)))
            fx.manifest['sp2_13_bounds'] = dict(fixture.BOUNDS)
            fx.manifest['sp2_13_op05_roles'] = [[0, 'observer'], [0, 'validator']]
            evidence = fx.root / 'out/op05'
            evidence.parent.mkdir()
            record = {}
            checks = rp.run_op05(fx.root, fx.manifest, evidence, lambda r: None, record)
            self.assertEqual([(c['id'], c['status']) for c in checks], [('session', rp.FAIL)])
            self.assertIn('start time unavailable', checks[0]['observed']['reason'])
            self.assertNotIn('roles', record)
            # F20-03 on the live path: a stop bound below the pinned close floor, or an unreadable floor, is a
            # failed session before the start times are read, so before any role.
            for name, change in (('below', lambda: fx.manifest['sp2_13_bounds'].update(stop_seconds=8)),
                                 ('unreadable', lambda: fx.node_runner.unlink())):
                with self.subTest(name):
                    change()
                    checks = rp.run_op05(fx.root, fx.manifest, fx.root / ('out/op05-' + name), lambda r: None, {})
                    self.assertEqual([(c['id'], c['status']) for c in checks], [('session', rp.FAIL)])
                    self.assertIn({'below': 'sealed stop_seconds 8 is below the pinned node close floor 14 s',
                                   'unreadable': 'stop floor unavailable'}[name], checks[0]['observed']['reason'])


class ProcedureContextTests(unittest.TestCase):
    def test_derivation_checks_the_sealed_manifest_before_the_session(self):
        import os
        from unittest import mock
        fixture = load('role_restart_fixture', 'test_role_restart.py').Fixture
        with tempfile.TemporaryDirectory() as tmp:
            fx = fixture(Path(os.path.realpath(tmp)))
            evidence = fx.root / 'out/op05'
            evidence.parent.mkdir()
            rows, record = [], {}

            class Ctx:
                budget = None
            with mock.patch.object(rp, 'session', return_value=(Ctx(), {'stop_seconds': 14})) as session:
                rp.procedure_context('op05', fx.root, fx.manifest, evidence, rows.append, record)
            self.assertEqual(session.call_count, 1)
            self.assertEqual(session.call_args.kwargs['node_runner'], fx.root / 'pinned/node-source/node/nodeRunner.go')
            self.assertEqual(sorted(v['member'] for v in record['persisted_startup']['sealed_members'].values()),
                             ['node/config/config_observer.toml', 'node/config/config_validator.toml',
                              'node/config/drwa-startup-record.json'])
            self.assertEqual(record['bounds'], {'stop_seconds': 14})
            # A main config that is not the sealed member refuses before the session, so before any role.
            fx.manifest['members']['node/config/config_observer.toml']['sha256'] = '0' * 64
            with mock.patch.object(rp, 'session') as session, self.assertRaises(rp.RestartRefused):
                rp.procedure_context('op05', fx.root, fx.manifest, evidence, rows.append, {})
            session.assert_not_called()


class RunOp05Tests(unittest.TestCase):
    """run_op05 and main: the session refusal, the recorded roles and budget, and the exit mode switch."""

    def test_refused_session_is_one_failed_session_check(self):
        from unittest import mock
        with mock.patch.object(rp, 'procedure_context', side_effect=rp.RestartRefused('bounds unavailable')):
            record = {}
            checks = rp.run_op05(Path('/nonexistent'), {}, Path('/nonexistent/op05'), lambda r: None, record)
        self.assertEqual([(c['id'], c['status'], c['observed']) for c in checks],
                         [('session', rp.FAIL, {'reason': 'bounds unavailable'})])
        self.assertEqual(record, {})

    def test_roles_and_budget_are_recorded(self):
        from unittest import mock

        class Budget:
            def evidence(self):
                return {'cap_deadline_unix': 1}

        class Ctx:
            budget = Budget()
        roles = [{'role': 'observer0'}]
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            (assembly / 'operator').mkdir()
            (assembly / 'operator/launch_startup_view.py').write_text('def p9_shard_of(address):\n    return 0\n')
            with mock.patch.object(rp, 'procedure_context', return_value=Ctx()), \
                    mock.patch.object(rp, 'genesis_probes', return_value={0: 'probe'}) as probes, \
                    mock.patch.object(rp, 'op05', return_value=([rp.check('x', True, 'c', {})], roles)) as op05:
                record = {}
                checks = rp.run_op05(assembly, {}, assembly / 'op05', lambda r: None, record)
        self.assertEqual([c['id'] for c in checks], ['x'])
        self.assertEqual(record, {'roles': roles, 'budget': {'cap_deadline_unix': 1}})
        self.assertEqual(probes.call_args.args[0], assembly / 'package')
        self.assertEqual(op05.call_args.args[1], {0: 'probe'})

    def test_exit_mode_only_when_enabled(self):
        with self.assertRaises(SystemExit) as ctx:
            rp.main(['exit', '/nonexistent', '0' * 64, '/nonexistent/out'], exit_mode=False, usage='usage')
        self.assertEqual(str(ctx.exception), 'usage')


class BudgetTests(unittest.TestCase):
    """Coordinator decision (d): the OP-05 cap."""

    def harness(self, cap, bound, cost):
        h = Harness()
        h.world.complete()
        h.restart_cost = cost
        clock = lambda: h.world.t  # noqa: E731
        # The earliest node started 600 - 60 - cap seconds before OP-05 begins (fake clock 0).
        h.budget = rp.Budget(-(600 - 60 - cap), 600, 60, clock, {'validator0': -(600 - 60 - cap)})
        h.role_bound = bound
        return h

    def test_cap_is_runtime_limit_less_spare_less_elapsed_since_first_start(self):
        t = {'now': 1000.0}
        budget = rp.Budget(800.0, 600, 60, lambda: t['now'], {'validator0': 800.0, 'observer0': 801.5})
        self.assertEqual((budget.cap_seconds, budget.deadline), (340.0, 1340.0))
        t['now'] = 1300.0
        self.assertEqual((budget.remaining(), budget.fits(40), budget.fits(41), budget.clip(60)),
                         (40.0, True, False, 40.0))
        self.assertEqual(budget.evidence()['elapsed_at_begin_seconds'], 200.0)

    def test_role_whose_bound_does_not_fit_is_not_started(self):
        h = self.harness(cap=100, bound=40, cost=30)
        checks, roles = rp.op05(h.context(), {0: SENDER, 1: RECEIVER})
        checks = {c['id']: c for c in checks}
        self.assertEqual(h.restarts, ['observer0', 'validator2'])
        self.assertEqual(roles[-1]['result'], 'not started: budget')
        self.assertEqual(roles[-1]['role'], 'observer1')
        self.assertStatus = ReloadCheckTests.assertStatus.__get__(self)
        self.assertStatus(checks, 'budget', rp.FAIL)
        self.assertEqual(rp.overall(list(checks.values())), rp.FAIL)
        # Every started role still carries its measured duration.
        self.assertEqual([r['duration_seconds'] >= 30 for r in roles[:-1]], [True, True])
        self.assertEqual(roles[0]['timing'], {'synthetic': True})
        self.assertLessEqual(h.world.t, h.budget.deadline)

    def test_step_never_exceeds_the_cap(self):
        # The harness's worst case per role: its restart cost plus the reload and agreement bounds (10 s each).
        for cap, cost in ((400, 20), (330, 38), (200, 10), (45, 1), (61, 21)):
            with self.subTest(cap=cap, cost=cost):
                h = self.harness(cap=cap, bound=cost + 20, cost=cost)
                checks, roles = rp.op05(h.context(), {0: SENDER, 1: RECEIVER})
                self.assertLessEqual(h.world.t, h.budget.deadline)
                started = [r for r in roles if 'duration_seconds' in r]
                self.assertTrue(all(r['duration_seconds'] <= cost + 20 for r in started))
                if cap == 400:
                    self.assertEqual(rp.overall(checks), rp.PASS, [c for c in checks if c['status'] != rp.PASS])

    def test_final_reconciliation_is_clipped_to_the_cap(self):
        h = self.harness(cap=75, bound=1, cost=10)
        original = h.restart_role
        def restart(role_id):
            evidence = original(role_id)
            if role_id == 'validator0':          # the last role: a shard 0 peer stops serving afterwards
                h.world.stopped.add(9503)
            return evidence
        h.restart_role = restart
        checks, _ = rp.op05(h.context(), {0: SENDER, 1: RECEIVER})
        checks = {c['id']: c for c in checks}
        self.assertEqual(checks['reconciliation.shard_0']['status'], rp.FAIL)
        self.assertGreater(h.world.t, 75 - 10)       # the unclipped 10 s wait would have overrun the cap
        self.assertLessEqual(h.world.t, h.budget.deadline)

    def test_overrun_is_ended_by_the_real_time_alarm(self):
        import time
        h = Harness()
        h.world.complete()
        now = time.time()
        budget = rp.Budget(now - 540 + 0.3, 600, 60, time.time)     # 0.3 s of cap left, real clock
        def hanging(role_id):
            h.restarts.append(role_id)
            time.sleep(5)
        ctx = rp.Context(rp.Chain(h.world.get), SHARDS, hanging, h.restart_log, clock=time.time,
                         sleep=time.sleep, emit=lambda line: None, settle_seconds=1, budget=budget,
                         role_bound_seconds=0.1, restart_timing=lambda: None)
        began = time.time()
        checks, roles = rp.op05(ctx, {0: SENDER, 1: RECEIVER})
        self.assertLess(time.time() - began, 2)
        self.assertEqual([c['id'] for c in checks[-2:]], ['budget', 'replacement_shutdown'])
        self.assertEqual(checks[-2]['observed']['reason'], 'OP-05 cap reached')
        self.assertEqual(h.restarts, ['observer0'])
        self.assertIn('duration_seconds', roles[0])

    def test_exhausted_cap_starts_nothing(self):
        h = self.harness(cap=0, bound=40, cost=1)
        checks, roles = rp.op05(h.context(), {0: SENDER, 1: RECEIVER})
        self.assertEqual((h.restarts, roles), ([], []))
        self.assertEqual([c['id'] for c in checks], ['budget', 'replacement_shutdown'])


class TopologyTests(unittest.TestCase):
    def test_roles_by_shard_from_sealed_argv_and_status(self):
        manifest = {'roles': [
            {'id': 'observer3', 'argv': ['./node', '-rest-api-interface', '127.0.0.1:10003',
                                         '-destination-shard-as-observer', 'metachain']},
            {'id': 'validator5', 'argv': ['./node', '-rest-api-interface', '127.0.0.1:9505']},
            {'id': 'validator4', 'argv': ['./node', '-rest-api-interface', '127.0.0.1:9504']}]}
        shards = rp.topology(manifest, rp.Chain(World().get))
        self.assertEqual(shards[META]['observers'], [{'id': 'observer3', 'port': 10003}])
        self.assertEqual([r['id'] for r in shards[1]['validators']], ['validator4', 'validator5'])
        manifest['roles'][1]['argv'][2] = '0.0.0.0:9505'
        with self.assertRaises(rp.RestartRefused):
            rp.topology(manifest, rp.Chain(World().get))


class BoundAfterObservationTests(unittest.TestCase):
    """Pre10 attempt-31 F31-01 in the shared module: an agreement or an absence of package processes counts only when
    the reads showing it completed within the bound."""

    def test_agreement_reads_completed_after_the_bound_are_never_taken(self):
        nodes = SHARDS[1]['observers'] + SHARDS[1]['validators']
        for delta, agreed in ((3, True), (3.1, False), (3.5, False)):
            with self.subTest(delta=delta):
                world, clock, calls = World(), {'t': 0}, [0]
                def get(port, path):
                    calls[0] += 1
                    if calls[0] == len(nodes) + 1:         # the first block read after the status reads
                        clock['t'] += delta
                    return world.get(port, path)
                def sleep(seconds):
                    clock['t'] += seconds
                ok, observed = rp.shard_agreement(rp.Chain(get), 1, nodes, 0, lambda: clock['t'], sleep, 3, RECEIVER)
                self.assertIs(ok, agreed, observed)
                if not agreed:
                    self.assertEqual(observed['reason'], 'agreement reads completed after the bound')

    def test_an_absence_observed_after_the_exit_bound_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'pkg').mkdir()
            (root / 'proc').mkdir()
            for after, status in ((20, rp.PASS), (20.5, rp.FAIL)):
                with self.subTest(after=after):
                    times = iter([0, after])
                    checks = rp.exit_check(root / 'pkg', clock=lambda: next(times), sleep=lambda s: None,
                                           proc_root=root / 'proc')
                    self.assertEqual(checks[0]['status'], status, checks)
                    if status == rp.FAIL:
                        self.assertEqual(checks[0]['observed']['reason'],
                                         'process table read completed after the bound')



def full_stat(state, pid=123, comm='node'):
    """A complete proc_pid_stat(5) record: pid, (comm), state and 49 integers, newline-terminated."""
    return '%d (%s) %s %s\n' % (pid, comm, state, ' '.join(['1'] * 49))


class UnreadableFactTests(unittest.TestCase):
    """Pre10 attempt-32 finding F32-03: an unreadable process fact never counts as an exit. An entry is absent only
    on a positive observation (its /proc directory gone, or its state Z or X); otherwise it remains, and the exit
    check fails at its bound. The first test is the reviewer's detached remaining-review.py case 2."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.package, self.proc = self.root / 'pkg', self.root / 'proc'
        (self.package / 'node').mkdir(parents=True)
        self.proc.mkdir()
        self.clock = {'t': 0}

    def entry(self, pid=123, comm='node', cwd=True, argv=b'./node\0', stat=None):
        entry = self.proc / str(pid)
        entry.mkdir()
        (entry / 'comm').write_text(comm + '\n')
        if cwd:
            (entry / 'cwd').symlink_to(self.package)
        (entry / 'cmdline').write_bytes(argv)
        if stat is not None:
            (entry / 'stat').write_text(stat)
        return entry

    def check(self):
        def sleep(seconds):
            self.clock['t'] += seconds
        return rp.exit_check(self.package, clock=lambda: self.clock['t'], sleep=sleep, proc_root=self.proc)[0]

    def raising(self, name, error, method='read_bytes'):
        original = getattr(Path, method)
        def read(path, *args, **kwargs):
            if path.name == name and path.parent.parent == self.proc:
                raise error
            return original(path, *args, **kwargs)
        return mock.patch.object(Path, method, read)

    def test_f32_03_an_unreadable_command_line_is_never_an_exit(self):
        self.entry()
        result = self.check()
        self.assertEqual(result['status'], rp.FAIL)                         # fully readable: remains
        self.assertEqual(result['observed']['remaining'][0]['pid'], 123)
        with self.raising('cmdline', PermissionError(13, 'Permission denied')):
            result = self.check()
        self.assertEqual(result['status'], rp.FAIL, result)                 # before: PASS (taken as exited)
        self.assertEqual(result['observed']['remaining'],
                         [{'pid': 123, 'unreadable': 'PermissionError: [Errno 13] Permission denied'}])
        self.assertGreaterEqual(self.clock['t'], 20)                        # waited its bound, then failed

    def test_f32_03_every_unreadable_fact_remains(self):
        cases = ((lambda: self.raising('comm', PermissionError(13, 'denied'), 'read_text'), 'PermissionError'),
                 (lambda: mock.patch.object(rp.os, 'readlink', side_effect=PermissionError(13, 'denied')),
                  'PermissionError'),
                 (lambda: self.raising('cmdline', OSError(5, 'I/O error')), 'OSError'),
                 (lambda: self.raising('cmdline', FileNotFoundError(2, 'gone?')), 'FileNotFoundError'))
        for patch, name in cases:
            with self.subTest(name=name):
                for child in self.proc.iterdir():
                    shutil.rmtree(child)
                self.entry(stat=full_stat('S'))                             # running, its directory present
                with patch():
                    result = self.check()
                self.assertEqual(result['status'], rp.FAIL, result)
                self.assertTrue(result['observed']['remaining'][0]['unreadable'].startswith(name), result)

    def test_f32_03_only_a_positive_observation_is_an_exit(self):
        # A zombie (exited, not reaped): its cwd is gone, its state Z or X: absent.
        for state in ('Z', 'X'):
            with self.subTest(state=state):
                for child in self.proc.iterdir():
                    shutil.rmtree(child)
                self.entry(cwd=False, stat=full_stat(state))
                self.assertEqual(self.check()['status'], rp.PASS)
        # Without its positive state: a running state, no stat, an unreadable stat or a malformed one remain.
        # F33-02: a Z or X token in an incomplete record (the reviewer's '123 (node) Z'), another pid's record, a
        # record without its newline or with a non-numeric field is never an exit.
        for stat in (full_stat('S'), None, '123 node Z', '123 (node)', '123 (node) Z', '123 (node) Z 1 2 3',
                     full_stat('Z')[:-1], full_stat('Z').replace('123 (', '124 ('), full_stat('Z')[:-3] + 'x\n',
                     full_stat('Z').rsplit(' ', 1)[0] + '\n', full_stat('Z')[:-1] + ' 0\n'):
            with self.subTest(stat=stat):
                for child in self.proc.iterdir():
                    shutil.rmtree(child)
                self.entry(cwd=False, stat=stat)
                self.assertEqual(self.check()['status'], rp.FAIL)
        for child in self.proc.iterdir():
            shutil.rmtree(child)
        self.entry(cwd=False, stat=full_stat('Z'))
        with self.raising('stat', PermissionError(13, 'denied'), 'read_text'):
            self.assertEqual(self.check()['status'], rp.FAIL)
        # Its /proc directory not observable (any error but ENOENT): never an exit.
        for child in self.proc.iterdir():
            shutil.rmtree(child)
        self.entry(cwd=False, stat=full_stat('Z'))
        lstat = rp.os.lstat
        def denied(path, *args, **kwargs):
            if Path(path).parent == self.proc:
                raise PermissionError(13, 'Permission denied')
            return lstat(path, *args, **kwargs)
        with mock.patch.object(rp.os, 'lstat', denied):
            self.assertEqual(self.check()['status'], rp.FAIL)
        # Its /proc directory gone while it was read: absent.
        for child in self.proc.iterdir():
            shutil.rmtree(child)
        entry = self.entry(stat=full_stat('S'))
        original = Path.read_bytes
        def vanish(path):
            if path.name == 'cmdline' and path.parent == entry:
                shutil.rmtree(entry)
                raise FileNotFoundError(2, 'No such file or directory')
            return original(path)
        with mock.patch.object(Path, 'read_bytes', vanish):
            self.assertEqual(self.check()['status'], rp.PASS)

    def test_f33_02_an_incomplete_record_remains(self):
        # A comm record that is incomplete is never shortened into a readable one or into absence: the entry remains
        # (unreadable), and the check fails at its bound.
        for name, comm, argv, reason in (
                ('comm without its newline', 'node', b'./node\0', 'ValueError: comm record incomplete'),
                ('comm with two lines', 'node\nnode', b'./node\0', 'ValueError: comm record incomplete'),
                ('comm with two complete lines', 'node\nnode\n', b'./node\0', 'ValueError: comm record incomplete')):
            with self.subTest(name):
                for child in self.proc.iterdir():
                    shutil.rmtree(child)
                entry = self.entry(stat=full_stat('S'), argv=argv)
                (entry / 'comm').write_text(comm)
                result = self.check()
                self.assertEqual(result['status'], rp.FAIL, result)
                self.assertEqual(result['observed']['remaining'], [{'pid': 123, 'unreadable': reason}])
                # The same incomplete record of a process whose complete stat shows Z: positively exited.
                (entry / 'stat').write_text(full_stat('Z'))
                self.assertEqual(self.check()['status'], rp.PASS)
                # Its stat incomplete too (the reviewer's '123 (node) Z'): remains.
                (entry / 'stat').write_text('123 (node) Z')
                self.assertEqual(self.check()['status'], rp.FAIL)
        # F34-03: a command line without its final NUL proves nothing, whichever root it seems to name: the entry
        # remains (unreadable) unless its complete stat shows it exited. Before, one naming another root was taken
        # as not a package process.
        other = self.root / 'other'
        other.mkdir()
        for argv in (b'./node\0-working-directory\0' + str(self.package).encode() + b'/node',
                     b'./node\0-working-directory\0' + str(other).encode()):
            with self.subTest(argv=argv):
                for child in self.proc.iterdir():
                    shutil.rmtree(child)
                entry = self.entry(stat=full_stat('S'), argv=argv, cwd=False)
                (entry / 'cwd').symlink_to(other)
                result = self.check()
                self.assertEqual(result['status'], rp.FAIL, result)
                self.assertEqual(result['observed']['remaining'],
                                 [{'pid': 123, 'unreadable': 'ValueError: command line record incomplete'}])
                (entry / 'stat').write_text(full_stat('Z'))
                self.assertEqual(self.check()['status'], rp.PASS)
                # Complete, naming another root and another directory: not a package process.
                (entry / 'stat').write_text(full_stat('S'))
                (entry / 'cmdline').write_bytes(argv + b'\0')
                self.assertEqual(self.check()['status'], rp.FAIL if str(self.package).encode() in argv else rp.PASS)

if __name__ == '__main__':
    unittest.main()
