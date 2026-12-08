"""Offline tests of the SP2-13 composed fault (Plan UQ-07): an in-memory synthetic chain, a fake submitter and a
fake restart_role with the upstream stop/start moments. No node, transaction, signal or network."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cf = load('composed_fault_under_test', 'lifecycle/composed_fault.py')
rp = cf.rp
RestartFailed = sys.modules['role_restart'].RestartFailed
from test_restart_procedure import committed_line, loaded_line, plain_line  # noqa: E402

META = cf.META
H = 'ab' * 32


def hx(label):
    """A 64-hex fixture hash for a readable label."""
    return hashlib.sha256(label.encode()).hexdigest()


SENDER, RECEIVER = 'erd1' + 's' * 58, 'erd1' + 'r' * 58
FUNDER, NAMED = 'erd1' + 'f' * 58, 'erd1' + 'n' * 58       # a genesis account; an address named in the configs
FH = hx('funding')                                          # the funding transaction's hash
FUND = 10 ** 18
VALUE, GAS_LIMIT, GAS_PRICE = 7, 50000, 1000000000
FEE = GAS_LIMIT * GAS_PRICE
SHARDS = {0: {'observers': [{'id': 'observer0', 'port': 10000}], 'validators': [{'id': 'validator2', 'port': 9502},
                                                                                  {'id': 'validator3', 'port': 9503}]},
          1: {'observers': [{'id': 'observer1', 'port': 10001}], 'validators': [{'id': 'validator4', 'port': 9504},
                                                                                  {'id': 'validator5', 'port': 9505}]},
          META: {'observers': [{'id': 'observer3', 'port': 10003}], 'validators': [{'id': 'validator0', 'port': 9500}]}}
PORTS = {r['id']: r['port'] for g in SHARDS.values() for r in g['observers'] + g['validators']}
PORT_SHARD = {r['port']: s for s, g in SHARDS.items() for r in g['observers'] + g['validators']}


class World:
    """Synthetic public DTOs in the native API shapes. The destination shard (1) commits no block while one of its
    validators is down: every validator is in its consensus group."""

    def __init__(self):
        self.t = 0.0
        self.phase = 'idle'                # idle -> submitted -> source-executed -> completed
        self.submitted_at = None
        self.requests = []
        self.final = {0: 20, 1: 30, META: 40}
        self.extra_destination_row = False
        self.extra_sender_row = False
        self.reward_to_receiver = False
        self.ignore_block_nonce = False
        self.head_mismatch = False
        self.block_edit = None             # (port or None, nonce, function(block)) applied to one block read
        self.stopped = set()               # ports that serve no status (a stopped role)
        self.sender = {'address': SENDER, 'nonce': 0, 'balance': str(FUND)}     # fresh, funded once
        self.receiver = {'address': RECEIVER, 'nonce': 0, 'balance': '0'}       # fresh, never credited
        self.funding_status = 'success'    # None: the funding hash is unknown to the source observer
        self.funding_block = 19            # at or below the source final nonce (20) before the submission
        self.funding_value = str(FUND)
        self.source_never = False

    def submitted(self):
        self.phase, self.submitted_at = 'submitted', self.t

    def sleep(self, seconds):
        self.t += seconds
        if self.phase == 'submitted' and not self.source_never and self.t >= self.submitted_at + 1:
            self.execute_source()
        if self.phase == 'completed':
            for shard in self.final:
                self.final[shard] += 1

    def execute_source(self):
        self.phase = 'source-executed'
        self.final[0] = 22

    def complete(self):
        self.phase = 'completed'
        self.final[1] = 33                 # executed at 32, above every destination head seen before (31)
        self.sender = dict(self.sender, nonce=1, balance=str(FUND - VALUE - FEE))
        self.receiver = dict(self.receiver, balance=str(VALUE))

    def row(self, src, dst, tx_hash=H, sender=SENDER, receiver=RECEIVER, value=str(VALUE), status='success'):
        return {'hash': hx('mb' + tx_hash), 'type': 'TxBlock', 'sourceShard': src, 'destinationShard': dst,
                'transactions': [{'hash': tx_hash, 'type': 'normal', 'sender': sender, 'receiver': receiver,
                                  'value': value, 'status': status}]}

    def block(self, port, nonce):
        shard = PORT_SHARD[port]
        if nonce > self.final[shard] + 1:
            return None
        miniblocks = []
        if shard == 0 and nonce == self.funding_block and self.funding_status is not None:
            miniblocks.append(self.row(0, 0, tx_hash=FH, sender=FUNDER, receiver=SENDER, value=self.funding_value))
        if shard == 0 and nonce == 21 and self.phase in ('source-executed', 'completed'):
            miniblocks.append(self.row(0, 1, status='pending'))
        if shard == 0 and nonce == 22 and self.extra_sender_row:
            miniblocks.append(self.row(0, 0, tx_hash='cd' * 32, receiver=SENDER))
        if shard == 1 and nonce == 32 and self.phase == 'completed':
            miniblocks.append(self.row(0, 1))
        if shard == 1 and nonce == 33 and self.phase == 'completed' and self.extra_destination_row:
            miniblocks.append(self.row(0, 1))
        if shard == 1 and nonce == 33 and self.phase == 'completed' and self.reward_to_receiver:
            miniblocks.append({'hash': hx('mbreward'), 'type': 'RewardsBlock', 'sourceShard': META,
                               'destinationShard': 1,
                               'transactions': [{'hash': 'ef' * 32, 'type': 'reward', 'receiver': RECEIVER,
                                                 'value': '5', 'status': 'success'}]})
        block_hash = hx('h%d-%d' % (shard, nonce))
        if self.head_mismatch and port == 9505:
            block_hash = hx('fork%d-%d' % (shard, nonce))
        block = {'hash': block_hash, 'nonce': nonce, 'round': nonce + 100, 'shard': shard,
                 'stateRootHash': hx('r%d-%d' % (shard, nonce))}
        if miniblocks:
            block['miniBlocks'] = miniblocks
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
        if path == '/transaction/%s?withResults=true' % FH:
            if shard != 0 or self.funding_status is None:
                return None
            return {'transaction': {'hash': FH, 'status': self.funding_status, 'blockNonce': self.funding_block,
                                    'blockHash': hx('h0-%d' % self.funding_block), 'miniblockHash': hx('mb' + FH)}}
        if path.startswith('/transaction/'):
            if path != '/transaction/%s?withResults=true' % H:
                return None
            if shard == 0 and self.phase in ('source-executed', 'completed'):
                return {'transaction': {'hash': H, 'status': 'pending', 'blockNonce': 21, 'blockHash': hx('h0-21'),
                                        'miniblockHash': hx('mb' + H)}}
            if shard == 1 and self.phase == 'completed':
                return {'transaction': {'hash': H, 'status': 'success', 'blockNonce': 32, 'blockHash': hx('h1-32'),
                                        'miniblockHash': hx('mb' + H)}}
            if shard == 1 and self.phase == 'source-executed':
                return {'transaction': {'hash': H, 'status': 'pending', 'sourceShard': 0,   # destination pool only
                                        'destinationShard': 1}}
            return None
        if path.startswith('/block/by-nonce/'):
            block = self.block(port, int(path.split('/')[3].split('?')[0]))
            return None if block is None else {'block': block}
        if path.startswith('/address/'):
            address, _, query = path[len('/address/'):].partition('?')
            account = {SENDER: self.sender, RECEIVER: self.receiver}.get(address, {'address': address, 'nonce': 0,
                                                                                    'balance': '1'})
            nonce = int(query.split('=')[1]) if query and not self.ignore_block_nonce else self.final[shard] + 1
            block = self.block(port, nonce)
            return {'account': dict(account),
                    'blockInfo': {'nonce': nonce, 'hash': block.get('hash'),
                                  'rootHash': block.get('stateRootHash', hx('root-of-unreadable-block'))}}
        raise AssertionError(path)


class Harness:
    def __init__(self, world=None):
        self.world = world or World()
        self.submits, self.restarts, self.events = [], [], []
        self.log = None   # default: a load record within the original process's own last commit
        self.on_moment = None             # function(role_id, moment) called at each moment of a restart
        self.refuse = {}                  # role_id -> exception raised before the role is touched
        self.fail_exit = {}               # role_id -> exception raised after its stop signal
        self.canonical_status = 'PASS'
        self.genesis = [FUNDER]
        self.reserved = [FUNDER, NAMED]
        self.funds, self.closes = [], 0
        self.canonicals = []
        self.canonical_hook = None
        self.shutdown = (True, [])
        self.stops = 0
        self.roles_checked = []
        self.check_roles_error = None
        self.budget = rp.Budget(-100.0, 600, 60, lambda: self.world.t, reserve=16)
        self.role_bound = 46
        self.hold_destination = False     # the destination does not complete even when its validators are back
        # F34-01: the restarter's stop_role after a failed restart: (down, observation), or an exception raised.
        self.role_down = (True, {'replacements': [], 'graceful': True, 'remaining_pids': []})
        self.stop_roles = []              # (role_id, canonical reads made before it)

    def select(self):
        return {'funder': FUNDER, 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0, 'destinationShard': 1,
                'fundValue': FUND, 'value': VALUE}

    def fund(self, pair):
        self.funds.append(pair)
        self.events.append(('fund', sorted(self.world.stopped)))
        return {'hash': FH, 'funder': FUNDER, 'sender': SENDER, 'shard': 0, 'nonce': 3, 'value': FUND,
                'gasLimit': GAS_LIMIT, 'gasPrice': GAS_PRICE}

    def close(self):
        self.closes += 1

    def submit(self, pair):
        self.submits.append(pair)
        self.events.append(('submit', sorted(self.world.stopped)))
        self.world.submitted()
        return {'hash': H, 'nonce': 0, 'value': VALUE, 'gasLimit': GAS_LIMIT, 'gasPrice': GAS_PRICE,
                **{k: pair[k] for k in ('sender', 'receiver', 'sourceShard', 'destinationShard')}}

    def restart_role(self, role_id, observe=None):
        """The real restart_role's order: refusals before the role is touched; observe('before_stop'); the stop;
        observe('at_restart') once the old process has exited; the new start. The destination completes once the
        transfer's source leg executed and no destination validator is down."""
        self.restarts.append(role_id)
        if role_id in self.refuse:
            raise self.refuse[role_id]
        port = PORTS[role_id]
        shard = PORT_SHARD[port]
        before = {'erd_shard_id': shard, 'erd_highest_final_nonce': self.world.final[shard]}
        overlap = {}
        if observe:
            overlap['before_stop'] = observe('before_stop')
        if self.on_moment:
            self.on_moment(role_id, 'before_stop')
        self.events.append(('stop', role_id))
        self.world.stopped.add(port)
        if role_id in self.fail_exit:
            raise self.fail_exit[role_id]
        self.world.t += 5
        if self.on_moment:
            self.on_moment(role_id, 'at_restart')
        if observe:
            overlap['at_restart'] = observe('at_restart')
        self.events.append(('start', role_id))
        self.world.stopped.discard(port)
        self.world.t += 5
        if self.world.phase == 'source-executed' and not self.hold_destination and \
                not ({9504, 9505} & self.world.stopped):
            self.world.complete()
        evidence = {'role': role_id, 'old_pid': 100, 'new_pid': 200, 'persisted_anchor': 'synthetic',
                    'status_before': before, 'status_after': dict(before), 'log_directory': 'logs',
                    'logs_before': ['original.log'], 'original_log': 'original.log'}
        if observe:
            evidence['overlap'] = overlap
        return evidence

    def restart_log(self, evidence):
        if self.log is not None:
            return self.log
        final = evidence['status_before']['erd_highest_final_nonce']
        return loaded_line(final, nonce=final + 1)

    def original_log(self, evidence):
        return committed_line(evidence['status_before']['erd_highest_final_nonce'] + 1)

    def canonical(self, sub):
        self.canonicals.append(sub['hash'])
        if self.canonical_hook:
            self.canonical_hook()
        return {'status': self.canonical_status, 'hash': sub['hash']}

    def check_roles(self, role_ids):
        self.roles_checked.append(list(role_ids))
        if self.check_roles_error:
            raise self.check_roles_error

    def stop_replacements(self):
        self.stops += 1
        if isinstance(self.shutdown, Exception):
            raise self.shutdown
        return self.shutdown

    def stop_role(self, role_id):
        self.stop_roles.append((role_id, len(self.canonicals)))
        if isinstance(self.role_down, BaseException):
            raise self.role_down
        return self.role_down

    def context(self):
        return cf.ComposedContext(cf.Chain(self.world.get), SHARDS, self.restart_role, self.restart_log,
                                  clock=lambda: self.world.t, sleep=self.world.sleep, emit=lambda line: None,
                                  settle_seconds=10, reload_seconds=2, agreement_seconds=6, budget=self.budget,
                                  role_bound_seconds=self.role_bound, restart_timing=lambda: {'synthetic': True},
                                  stop_replacements=self.stop_replacements, stop_role=self.stop_role,
                                  check_roles=self.check_roles,
                                  original_log=self.original_log, window_seconds=10, poll_seconds=0.5,
                                  submit_seconds=20, canonical_seconds=120, fund_seconds=40, genesis=self.genesis,
                                  reserved=self.reserved)

    def run(self, ctx=None):
        self.submitter = cf.SingleSubmission(self.select, self.submit, fund=self.fund, close=self.close)
        checks, record = cf.composed(ctx or self.context(), self.submitter, self.canonical)
        return {c['id']: c for c in checks}, record, self.submitter


HAPPY = ['pair_eligibility', 'budget', 'funding', 'pre_state', 'window', 'observer1.persisted_store_validated', 'observer1.reload_from_storage',
         'validator4.persisted_store_validated', 'validator4.reload_from_storage', 'canonical_completion',
         'single_settlement', 'maintenance_overlap', 'no_other_balance_change', 'sender_nonce', 'balances',
         'head_agreement', 'transfer_disposition', 'single_submission', 'replacement_shutdown']


class Base(unittest.TestCase):
    def assertStatus(self, checks, cid, status):
        self.assertIn(cid, checks)
        self.assertEqual(checks[cid]['status'], status, checks[cid])

    def assertNothingSubmitted(self, h, record, restarts=(), funded=False):
        self.assertEqual((h.submitter.calls, h.submits, h.restarts, h.canonicals), (0, [], list(restarts), []))
        self.assertEqual(record['transfer_disposition']['disposition'], 'no submission made: nothing to reconcile')
        self.assertEqual(len(h.funds), 1 if funded else 0)
        self.assertEqual((h.stops, h.closes), (1, 1))     # the runner session (and its key) is ended on every path


class HappyPathTests(Base):
    def test_in_flight_across_both_restarts_and_settled_after_recovery(self):
        h = Harness()
        checks, record, submitter = h.run()
        self.assertEqual(sorted(checks), sorted(HAPPY))
        self.assertEqual(rp.overall(list(checks.values())), cf.PASS,
                         [c for c in checks.values() if c['status'] != cf.PASS])
        # The validator is stopped first; the one submission happens while it is down; the observer is stopped and
        # started inside the window; the validator starts last.
        self.assertEqual(h.events, [('fund', []), ('stop', 'validator4'), ('submit', [9504]), ('stop', 'observer1'),
                                    ('start', 'observer1'), ('start', 'validator4')])
        self.assertEqual(h.roles_checked, [['validator4', 'observer1']])
        self.assertEqual((submitter.calls, len(h.submits), h.canonicals, h.stops, h.closes), (1, 1, [H], 1, 1))
        self.assertEqual((submitter.fund_calls, record['funding']['hash'], record['funding_settlement']['block']),
                         (1, FH, {'shard': 0, 'nonce': 19, 'round': 119, 'hash': hx('h0-19')}))
        self.assertEqual(checks['pre_state']['observed']['sender']['balance'], str(FUND))
        self.assertEqual(record['transfer_disposition']['disposition'], 'settled under the original hash')
        overlap = checks['maintenance_overlap']['observed']
        self.assertEqual(overlap['moments'], {'observer1.at_restart': 'held', 'validator4.at_restart': 'held'})
        self.assertEqual(overlap['destination'], {'shard': 1, 'nonce': 32, 'round': 132, 'hash': hx('h1-32')})
        self.assertEqual(overlap['source'], {'shard': 0, 'nonce': 21, 'round': 121, 'hash': hx('h0-21'),
                                             'miniblockHash': hx('mb' + H), 'rows': 1, 'status': 'pending'})
        snapshots = overlap['snapshots']
        self.assertIsNone(snapshots['validator4']['at_restart']['destination']['validator4'])
        self.assertIsNone(snapshots['observer1']['at_restart']['destination']['observer1'])
        self.assertIsNone(snapshots['observer1']['at_restart']['destination']['validator4'])
        self.assertIsNotNone(snapshots['validator4']['before_stop']['destination']['validator4'])
        # After recovery every destination node is final at or above the execution block (32).
        self.assertGreaterEqual(checks['head_agreement']['observed']['common_final_nonce'], 32)
        self.assertEqual(record['window']['state'], 'open')
        self.assertEqual(checks['budget']['observed']['bound_seconds'], 40 + 20 + 10 + 2 * 46 + 120 + 6)
        self.assertTrue(all(port in PORT_SHARD for port, _ in h.world.requests))


class BeforeSubmissionTests(Base):
    def test_no_pair_or_a_reward_role_or_a_same_shard_pair_is_refused_before_submission(self):
        def none():
            raise cf.RestartRefused('ordinary runner did not select one cross-shard pair')
        for name, cid, edit in (
                ('no pair', 'pair_eligibility', lambda h: setattr(h, 'select', none)),
                ('sender reserved', 'pair_eligibility', lambda h: setattr(h, 'reserved', [FUNDER, SENDER])),
                ('receiver reserved', 'pair_eligibility', lambda h: setattr(h, 'reserved', [FUNDER, RECEIVER])),
                ('funder not genesis', 'pair_eligibility', lambda h: setattr(h, 'genesis', [NAMED])),
                ('one account both ways', 'pair_eligibility', lambda h: setattr(h, 'select', lambda: dict(
                    Harness.select(h), receiver=SENDER))),
                ('no fund value', 'pair_eligibility', lambda h: setattr(h, 'select', lambda: dict(
                    Harness.select(h), fundValue=0))),
                ('fund value not an integer', 'pair_eligibility', lambda h: setattr(h, 'select', lambda: dict(
                    Harness.select(h), fundValue=str(FUND)))),
                ('same shard', 'pair', lambda h: setattr(h, 'select', lambda: dict(Harness.select(h),
                                                                                    destinationShard=0))),
                ('metachain', 'pair', lambda h: setattr(h, 'select', lambda: dict(Harness.select(h),
                                                                                   destinationShard=META))),
                ('unknown shard', 'pair', lambda h: setattr(h, 'select', lambda: dict(Harness.select(h),
                                                                                       destinationShard=2)))):
            with self.subTest(name):
                h = Harness()
                edit(h)
                checks, record, _ = h.run()
                self.assertStatus(checks, cid, cf.FAIL)
                self.assertNothingSubmitted(h, record)

    def test_missing_destination_role_is_refused_before_submission(self):
        for kind in ('observers', 'validators'):
            with self.subTest(kind):
                h = Harness()
                ctx = h.context()
                ctx.shards = json.loads(json.dumps({str(k): v for k, v in SHARDS.items()}))
                ctx.shards = {int(k): v for k, v in ctx.shards.items()}
                ctx.shards[1][kind] = []
                checks, record, _ = h.run(ctx)
                self.assertStatus(checks, 'topology', cf.FAIL)
                self.assertNothingSubmitted(h, record)

    def test_static_facts_of_both_destination_roles_before_submission(self):
        h = Harness()
        h.check_roles_error = cf.RestartRefused('working directory differs from the sealed role: observer1')
        checks, record, _ = h.run()
        self.assertStatus(checks, 'roles', cf.FAIL)
        self.assertEqual(h.roles_checked, [['validator4', 'observer1']])
        self.assertNothingSubmitted(h, record)

    def test_worst_case_bound_must_fit_the_cap_before_submission(self):
        # remaining = deadline - now = (-100 + 600 - 60 - 16) - t; the bound is 248 s.
        for t, status in ((424.0 - 288, cf.PASS), (424.0 - 287, cf.FAIL)):
            with self.subTest(t=t):
                h = Harness()
                h.world.t = t
                h.budget = rp.Budget(-100.0, 600, 60, lambda: h.world.t, reserve=16)
                checks, record, _ = h.run()
                self.assertStatus(checks, 'budget', status)
                self.assertEqual(checks['budget']['observed']['bound_seconds'], 288)
                if status == cf.FAIL:
                    self.assertNothingSubmitted(h, record)
                else:
                    self.assertEqual(h.submitter.calls, 1)
        h = Harness()
        h.role_bound = None
        checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertNothingSubmitted(h, record)

    def test_no_budget_is_a_failed_procedure_without_submission(self):
        h = Harness()
        h.budget = None
        checks, record, _ = h.run()
        self.assertStatus(checks, 'procedure_error', cf.FAIL)
        self.assertNothingSubmitted(h, record)

    def test_accounts_not_at_the_requested_final_nonce_refuse_submission(self):
        h = Harness()
        h.world.ignore_block_nonce = True
        checks, record, _ = h.run()
        self.assertStatus(checks, 'preconditions', cf.FAIL)
        self.assertNothingSubmitted(h, record, funded=True)

    def test_receiver_unreadable_at_the_destination_final_nonce_refuses_submission(self):
        h = Harness()
        real = h.world.get
        h.world.get = lambda port, path: None if path.startswith('/address/' + RECEIVER) else real(port, path)
        checks, record, _ = h.run()
        self.assertStatus(checks, 'preconditions', cf.FAIL)
        self.assertIsNone(checks['preconditions']['observed']['receiver'])
        self.assertIsNotNone(checks['preconditions']['observed']['sender'])
        self.assertNothingSubmitted(h, record, funded=True)

    def test_validator_refused_or_not_exited_means_no_submission(self):
        for name, setup in (('refused', lambda h: h.refuse.update(validator4=cf.RestartRefused('budget floor'))),
                            ('exit not observed', lambda h: h.fail_exit.update(
                                validator4=RestartFailed('role exit not observable')))):
            with self.subTest(name):
                h = Harness()
                setup(h)
                checks, record, _ = h.run()
                self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
                self.assertNotIn('window', checks)
                self.assertNothingSubmitted(h, record, restarts=['validator4'], funded=True)


class FundingTests(Base):
    def assertRefusedAfterFunding(self, h, checks, record, cid='funding'):
        self.assertStatus(checks, cid, cf.FAIL)
        self.assertNothingSubmitted(h, record, funded=True)
        self.assertEqual(h.events, [('fund', [])])            # no role was touched

    def test_a_failed_or_ambiguous_funding_is_never_retried_and_nothing_is_submitted(self):
        # The runner returns its reply failures (the funding check fails on them); an error the call raises is not
        # caught there (F31-02): it fails the procedure, with the funding recorded as ambiguous. Never retried.
        for error in (OSError('runner unavailable'), TimeoutError('reply lost'), TypeError('non-read error')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                def fund(pair, error=error):
                    h.funds.append(pair)
                    h.events.append(('fund', []))
                    raise error
                h.fund = fund
                checks, record, submitter = h.run()
                self.assertRefusedAfterFunding(h, checks, record, cid='procedure_error')
                self.assertNotIn('funding', checks)
                self.assertEqual(submitter.fund_calls, 1)
                self.assertEqual(record['funding'], {'error': 'funding call did not return'})
                self.assertIn(type(error).__name__, checks['procedure_error']['observed']['error'])
                self.assertIn('funding_disposition', record)          # resolved read-only before it propagates

    def test_the_funding_record_must_be_the_planned_one(self):
        for name, edit in (('error', {'error': 'no funding submission row (timeout)'}), ('short hash', {'hash': 'ab'}),
                           ('other funder', {'funder': NAMED}), ('other sender', {'sender': RECEIVER}),
                           ('other value', {'value': FUND - 1}), ('string value', {'value': str(FUND)}),
                           ('no nonce', {'nonce': None}), ('negative gas', {'gasLimit': -1}),
                           ('bool price', {'gasPrice': True})):
            with self.subTest(name):
                h = Harness()
                real = h.fund
                h.fund = lambda pair, edit=edit, real=real: dict(real(pair), **edit)
                checks, record, _ = h.run()
                self.assertRefusedAfterFunding(h, checks, record)
                self.assertNotIn('funding_settlement', record)     # refused on the record: no funding readback
                # F33 inventory (OP-09): the funding that did not pass is resolved read-only, never resent.
                disposition = record['funding_disposition']
                if name == 'short hash':                            # no hash: the rows after the pre-funding final
                    self.assertEqual(disposition['disposition'], 'continuing: no row to the fresh sender up to source '
                                     'final nonce 20; the funding may still be pending; never resent')
                    self.assertEqual(h.world.t, 40.0)              # polled within the one fund bound
                else:                                              # its hash read back
                    self.assertEqual((disposition['hash'], disposition['settled']), (FH, True))
                    self.assertTrue(disposition['disposition'].startswith('settled: the funding executed under'))
                self.assertStatus(checks, 'funding_disposition', cf.FAIL if name == 'short hash' else cf.PASS)
        self.assertFalse(cf.valid_funding(None, Harness().select()))

    def test_the_funding_must_be_settled_and_final_on_the_source_observer(self):
        cases = {
            'unknown hash': lambda h: setattr(h.world, 'funding_status', None),
            'failed status': lambda h: setattr(h.world, 'funding_status', 'fail'),
            'pending status': lambda h: setattr(h.world, 'funding_status', 'pending'),
            'above the final nonce': lambda h: setattr(h.world, 'funding_block', 21),
            'other value': lambda h: setattr(h.world, 'funding_value', str(FUND + 1)),
            'other block hash': lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b.update(
                hash=hx('other'))))
        }
        for field, value in (('sender', NAMED), ('receiver', RECEIVER)):
            cases['row of another ' + field] = lambda h, field=field, value=value: setattr(
                h.world, 'block_edit', (10000, 19, lambda b: b['miniBlocks'][0]['transactions'][0].update(
                    **{field: value})))
        cases['row leaving the source shard'] = lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b[
            'miniBlocks'][0].update(destinationShard=1)))
        cases['row of another miniblock'] = lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b[
            'miniBlocks'][0].update(hash=hx('other-mb'))))
        cases['duplicate row'] = lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b[
            'miniBlocks'].append(b['miniBlocks'][0])))
        cases['no row'] = lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b.pop('miniBlocks')))
        for name, edit in cases.items():
            with self.subTest(name):
                h = Harness()
                edit(h)
                checks, record, _ = h.run()
                self.assertRefusedAfterFunding(h, checks, record)
        h = Harness()
        h.world.funding_block = 21                # never final within the bound: polled until fund_seconds
        checks, record, _ = h.run()
        self.assertEqual(record['funding_settlement']['reason'],
                         'funding not final on the source observer within the bound')
        self.assertGreaterEqual(h.world.t, 40)

    def test_the_source_final_nonce_before_the_submission_covers_the_funding_block(self):
        h = Harness()
        settled = {'block': {'shard': 0, 'nonce': 25, 'round': 125, 'hash': hx('h0-25')}}
        with mock.patch.object(cf, 'funding_settled', return_value=(True, settled)):
            checks, record, _ = h.run()
        self.assertRefusedAfterFunding(h, checks, record, cid='preconditions')

    def test_the_pre_state_must_be_exact(self):
        for name, edit in (('sender holds other than the funding', lambda w: w.sender.update(balance=str(FUND + 1))),
                           ('sender has sent before', lambda w: w.sender.update(nonce=1)),
                           ('receiver was credited', lambda w: w.receiver.update(balance='5')),
                           ('receiver has sent before', lambda w: w.receiver.update(nonce=2))):
            with self.subTest(name):
                h = Harness()
                edit(h.world)
                checks, record, _ = h.run()
                self.assertRefusedAfterFunding(h, checks, record, cid='pre_state')

    def test_funding_guard(self):
        s = cf.SingleSubmission(lambda: None, lambda pair: 'sent', fund=lambda pair: 'funded')
        self.assertEqual(s.fund({}), 'funded')
        with self.assertRaisesRegex(cf.ResendRefused, 'funding resend refused'):
            s.fund({})
        self.assertEqual((s.fund_calls, s.calls), (2, 0))
        s.close()                               # no session to close
        h = Harness()
        h.on_moment = lambda role, moment: role == 'validator4' and moment == 'before_stop' and h.submitter.fund(
            h.select())
        checks, record, submitter = h.run()
        self.assertEqual((len(h.funds), submitter.fund_calls, submitter.calls), (1, 2, 0))
        self.assertStatus(checks, 'single_submission', cf.FAIL)
        self.assertEqual(checks['single_submission']['observed']['reason'], 'composed fault funding resend refused')
        self.assertEqual((h.submits, h.closes, h.stops), ([], 1, 1))

    def test_a_session_close_error_is_recorded(self):
        h = Harness()
        def close():
            h.closes += 1
            raise OSError('session')
        h.close = close
        checks, _, _ = h.run()
        self.assertIn('runner session close', checks['procedure_error']['condition'])
        self.assertEqual(h.stops, 1)


class WindowTests(Base):
    def test_destination_completing_without_the_validator_is_a_missed_window(self):
        h = Harness()
        original = h.world.execute_source
        h.world.execute_source = lambda: (original(), h.world.complete())
        checks, record, submitter = h.run()
        self.assertStatus(checks, 'window', cf.FAIL)
        self.assertEqual(checks['window']['observed']['reason'], 'window missed')
        self.assertEqual(checks['observer1.persisted_store_validated']['status'], rp.NOT_RUN)
        # The validator is started again; the transfer is reconciled read-only, never resent.
        self.assertEqual((h.restarts, submitter.calls), (['validator4'], 1))
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.PASS)
        self.assertStatus(checks, 'single_submission', cf.PASS)
        self.assertIn('canonical_completion', checks)
        self.assertNotIn('maintenance_overlap', checks)
        self.assertEqual(h.stops, 1)

    def test_source_never_executing_is_an_unobserved_window(self):
        h = Harness()
        h.world.source_never = True
        checks, record, _ = h.run()
        self.assertEqual(checks['window']['observed']['reason'], 'window not observed')
        self.assertEqual((h.restarts, h.submitter.calls), (['validator4'], 1))
        self.assertStatus(checks, 'transfer_disposition', cf.FAIL)
        self.assertTrue(record['transfer_disposition']['disposition'].startswith('continuing'))

    def test_window_refuses_a_source_block_of_other_coordinates(self):
        for name, edit in (('other shard', lambda b: b.update(shard=1)), ('no round', lambda b: b.pop('round')),
                           ('other hash', lambda b: b.update(hash=hx('other')))):
            with self.subTest(name):
                h = Harness()
                h.world.block_edit = (10000, 21, edit)
                checks, _, _ = h.run()
                self.assertStatus(checks, 'window', cf.FAIL)
                self.assertEqual(h.restarts, ['validator4'])

    def test_window_state_reads(self):
        world = World()
        sub = {'hash': H, 'sourceShard': 0, 'destinationShard': 1}
        chain = cf.Chain(world.get)
        self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'source-pending')
        world.execute_source()
        self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'open')
        world.complete()
        self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'destination-completed')
        world.block_edit = (10001, 32, lambda b: b.pop('round'))
        world.get_original = world.get
        chain = cf.Chain(lambda port, path: (
            {'transaction': {'hash': H, 'status': 'pending', 'blockNonce': 32, 'blockHash': hx('h1-32')}}
            if port == 10001 and path.startswith('/transaction/') else world.get(port, path)))
        self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'destination-unknown')
        # A terminal destination status without block coordinates is a completed destination (window missed).
        for status in cf.TERMINAL:
            with self.subTest(status=status):
                world = World()
                world.execute_source()
                chain = cf.Chain(lambda port, path, status=status, world=world: (
                    {'transaction': {'hash': H, 'status': status}}
                    if port == 10001 and path.startswith('/transaction/') else world.get(port, path)))
                self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'destination-completed')


class Pre10Attempt30Tests(Base):
    """Pre10's attempt-30 detached cases (F30-01/02/03) and their siblings: each refuses."""

    def assertWindowRefused(self, checks, state):
        self.assertStatus(checks, 'window', cf.FAIL)
        self.assertEqual(checks['window']['observed']['state'], state)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_f30_01_an_unavailable_destination_read_is_no_open_window(self):
        h = Harness()
        real = h.world.get
        h.world.get = lambda port, path: None if port == 10001 and path == '/transaction/%s?withResults=true' % H \
            else real(port, path)
        checks, record, submitter = h.run()
        self.assertWindowRefused(checks, 'destination-unknown')
        self.assertEqual(record['window']['observed']['destination'],
                         {'reason': 'destination transaction read unavailable'})
        self.assertStatus(checks, 'observer1.persisted_store_validated', rp.NOT_RUN)   # never restarted
        self.assertNotIn('observer1', h.restarts)
        self.assertEqual(submitter.calls, 1)
        self.assertIn('transfer_disposition', checks)

    def test_f30_01_only_a_positive_pool_pending_answer_opens_the_window(self):
        sub = {'hash': H, 'sourceShard': 0, 'destinationShard': 1}
        pool = {'hash': H, 'status': 'pending', 'sourceShard': 0, 'destinationShard': 1}
        cases = {
            'no answer': None,
            'not an object': ['pending'],
            'no status': {k: v for k, v in pool.items() if k != 'status'},
            'not executable': dict(pool, status='not-executable'),
            'reward reverted': dict(pool, status='reward-reverted'),
            'pending in a block': dict(pool, blockNonce=31, blockHash=hx('h1-31')),
            'pending with a null nonce': dict(pool, blockNonce=None),
            'other source shard': dict(pool, sourceShard=2),
            'other destination shard': dict(pool, destinationShard=0),
            'no shards': {'hash': H, 'status': 'pending'},
            'string shard': dict(pool, destinationShard='1'),
            'bool shard': dict(pool, sourceShard=False),
            'bool destination shard': dict(pool, destinationShard=True),
            'pending with a block hash only': dict(pool, blockHash=hx('h1-31')),
            'pending with a block nonce only': dict(pool, blockNonce=31),
        }
        for name, answer in cases.items():
            with self.subTest(name):
                world = World()
                world.execute_source()
                envelope = None if answer is None else {'transaction': answer}
                chain = cf.Chain(lambda port, path, world=world, envelope=envelope: (
                    envelope if port == 10001 and path.startswith('/transaction/') else world.get(port, path)))
                state, observed = cf.window_state(chain, sub, 10000, 10001)
                self.assertEqual(state, 'destination-unknown', observed)
        world = World()
        world.execute_source()
        chain = cf.Chain(lambda port, path: {'transaction': pool} if port == 10001 and
                         path.startswith('/transaction/') else world.get(port, path))
        self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], 'open')
        self.assertTrue(cf.destination_pending(pool, 0, 1))
        self.assertFalse(cf.destination_pending(pool, 1, 0))
        # Before the source executed: no answer keeps waiting (nothing is credited); a malformed answer stops.
        for answer, state in ((None, 'source-pending'), ({'transaction': ['pending']}, 'destination-unknown'),
                              ({'transaction': dict(pool, blockNonce=None)}, 'destination-unknown')):
            with self.subTest(answer=answer):
                world = World()
                chain = cf.Chain(lambda port, path, world=world, answer=answer: (
                    answer if port == 10001 and path.startswith('/transaction/') else world.get(port, path)))
                self.assertEqual(cf.window_state(chain, sub, 10000, 10001)[0], state)

    def test_f30_01_the_source_must_answer_executed_pending(self):
        # The source leg counts as executed only with the source node's status 'pending' (executed at the source,
        # not yet at the destination) for a transaction in a validated source block.
        sub = {'hash': H, 'sourceShard': 0, 'destinationShard': 1}
        for status in (None, 'not-executable', 'success', 'fail', 'invalid'):
            with self.subTest(status=status):
                world = World()
                world.execute_source()
                def get(port, path, world=world, status=status):
                    out = world.get(port, path)
                    if port == 10000 and path.startswith('/transaction/%s' % H):
                        tx = dict(out['transaction'])
                        tx.pop('status') if status is None else tx.update(status=status)
                        out = {'transaction': tx}
                    return out
                self.assertEqual(cf.window_state(cf.Chain(get), sub, 10000, 10001)[0], 'source-pending')

    def test_f30_02_a_funding_reply_after_its_bound_is_refused(self):
        h = Harness()
        real = h.fund
        def slow(pair):
            answer = real(pair)
            h.world.t += h.context().fund_seconds + 1
            return answer
        h.fund = slow
        checks, record, _ = h.run()
        self.assertStatus(checks, 'funding', cf.FAIL)
        self.assertIn('replied_unix', checks['funding']['observed'])
        self.assertNotIn('funding_settlement', record)
        self.assertNothingSubmitted(h, record, funded=True)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_f30_02_a_funding_reply_and_readback_exactly_at_the_bound_are_taken(self):
        # The boundary is inclusive, as for the qualified exit observation (role_restart: observed > deadline fails).
        h = Harness()
        real = h.fund
        def at_bound(pair):
            answer = real(pair)
            h.world.t += h.context().fund_seconds
            return answer
        h.fund = at_bound
        checks, record, _ = h.run()
        self.assertStatus(checks, 'funding', cf.PASS)
        self.assertEqual(record['funding_settlement']['observed_unix'], record['funding_settlement']['deadline_unix'])

    def test_f30_02_a_funding_readback_completed_after_its_bound_is_refused(self):
        # The success reply is read in time, but the block read completes after the deadline.
        h = Harness()
        real = h.world.get
        def get(port, path):
            if path.startswith('/block/by-nonce/%d' % h.world.funding_block) and port == 10000 and \
                    h.world.phase == 'idle':
                h.world.t += 41
            return real(port, path)
        h.world.get = get
        checks, record, _ = h.run()
        self.assertStatus(checks, 'funding', cf.FAIL)
        self.assertEqual(record['funding_settlement']['reason'], 'funding readback completed after the bound')
        self.assertNothingSubmitted(h, record, funded=True)

    def test_f30_02_a_window_read_crossing_its_bound_is_refused(self):
        h = Harness()
        real = h.world.get
        window = h.context().window_seconds
        def get(port, path):
            if port == 10001 and path == '/transaction/%s?withResults=true' % H:
                h.world.t += window + 1
            return real(port, path)
        h.world.get = get
        checks, record, _ = h.run()
        self.assertWindowRefused(checks, 'window-bound-exceeded')
        self.assertEqual(record['window']['observed']['late']['state'], 'source-pending')
        self.assertNotIn('observer1', h.restarts)

    def test_f30_02_an_open_observation_completed_after_its_bound_is_refused(self):
        h = Harness()
        real = h.world.get
        window = h.context().window_seconds
        def get(port, path):
            if port == 10001 and path == '/transaction/%s?withResults=true' % H and h.world.phase == 'source-executed':
                h.world.t += window
            return real(port, path)
        h.world.get = get
        checks, record, _ = h.run()
        self.assertWindowRefused(checks, 'window-bound-exceeded')
        self.assertEqual(record['window']['observed']['late']['state'], 'open')   # it showed open, but too late
        self.assertNotIn('observer1', h.restarts)

    def test_f30_02_a_submission_reply_after_its_bound_opens_no_window_and_is_reconciled(self):
        h = Harness()
        real = h.submit
        bound = h.context().submit_seconds
        def slow(pair):
            answer = real(pair)
            h.world.t += bound + 1
            return answer
        h.submit = slow
        checks, record, submitter = h.run()
        self.assertWindowRefused(checks, 'submit-bound-exceeded')
        self.assertNotIn('observer1', h.restarts)
        self.assertEqual(submitter.calls, 1)
        self.assertEqual(h.canonicals, [H])                    # read-only reconciliation, never a resend
        self.assertIn('transfer_disposition', checks)

    def test_f30_02_bound_boundaries_are_inclusive_and_exact(self):
        # A completion exactly at the deadline is taken; a tenth of a second after it is refused, for each step.
        def window_case(delta):
            h = Harness()
            real_submit, real_get = h.submit, h.world.get
            window, first = h.context().window_seconds, []
            def submit(pair):
                answer = real_submit(pair)
                h.world.execute_source()           # the first window observation already shows open
                return answer
            def get(port, path):
                if port == 10001 and path == '/transaction/%s?withResults=true' % H and not first:
                    first.append(h.world.t)
                    h.world.t = first[0] + window + delta
                return real_get(port, path)
            h.submit, h.world.get = submit, get
            checks, record, _ = h.run()
            return checks['window']['status'], (record['window'] or {}).get('state')

        def submit_case(delta):
            h = Harness()
            real_submit, bound = h.submit, h.context().submit_seconds
            def submit(pair):
                answer = real_submit(pair)
                h.world.t += bound + delta
                return answer
            h.submit = submit
            checks, record, _ = h.run()
            return checks['window']['status'], (record['window'] or {}).get('state')

        def readback_case(delta):
            h = Harness()
            real_get, bound = h.world.get, h.context().fund_seconds
            def get(port, path):
                if port == 10000 and path.startswith('/block/by-nonce/%d' % h.world.funding_block) and \
                        h.world.phase == 'idle' and h.world.t == 0:
                    h.world.t = bound + delta
                return real_get(port, path)
            h.world.get = get
            checks, record, _ = h.run()
            return checks['funding']['status'], record['funding_settlement'].get('reason')

        def unhashed_case(delta):
            h = self.unhashed()
            real_get, window, first = h.world.get, h.context().window_seconds, []
            def get(port, path):
                if path.startswith('/address/%s' % SENDER) and h.world.phase != 'idle' and not first:
                    first.append(h.world.t)
                    h.world.t = first[0] + window + delta
                return real_get(port, path)
            h.world.get = get
            checks, record, _ = h.run()
            return checks['submission_disposition']['status'], record['submission_disposition'].get('reason')

        self.assertEqual(window_case(0), (cf.PASS, 'open'))
        self.assertEqual(window_case(0.1), (cf.FAIL, 'window-bound-exceeded'))
        self.assertEqual(submit_case(0), (cf.PASS, 'open'))
        self.assertEqual(submit_case(0.1), (cf.FAIL, 'submit-bound-exceeded'))
        self.assertEqual(readback_case(0), (cf.PASS, None))
        self.assertEqual(readback_case(0.1), (cf.FAIL, 'funding readback completed after the bound'))
        self.assertEqual(unhashed_case(0), (cf.PASS, None))
        self.assertEqual(unhashed_case(0.1), (cf.FAIL, 'source read completed after the window bound'))

    def test_f30_02_a_budget_stop_in_the_snapshot_propagates(self):
        h = Harness()
        def snapshot(*args):
            raise cf.BudgetExceeded('OP-05 cap reached')
        with mock.patch.object(cf, 'overlap_snapshot', snapshot):
            checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(checks['budget']['observed']['reason'], 'OP-05 cap reached')
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def unhashed(self, value=VALUE):
        """The settled case of test_ambiguous_submission_is_resolved_read_only: the reply is lost after the transfer
        reached the chain; the canonical read completes it."""
        h = Harness()
        real = h.select
        h.select = lambda: dict(real(), value=value)
        h.canonical_hook = h.world.complete
        def submit(pair):
            h.submits.append(pair)
            h.world.execute_source()
            h.world.sender = dict(h.world.sender, nonce=1)
            raise TimeoutError('reply lost')
        h.submit = submit
        return h

    def test_f30_02_an_unhashed_disposition_read_after_its_bound_is_never_settled(self):
        h = self.unhashed()
        real = h.world.get
        window = h.context().window_seconds
        def get(port, path):
            if path.startswith('/address/%s' % SENDER) and h.world.phase != 'idle':
                h.world.t += window + 1
            return real(port, path)
        h.world.get = get
        checks, record, _ = h.run()
        self.assertStatus(checks, 'submission_disposition', cf.FAIL)
        self.assertEqual(record['submission_disposition']['reason'], 'source read completed after the window bound')
        self.assertIn('read only after the bound', record['submission_disposition']['disposition'])

    def test_f30_03_a_submitted_value_other_than_the_plan_is_refused(self):
        for planned in (VALUE + 1, VALUE - 1):
            with self.subTest(planned=planned):
                h = Harness()
                real = h.select
                h.select = lambda real=real, planned=planned: dict(real(), value=planned)
                checks, record, submitter = h.run()
                self.assertStatus(checks, 'single_submission', cf.FAIL)
                self.assertEqual((record['pair']['value'], record['submission']['value']), (planned, VALUE))
                self.assertNotIn('window', checks)
                self.assertEqual(submitter.calls, 1)
                self.assertStatus(checks, 'submission_disposition', cf.FAIL)   # the row of 7 is not the plan's
                self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
        self.assertFalse(cf.valid_submission(dict(Harness().submit(Harness().select()), value=VALUE),
                                             dict(Harness().select(), value=str(VALUE))))
        self.assertFalse(cf.valid_submission(dict(Harness().submit(Harness().select()), value=1),
                                             dict(Harness().select(), value=True)))
        self.assertFalse(cf.valid_submission(dict(Harness().submit(Harness().select()), value=7),
                                             dict(Harness().select(), value=7.0)))

    def test_f30_03_the_plan_value_must_be_positive_and_below_the_funding(self):
        for value in (0, -1, FUND, FUND + 1, str(VALUE), float(VALUE), True, None):
            with self.subTest(value=value):
                h = Harness()
                real = h.select
                h.select = lambda real=real, value=value: dict(real(), value=value)
                checks, record, _ = h.run()
                self.assertStatus(checks, 'pair_eligibility', cf.FAIL)
                self.assertNothingSubmitted(h, record)

    def test_f30_03_reconciliation_is_bound_to_the_plan_value(self):
        sub = {'hash': H, 'sender': SENDER, 'receiver': RECEIVER, 'value': VALUE, 'sourceShard': 0,
               'destinationShard': 1, 'nonce': 0, 'gasLimit': GAS_LIMIT, 'gasPrice': GAS_PRICE}
        # A submission record of another value than the plan never reaches reconcile; called directly with one,
        # the settlement and balance checks refuse even when chain and submission agree with each other.
        h = Harness()
        checks, record, _ = h.run()
        self.assertEqual((checks['single_settlement']['status'], checks['balances']['status']), (cf.PASS, cf.PASS))
        pair = dict(record['pair'], value=VALUE + 1)
        out = []
        cf.reconcile(h.context(), dict(sub), pair, record['start'], record['window']['observed']['source'], False,
                     'observer1', 'validator4', record['restarts'], h.canonical, out, dict(record))
        got = {c['id']: c['status'] for c in out}
        self.assertEqual((got['single_settlement'], got['balances']), (cf.FAIL, cf.FAIL))

    def test_f30_03_an_unhashed_recovery_must_carry_the_plan_value(self):
        # No hash came back; the one sender row found carries another value than the plan: never settled.
        h = self.unhashed(VALUE + 1)
        checks, record, _ = h.run()
        self.assertStatus(checks, 'submission_disposition', cf.FAIL)
        self.assertNotIn('recovered_hash', record['submission_disposition'])
        self.assertIn('0 matching the pair', record['submission_disposition']['disposition'])
        # The same unhashed case with the plan's value recovers and settles.
        checks, record, _ = self.unhashed().run()
        self.assertStatus(checks, 'submission_disposition', cf.PASS)
        self.assertEqual(record['submission_disposition'].get('recovered_hash'), H)

    def test_f30_03_an_unhashed_destination_row_must_carry_the_plan_value(self):
        # The recovered source row is the plan's, but the destination row of that hash carries another value.
        h = self.unhashed()
        h.world.block_edit = (None, 32, lambda b: b['miniBlocks'][0]['transactions'][0].update(value=str(VALUE + 1)))
        checks, record, _ = h.run()
        self.assertEqual(record['submission_disposition'].get('recovered_hash'), H)
        self.assertEqual(len(record['submission_disposition']['destination_rows']), 1)
        self.assertStatus(checks, 'submission_disposition', cf.FAIL)


class OverlapTests(Base):
    def test_destination_executed_during_the_observer_restart_fails_the_overlap(self):
        h = Harness()
        h.on_moment = lambda role, moment: role == 'observer1' and moment == 'at_restart' and h.world.complete()
        checks, record, _ = h.run()
        self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
        moments = checks['maintenance_overlap']['observed']['moments']
        self.assertIn('reached the execution block', moments['observer1.at_restart'])
        self.assertStatus(checks, 'single_settlement', cf.PASS)
        self.assertEqual(h.stops, 1)

    def test_destination_executed_before_the_validator_restart_fails_the_overlap(self):
        h = Harness()
        def moment(role, when):
            if role == 'validator4' and when == 'at_restart' and h.world.phase == 'source-executed':
                h.world.complete()
        h.on_moment = moment
        ctx = h.context()
        # Complete just before the validator's own at_restart snapshot, after the observer's restart.
        real = cf.Fault.fault
        def fault(self):
            real(self)
            h.world.complete()
        with mock.patch.object(cf.Fault, 'fault', fault):
            checks, _, _ = h.run(ctx)
        self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
        moments = checks['maintenance_overlap']['observed']['moments']
        self.assertEqual(moments['observer1.at_restart'], 'held')
        self.assertIn('reached the execution block', moments['validator4.at_restart'])

    def test_overlap_requires_the_executed_source_block_and_a_stopped_role(self):
        source = {'shard': 0, 'nonce': 21, 'round': 121, 'hash': hx('h0-21')}
        destination = {'shard': 1, 'nonce': 32, 'round': 132, 'hash': hx('h1-32')}
        def snapshot(source_round=121, head=31, head_round=131, role_live=False, executed=True):
            node = {'nonce': head, 'final': head - 1, 'head': {'shard': 1, 'nonce': head, 'round': head_round,
                                                              'hash': hx('x'), 'stateRootHash': hx('y')}}
            held = {'shard': 0, 'nonce': 21, 'round': source_round, 'hash': hx('h0-21'), 'stateRootHash': hx('r')}
            return {'source': {'observer0': {'executed': held if executed else None}},
                    'destination': {'validator5': node, 'observer1': node if role_live else None}}
        down = {'observer1', 'validator4'}
        self.assertEqual(cf.overlap_holds(snapshot(), source, destination, 'observer1', down), (True, 'held'))
        for name, snap, role in (('other source round', snapshot(source_round=122), 'observer1'),
                                 ('source block not held', snapshot(executed=False), 'observer1'),
                                 ('head at execution nonce', snapshot(head=32), 'observer1'),
                                 ('head at execution round', snapshot(head_round=132), 'observer1'),
                                 ('role still serving', snapshot(role_live=True), 'observer1'),
                                 ('role absent from the snapshot', snapshot(), 'validator4')):
            with self.subTest(name):
                self.assertFalse(cf.overlap_holds(snap, source, destination, role, down)[0])
        for bad in (None, {}, {'source': {}, 'destination': None}, {'error': 'x'}):
            self.assertEqual(cf.overlap_holds(bad, source, destination, 'observer1', down), (False, 'no snapshot'))
        empty = snapshot()
        empty['destination'] = {'observer1': None}
        self.assertEqual(cf.overlap_holds(empty, source, destination, 'observer1', down),
                         (False, 'no live destination node'))
        unreadable = snapshot()
        unreadable['destination']['validator5'] = dict(unreadable['destination']['validator5'], head=None)
        self.assertFalse(cf.overlap_holds(unreadable, source, destination, 'observer1', down)[0])

    def test_f32_a_destination_node_without_a_readable_status_is_never_taken_as_stopped(self):
        # node_head is None for a node serving no readable status of the shard (stopped, or its read failed). Only
        # the roles positively stopped at the moment may be None; any other such node fails the overlap, whatever
        # its head would have been (here it would have been past the execution block).
        source = {'shard': 0, 'nonce': 21, 'round': 121, 'hash': hx('h0-21')}
        destination = {'shard': 1, 'nonce': 32, 'round': 132, 'hash': hx('h1-32')}
        node = {'nonce': 31, 'final': 30, 'head': {'shard': 1, 'nonce': 31, 'round': 131, 'hash': hx('x'),
                                                   'stateRootHash': hx('y')}}
        held = {'shard': 0, 'nonce': 21, 'round': 121, 'hash': hx('h0-21'), 'stateRootHash': hx('r')}
        def snap(**destination_nodes):
            return {'source': {'observer0': {'executed': held}}, 'destination': destination_nodes}
        # The observer's moment: the observer and the enclosing validator are both positively stopped.
        self.assertEqual(cf.overlap_holds(snap(observer1=None, validator4=None, validator5=node), source, destination,
                                          'observer1', {'observer1', 'validator4'}), (True, 'held'))
        # The validator's moment: the observer's replacement must serve; an unreadable one fails.
        self.assertEqual(cf.overlap_holds(snap(observer1=node, validator4=None, validator5=node), source, destination,
                                          'validator4', {'validator4'}), (True, 'held'))
        for role, down, nodes in (('validator4', {'validator4'},
                                   dict(observer1=None, validator4=None, validator5=node)),
                                  ('observer1', {'observer1', 'validator4'},
                                   dict(observer1=None, validator4=None, validator5=None, validator6=node)),
                                  ('observer1', {'observer1'}, dict(observer1=None, validator4=None, validator5=node))):
            with self.subTest(role=role, nodes=sorted(k for k, v in nodes.items() if v is None)):
                ok, reason = cf.overlap_holds(snap(**nodes), source, destination, role, down)
                self.assertFalse(ok)
                self.assertTrue(reason.startswith('a destination node outside the stopped roles served no readable '
                                                  'status'), reason)

    def test_overlap_requires_exactly_the_two_destination_roles_restarted(self):
        h = Harness()
        real = cf.reconcile
        def reconcile(ctx, sub, pair, start, source, opened, observer_id, validator_id, restarted, *rest):
            extra = [dict(e, role='validator5') for e in restarted if e['role'] == validator_id]
            return real(ctx, sub, pair, start, source, opened, observer_id, validator_id, restarted + extra, *rest)
        with mock.patch.object(cf, 'reconcile', reconcile):
            checks, _, _ = h.run()
        self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
        observed = checks['maintenance_overlap']['observed']
        self.assertEqual(observed['moments'], {'observer1.at_restart': 'held', 'validator4.at_restart': 'held'})
        self.assertEqual(observed['restarted'], ['observer1', 'validator4', 'validator5'])

    def test_observer_restart_failing_inside_the_window_still_restarts_the_validator(self):
        # Only a role-local refusal or failure of the observer is its own failed check; an unexpected error is not
        # (test_f32_02_*: it propagates and the validator stays down).
        for error in (cf.RestartRefused('observer refused'), cf.RestartFailed('observer did not serve in time')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                h.refuse['observer1'] = error
                checks, record, _ = h.run()
                self.assertStatus(checks, 'observer1.persisted_store_validated', cf.FAIL)
                self.assertStatus(checks, 'validator4.persisted_store_validated', cf.PASS)
                self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
                self.assertEqual(checks['maintenance_overlap']['observed']['moments']['observer1.at_restart'],
                                 'role not restarted')
                self.assertEqual(h.events[-1], ('start', 'validator4'))
                self.assertEqual(h.stops, 1)

    def test_a_fault_read_error_is_recorded_and_the_validator_is_started(self):
        for error in (ValueError('loopback read operands differ'), cf.Malformed('block fields incomplete'),
                      KeyError('port'), TypeError('not an object'), OSError('reset')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                def window_state(*args):
                    raise error
                with mock.patch.object(cf, 'window_state', window_state):
                    checks, record, _ = h.run()
                self.assertStatus(checks, 'window', cf.FAIL)
                self.assertIn(type(error).__name__, checks['window']['observed']['reason'])
                self.assertEqual(len(record['fault_errors']), 1)
                self.assertEqual(h.events[-1], ('start', 'validator4'))
                self.assertStatus(checks, 'single_submission', cf.PASS)
                self.assertIn('transfer_disposition', checks)
                self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_an_unexpected_fault_error_is_not_swallowed_and_fails_the_validator_restart(self):
        # Only the read errors and a refused resend are recorded; anything else propagates out of the at_restart
        # observation, so restart_checked fails the validator's restart: never a pass.
        h = Harness()
        def window_state(*args):
            raise RuntimeError('unexpected error')
        with mock.patch.object(cf, 'window_state', window_state):
            checks, record, _ = h.run()
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertIn('unexpected error', checks['validator4.persisted_store_validated']['observed']['reason'])
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertEqual(record['fault_errors'], [])
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_an_unexpected_snapshot_error_is_not_swallowed(self):
        h = Harness()
        def snapshot(*args):
            raise RuntimeError('unexpected snapshot error')
        with mock.patch.object(cf, 'overlap_snapshot', snapshot):
            checks, record, _ = h.run()
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_a_validator_start_failure_after_the_submission_still_reconciles(self):
        h = Harness()
        real = h.restart_role
        def restart(role_id, observe=None):
            evidence = real(role_id, observe)
            if role_id == 'validator4':
                raise RestartFailed('persisted start-up refused by the node (exit 1): validator4')
            return evidence
        h.restart_role = restart
        checks, record, _ = h.run()
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
        self.assertIn('canonical_completion', checks)
        self.assertStatus(checks, 'single_submission', cf.PASS)


class ScopeTests(Base):
    def test_the_observer_restart_runs_in_its_own_timing_scope(self):
        import contextlib
        h = Harness()
        ctx = h.context()
        scopes = []
        real = h.restart_role
        def restart(role_id, observe=None):
            scopes.append((role_id, len(entered)))
            return real(role_id, observe)
        entered = []
        @contextlib.contextmanager
        def scope():
            entered.append('in')
            yield
            entered.append('out')
        ctx.timing_scope = scope
        ctx.restart_role = restart
        checks, _, _ = h.run(ctx)
        self.assertEqual(rp.overall(list(checks.values())), cf.PASS)
        self.assertEqual(scopes, [('validator4', 0), ('observer1', 1)])
        self.assertEqual(entered, ['in', 'out'])

    def test_a_budget_stop_inside_the_fault_is_not_swallowed(self):
        h = Harness()
        def submit(pair):
            h.submits.append(pair)
            raise cf.BudgetExceeded('OP-05 cap reached')
        h.submit = submit
        checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(checks['budget']['condition'], 'the composed fault ends within the cap')
        self.assertEqual(h.stops, 1)

    def test_run_composed_bounds_each_runner_call_by_the_remaining_cap(self):
        h = Harness()
        ctx = h.context()
        seen = {}
        class Runner:
            def __init__(self, assembly, emit, seconds):
                seen['seconds'] = seconds
            def select(self):
                return h.select()
            submit = canonical = fund = close = None
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(cf, 'PersistedStartup') as persisted, \
                mock.patch.object(cf, 'session', return_value=(ctx, {})), \
                mock.patch.object(cf, 'reserved_addresses', return_value=([], [])), \
                mock.patch.object(cf, 'OrdinaryRunner', Runner), \
                mock.patch.object(cf, 'composed', return_value=([], {})), mock.patch('builtins.print'):
            persisted.return_value.evidence.return_value = {}
            evidence = Path(tmp) / 'composed'
            evidence.mkdir()
            cf.run_composed(Path(tmp), {'operator_env': {'NATIVE_DRWA_STARTUP_RECORD': 'x'}}, evidence,
                            lambda row: None, {})
        remaining = ctx.budget.remaining()
        self.assertEqual(seen['seconds']('submit'), 20)
        self.assertEqual(seen['seconds']('fund'), 40)
        self.assertEqual(seen['seconds']('canonical'), 120)
        h.world.t = remaining - 30 + h.world.t
        self.assertEqual(seen['seconds']('canonical'), 30)
        self.assertEqual(seen['seconds']('fund'), 30)
        self.assertEqual(seen['seconds']('submit'), 20)
        with self.assertRaises(KeyError):
            seen['seconds']('select')


class SubmissionTests(Base):
    def test_resend_attempt_is_refused_and_fails_before_the_validator_start(self):
        # A refused resend is no read error (F31-02): it propagates out of the fault and stops the procedure before
        # the destination validator's new start.
        h = Harness()
        h.on_moment = lambda role, moment: role == 'observer1' and moment == 'before_stop' and \
            h.submitter.submit(h.select())
        checks, record, submitter = h.run()
        self.assertStatus(checks, 'single_submission', cf.FAIL)
        self.assertEqual((len(h.submits), submitter.calls), (1, 2))   # the second call never reached the runner
        self.assertEqual(record['fault_errors'], [])
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)

    def test_the_final_count_fails_a_second_submission_that_was_not_refused(self):
        # Defence in depth behind SingleSubmission: the closing count alone fails the attempt when the runner was
        # called twice, even if no ResendRefused reached the procedure.
        h = Harness()
        def second_call(role, moment):
            if role == 'observer1' and moment == 'before_stop':
                h.submitter.calls += 1
        h.on_moment = second_call
        checks, _, submitter = h.run()
        self.assertEqual(submitter.calls, 2)
        self.assertStatus(checks, 'single_submission', cf.FAIL)
        self.assertEqual(checks['single_submission']['observed'], {'calls': 2})

    def test_single_submission_guard(self):
        s = cf.SingleSubmission(lambda: None, lambda pair: 'sent')
        self.assertEqual(s.submit({}), 'sent')
        with self.assertRaises(cf.ResendRefused):
            s.submit({})
        self.assertEqual(s.calls, 2)

    def test_valid_submission_requires_every_coordinate(self):
        pair = Harness().select()
        good = {'hash': H.upper(), 'nonce': 5, 'value': 7, 'gasLimit': 1, 'gasPrice': 1, **pair}
        self.assertTrue(cf.valid_submission(good, pair))
        for name, edit in (('short hash', {'hash': 'ab'}), ('other sender', {'sender': RECEIVER}),
                           ('other receiver', {'receiver': SENDER}), ('other source', {'sourceShard': 2}),
                           ('other destination', {'destinationShard': 2}), ('same shard', {'sourceShard': 1,
                                                                                            'destinationShard': 1}),
                           ('negative nonce', {'nonce': -1}), ('string value', {'value': '7'}),
                           ('bool gas', {'gasLimit': True})):
            with self.subTest(name):
                bad = dict(good, **edit)
                self.assertFalse(cf.valid_submission(bad, dict(pair, **{k: v for k, v in edit.items()
                                                                       if k == 'sourceShard' and 'destinationShard'
                                                                       in edit})))
        self.assertFalse(cf.valid_submission({'error': 'x'}, pair))
        self.assertFalse(cf.valid_submission(None, pair))

    def test_ambiguous_submission_is_resolved_read_only(self):
        for case in ('settled', 'source only', 'not consumed'):
            with self.subTest(case):
                h = Harness()
                if case == 'not consumed':
                    h.world.source_never = True
                if case == 'source only':
                    h.hold_destination = True
                if case == 'settled':
                    h.canonical_hook = h.world.complete
                def submit(pair):
                    h.submits.append(pair)
                    if case != 'not consumed':            # the transaction reached the chain; the reply was lost
                        h.world.execute_source()
                        h.world.sender = dict(h.world.sender, nonce=1)
                    return {'error': 'no submission row (timeout)'}     # as OrdinaryRunner.submit returns it
                h.submit = submit
                checks, record, submitter = h.run()
                self.assertStatus(checks, 'single_submission', cf.FAIL)
                disposition = record['submission_disposition']['disposition']
                self.assertEqual(record['transfer_disposition']['disposition'], disposition)
                self.assertStatus(checks, 'submission_disposition', cf.PASS if case == 'settled' else cf.FAIL)
                self.assertTrue(disposition.startswith({
                    'settled': 'settled: the original transfer recovered as hash ' + H,
                    'source only': 'continuing: accepted at source under hash ' + H,
                    'not consumed': 'continuing: not consumed at source final nonce 20'}[case]), disposition)
                # The validator was started again; the observer was not restarted; never a second submission.
                self.assertEqual((submitter.calls, len(h.submits), h.restarts), (1, 1, ['validator4']))
                self.assertEqual(h.events[-1], ('start', 'validator4'))

    def test_unhashed_disposition_counts_nonce_movement(self):
        h = Harness()
        h.world.source_never = True
        def nonce_only(pair):
            h.submits.append(pair)
            h.world.sender = dict(h.world.sender, nonce=1)
            raise TimeoutError('reply lost')
        h.submit = nonce_only
        checks, record, _ = h.run()
        self.assertEqual(record['submission_disposition']['disposition'],
                         'continuing: 0 sender row(s), 0 matching the pair, sender nonce advanced by 1; no single '
                         'original transfer; never resent')

    def test_unhashed_disposition_error_is_recorded(self):
        h = Harness()
        def submit(pair):
            h.submits.append(pair)
            raise TimeoutError('reply lost')
        h.submit = submit
        with mock.patch.object(cf, 'unhashed_disposition', side_effect=RuntimeError('read layer')):
            checks, record, _ = h.run()
        self.assertIn('composed fault unhashed disposition', checks['procedure_error']['condition'])
        self.assertEqual(record['transfer_disposition']['disposition'],
                         'continuing: the read-only disposition did not complete; never resent')


class ReconciliationTests(Base):
    def test_duplicate_completion_is_fail(self):
        h = Harness()
        h.world.extra_destination_row = True
        checks, _, _ = h.run()
        self.assertStatus(checks, 'single_settlement', cf.FAIL)
        self.assertEqual(len(checks['single_settlement']['observed']['destination']), 2)
        self.assertStatus(checks, 'head_agreement', cf.FAIL)      # no destination execution block established

    def test_reward_or_other_credit_in_range_is_fail(self):
        h = Harness()
        h.world.reward_to_receiver = True
        checks, _, _ = h.run()
        self.assertStatus(checks, 'no_other_balance_change', cf.FAIL)
        self.assertEqual([r['type'] for r in checks['no_other_balance_change']['observed']['rows']], ['reward'])

    def test_second_sender_transaction_on_chain_is_fail(self):
        h = Harness()
        h.world.extra_sender_row = True
        checks, _, _ = h.run()
        self.assertStatus(checks, 'sender_nonce', cf.FAIL)

    def test_balance_and_canonical_failures(self):
        h = Harness()
        h.canonical_status = 'FAIL'
        real = h.world.complete
        h.world.complete = lambda: (real(), setattr(h.world, 'receiver', dict(h.world.receiver, balance=str(VALUE + 1))))
        checks, record, _ = h.run()
        self.assertStatus(checks, 'canonical_completion', cf.FAIL)
        self.assertStatus(checks, 'balances', cf.FAIL)
        self.assertStatus(checks, 'transfer_disposition', cf.FAIL)
        self.assertTrue(record['transfer_disposition']['disposition'].startswith('continuing'))

    def test_canonical_result_of_another_hash_is_fail(self):
        h = Harness()
        real = h.canonical
        h.canonical = lambda sub: dict(real(sub), hash='cd' * 32)
        checks, record, _ = h.run()
        self.assertStatus(checks, 'canonical_completion', cf.FAIL)
        self.assertStatus(checks, 'single_settlement', cf.PASS)
        self.assertStatus(checks, 'transfer_disposition', cf.FAIL)

    def test_source_row_at_other_coordinates_than_the_open_window_fails_settlement(self):
        h = Harness()
        # The source block of nonce 21 read during reconciliation is not the block the window opened on.
        h.world.block_edit = (10000, 21, lambda b: h.world.phase == 'completed' and b.update(hash=hx('reorg0-21')))
        checks, record, _ = h.run()
        self.assertEqual(record['window']['state'], 'open')
        self.assertStatus(checks, 'single_settlement', cf.FAIL)
        self.assertEqual(checks['single_settlement']['observed']['source'][0]['blockHash'], hx('reorg0-21'))
        self.assertEqual(len(checks['single_settlement']['observed']['destination']), 1)

    def test_canonical_exception_is_recorded_and_reconciliation_continues(self):
        for error in (subprocess.TimeoutExpired(['runner', 'reconcile'], 120), OSError('runner unavailable')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                def canonical(sub):
                    h.canonicals.append(sub['hash'])
                    raise error
                h.canonical = canonical
                checks, record, _ = h.run()
                self.assertStatus(checks, 'canonical_completion', cf.FAIL)
                self.assertIn(type(error).__name__, checks['canonical_completion']['observed']['error'])
                self.assertStatus(checks, 'single_settlement', cf.PASS)
                self.assertStatus(checks, 'transfer_disposition', cf.FAIL)

    def test_head_mismatch_or_final_below_the_execution_block_is_fail(self):
        h = Harness()
        h.world.head_mismatch = True
        checks, _, _ = h.run()
        self.assertStatus(checks, 'head_agreement', cf.FAIL)
        # Agreement must be above the block before the destination execution block (32): one destination node
        # final at 31 after recovery is refused, though it agrees at 31 and every restarted role was final at 30.
        h = Harness()
        real = h.world.get
        def get(port, path):
            got = real(port, path)
            if port == 9505 and path == '/node/status' and got is not None and h.world.phase == 'completed':
                got = {'metrics': dict(got['metrics'], erd_highest_final_nonce=31)}
            return got
        h.world.get = get
        checks, _, _ = h.run()
        self.assertStatus(checks, 'head_agreement', cf.FAIL)
        self.assertEqual(checks['head_agreement']['observed']['above'], 31)
        self.assertStatus(checks, 'single_settlement', cf.PASS)

    def test_restarted_node_not_reloaded_from_storage_is_fail(self):
        h = Harness()
        h.log = plain_line('DEBUG', 'Load blocks does nothing as start from genesis')
        checks, _, _ = h.run()
        self.assertStatus(checks, 'validator4.reload_from_storage', cf.FAIL)
        self.assertStatus(checks, 'observer1.reload_from_storage', cf.FAIL)

    def test_malformed_scanned_block_or_settlement_row_fails_settlement(self):
        cases = {
            'duplicate destination row in one block': (None, 32, lambda b: b['miniBlocks'].append(b['miniBlocks'][0])),
            'destination row of another value': (10001, 32, lambda b: b['miniBlocks'][0]['transactions'][0].update(
                value='8')),
            'destination row of another sender': (10001, 32, lambda b: b['miniBlocks'][0]['transactions'][0].update(
                sender=RECEIVER)),
            'source block without state root': (10000, 22, lambda b: b.pop('stateRootHash')),
        }
        for name, (port, nonce, edit) in cases.items():
            with self.subTest(name):
                h = Harness()
                h.world.block_edit = (port, nonce, edit)
                checks, _, _ = h.run()
                self.assertStatus(checks, 'single_settlement', cf.FAIL)
                self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)

    def test_reconciliation_error_is_recorded_with_a_continuing_disposition(self):
        h = Harness()
        with mock.patch.object(cf, 'reconcile', side_effect=TypeError('read layer')):
            checks, record, _ = h.run()
        self.assertIn('composed fault reconciliation', checks['procedure_error']['condition'])
        self.assertStatus(checks, 'transfer_disposition', cf.FAIL)
        self.assertEqual(h.stops, 1)

    def test_settlement_row_holds_every_coordinate(self):
        sub = {'hash': H, 'sender': SENDER, 'receiver': RECEIVER, 'value': 7, 'sourceShard': 0, 'destinationShard': 1}
        row = {'hash': H, 'shard': 0, 'sender': SENDER, 'receiver': RECEIVER, 'value': '7', 'miniblockSource': 0,
               'miniblockDestination': 1, 'blockNonce': 21, 'blockRound': 121, 'blockHash': hx('h0-21')}
        at = {'shard': 0, 'nonce': 21, 'round': 121, 'hash': hx('h0-21')}
        self.assertTrue(cf.settlement_row_holds(row, sub, 0, at))
        for key, value in (('hash', 'cd' * 32), ('shard', 1), ('sender', RECEIVER), ('receiver', SENDER),
                           ('value', '8'), ('miniblockSource', 1), ('miniblockDestination', 0), ('blockNonce', 22),
                           ('blockRound', 122), ('blockHash', hx('x'))):
            with self.subTest(key):
                self.assertFalse(cf.settlement_row_holds(dict(row, **{key: value}), sub, 0, at))


class BudgetAndShutdownTests(Base):
    def test_overrun_after_the_submission_is_a_budget_failure_with_a_continuing_disposition(self):
        h = Harness()
        def overrun(sub):
            raise cf.BudgetExceeded('OP-05 cap reached')
        h.canonical = overrun
        checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(checks['budget']['condition'], 'the composed fault ends within the cap')
        # F33-01: the recorded original hash continues, precisely; the cap left no time to reconcile it.
        self.assertEqual(record['transfer_disposition']['hash'], H)
        self.assertEqual(record['transfer_disposition']['disposition'],
                         'continuing: the original hash %s is recorded; its read-only reconciliation did not '
                         'complete before the procedure ended; never resent' % H)
        self.assertEqual(record['transfer_disposition']['ended_by'], ['OP-05 cap reached'])
        self.assertEqual(h.stops, 1)

    def test_overrun_is_ended_by_the_real_time_alarm(self):
        import time
        h = Harness()
        h.budget = rp.Budget(time.time() - 523.5, 600, 60, time.time, reserve=16)   # 0.5 s left
        h.role_bound = 0
        ctx = h.context()
        ctx.submit_seconds = ctx.window_seconds = ctx.canonical_seconds = ctx.agreement_seconds = 0
        def slow(sub):
            time.sleep(3)
            return {'status': 'PASS', 'hash': sub['hash']}
        h.canonical = slow
        started = time.time()
        checks, record, _ = h.run(ctx)
        self.assertLess(time.time() - started, 2.5)
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(h.stops, 1)

    def test_replacements_are_stopped_on_success_and_failure(self):
        for shutdown, status in (((True, []), cf.PASS), ((False, [{'role': 'validator4'}]), cf.FAIL),
                                 (RuntimeError('process layer'), cf.FAIL)):
            with self.subTest(shutdown=str(shutdown)):
                h = Harness()
                h.shutdown = shutdown
                checks, _, _ = h.run()
                self.assertStatus(checks, 'replacement_shutdown', status)
                self.assertEqual(h.stops, 1)

    def test_unexpected_error_before_submission_is_recorded(self):
        h = Harness()
        def select():
            raise OSError('runner unavailable')
        h.select = select
        checks, record, _ = h.run()
        self.assertStatus(checks, 'procedure_error', cf.FAIL)
        self.assertNothingSubmitted(h, record)


class BoundsAndAccountsTests(Base):
    def test_composed_bounds_come_only_from_the_sealed_manifest(self):
        good = {'submit_seconds': 20, 'window_seconds': 20, 'canonical_seconds': 120, 'fund_seconds': 40}
        self.assertEqual(cf.composed_bounds({'sp2_13_composed_bounds': dict(good)}), good)
        no_fund = {k: v for k, v in good.items() if k != 'fund_seconds'}
        for name, bounds in (('absent', None), ('missing', {'submit_seconds': 20, 'window_seconds': 20}),
                             ('no fund bound', no_fund), ('fund zero', dict(good, fund_seconds=0)),
                             ('extra', dict(good, poll_seconds=1)), ('zero', dict(good, window_seconds=0)),
                             ('over 600', dict(good, canonical_seconds=601)), ('float', dict(good, submit_seconds=2.0)),
                             ('bool', dict(good, window_seconds=True)), ('list', [1, 2, 3])):
            with self.subTest(name), self.assertRaisesRegex(cf.RestartRefused, 'composed-fault bounds'):
                cf.composed_bounds({} if bounds is None else {'sp2_13_composed_bounds': bounds})

    def test_reserved_addresses_from_package_files(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'node/config'
            config.mkdir(parents=True)
            a, b, c, d, e, g = ('erd1' + x * 58 for x in 'acdegh')
            none = {'address': '', 'value': '0'}
            genesis = [{'address': a, 'balance': '5', 'stakingvalue': '2500', 'delegation': none},
                       {'address': b, 'balance': '5', 'stakingvalue': '0', 'delegation': {'address': c, 'value': '1'}},
                       {'address': d, 'balance': '5', 'stakingvalue': '0', 'delegation': none}]
            (config / 'genesis.json').write_text(json.dumps(genesis))
            (config / 'nodesSetup.json').write_text(json.dumps({'initialNodes': [{'address': e, 'pubkey': '00'}]}))
            (config / 'economics.toml').write_text('ProtocolSustainabilityAddress = "%s"\n' % g)
            (config / 'systemSmartContractsConfig.toml').write_text('')
            (config / 'genesisSmartContracts.json').write_text('[]')
            self.assertEqual(cf.reserved_addresses(directory), ([a, b, d], sorted([a, b, c, d, e, g])))
            for name, text in (('not json', '{'), ('empty', '[]'), ('no address', json.dumps([{'balance': '5'}])),
                               ('not erd1', json.dumps([{'address': 'x'}])), ('object', json.dumps({'a': 1}))):
                with self.subTest(name), self.assertRaises(cf.RestartRefused):
                    (config / 'genesis.json').write_text(text)
                    cf.reserved_addresses(directory)
            (config / 'genesis.json').write_text(json.dumps(genesis))
            (config / 'economics.toml').unlink()
            with self.assertRaisesRegex(cf.RestartRefused, 'unreadable'):
                cf.reserved_addresses(directory)

    def test_block_rows_validate_coordinates_and_refuse_duplicates(self):
        world = World()
        world.execute_source()
        world.complete()
        block = world.block(10001, 32)
        rows = cf.block_rows(block, 1, 32, H)
        self.assertEqual([(r['shard'], r['blockNonce'], r['blockRound'], r['blockHash']) for r in rows],
                         [(1, 32, 132, hx('h1-32'))])
        def changed(edit):
            b = json.loads(json.dumps(block))
            edit(b)
            return b
        cases = {
            'duplicate row': lambda b: b['miniBlocks'].append(b['miniBlocks'][0]),
            'missing round': lambda b: b.pop('round'),
            'wrong shard': lambda b: b.update(shard=0),
            'miniblocks not a list': lambda b: b.update(miniBlocks={}),
            'miniblock without hash': lambda b: b['miniBlocks'][0].pop('hash'),
            'miniblock without type': lambda b: b['miniBlocks'][0].pop('type'),
            'miniblock without shard': lambda b: b['miniBlocks'][0].pop('destinationShard'),
            'transactions not a list': lambda b: b['miniBlocks'][0].update(transactions={}),
            'transaction not an object': lambda b: b['miniBlocks'][0]['transactions'].append('x'),
            'row without value': lambda b: b['miniBlocks'][0]['transactions'][0].pop('value'),
            'row without type': lambda b: b['miniBlocks'][0]['transactions'][0].pop('type'),
            'row without receiver': lambda b: b['miniBlocks'][0]['transactions'][0].pop('receiver'),
            'own row without sender': lambda b: b['miniBlocks'][0]['transactions'][0].pop('sender'),
            'non-decimal value': lambda b: b['miniBlocks'][0]['transactions'][0].update(value='0x7'),
        }
        for name, edit in cases.items():
            with self.subTest(name), self.assertRaises(cf.Malformed):
                cf.block_rows(changed(edit), 1, 32, H)
        rows, info = cf.scan(cf.Chain(world.get), 10001, 1, 1, 1 + cf.SCAN_LIMIT, H, ())
        self.assertIsNone(rows)
        self.assertIn('range exceeds', info['reason'])


# A synthetic runner session with the ordinary-composed.mjs session protocol: the plan, then stdin commands. MODE
# selects a misbehaviour. It holds no key and sends nothing.
FAKE_SESSION = r"""
import json, sys, time
mode = sys.argv[2] if len(sys.argv) > 2 else 'normal'
SENDER, RECEIVER, FUNDER = 'erd1' + 's' * 58, 'erd1' + 'r' * 58, 'erd1' + 'f' * 58
def emit(row):
    print(json.dumps(row), flush=True)
if mode == 'silent':
    time.sleep(30)
if mode == 'bad-plan':
    emit({'kind': 'composed-plan', 'funder': FUNDER, 'sender': 'x', 'receiver': RECEIVER, 'sourceShard': 0,
          'destinationShard': 1, 'fundValue': '1000', 'value': '7'})
else:
    print('a plain line', flush=True)
    emit({'kind': 'composed-plan', 'funder': FUNDER, 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0,
          'destinationShard': 1, 'fundValue': '1000', 'value': '7'})
state = {'funded': False, 'submitted': False}
for line in sys.stdin:
    words = line.split()
    if words == ['fund']:
        state['funded'] = True
        if mode == 'fund-slow':
            time.sleep(0.9)
        emit({'kind': 'composed-funding-submitted', 'hash': 'f' * 64, 'nonce': '3', 'value': '1000', 'gasLimit': '50000',
              'gasPrice': '1000000000', 'funder': FUNDER, 'sender': SENDER, 'shard': 0})
        if mode == 'fund-fail':
            emit({'kind': 'ordinary-step', 'status': 'FAIL', 'hash': 'f' * 64, 'reason': 'not terminal'})
            sys.exit(1)
        if mode == 'fund-hang':
            time.sleep(30)
        if mode == 'fund-slow':
            time.sleep(0.9)
        emit({'kind': 'composed-funded', 'hash': ('e' if mode == 'fund-other' else 'f') * 64, 'status': 'PASS',
              'blockHash': 'b' * 64})
    elif words[:1] == ['submit']:
        state['submitted'] = True
        emit({'kind': 'ordinary-submitted', 'hash': 'a' * 64, 'nonce': '0', 'value': '7', 'gasLimit': '50000',
              'gasPrice': '1000000000', 'sender': words[1], 'receiver': words[2], 'sourceShard': 0,
              'destinationShard': 1})
        break
emit(dict({'kind': 'composed-closed'}, **state))
if mode == 'linger':
    time.sleep(30)
"""


class RunnerTests(Base):
    def runner(self, tmp, mode='normal', seconds=None, made=None):
        assembly = Path(tmp)
        entry = assembly / 'ordinary-runner-source/packages/multiversx-execution-driver/ordinary-composed.mjs'
        entry.parent.mkdir(parents=True, exist_ok=True)
        entry.write_text(FAKE_SESSION)
        (assembly / 'ordinary-runner-node.txt').write_text(sys.executable + '\n')
        rows = []

        def session(command, env, cwd, emit):
            made.append(command) if made is not None else None
            return cf.RunnerSession(command + [mode], env, cwd, emit)
        runner = cf.OrdinaryRunner(assembly, emit=rows.append, seconds=seconds or (lambda kind: 5), session=session)
        return runner, rows

    def test_one_session_plans_funds_and_submits_and_carries_no_key_on_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            made = []
            runner, rows = self.runner(tmp, made=made)
            plan = runner.select()
            self.assertEqual(plan, {'funder': FUNDER, 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0,
                                    'destinationShard': 1, 'fundValue': 1000, 'value': 7})
            self.assertEqual(made, [[sys.executable, runner.entry, 'session']])
            self.assertEqual(runner.fund(plan), {'hash': 'f' * 64, 'funder': FUNDER, 'sender': SENDER, 'shard': 0,
                                                 'nonce': 3, 'value': 1000, 'gasLimit': 50000,
                                                 'gasPrice': 1000000000})
            self.assertEqual(runner.submit(plan), {'hash': 'a' * 64, 'nonce': 0, 'value': 7, 'gasLimit': 50000,
                                                   'gasPrice': 1000000000, 'sender': SENDER, 'receiver': RECEIVER,
                                                   'sourceShard': 0, 'destinationShard': 1})
            self.assertEqual(runner.close(), 0)
            self.assertEqual(runner.close(), 0)
            kinds = [json.loads(r)['kind'] for r in rows]
            self.assertEqual(kinds, ['runner-output', 'composed-plan', 'composed-funding-submitted', 'composed-funded',
                                     'ordinary-submitted', 'composed-closed'])
            with self.assertRaisesRegex(cf.RestartRefused, 'already started'):
                runner.select()

    def test_closed_input_ends_the_session_with_nothing_funded_or_submitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner, _ = self.runner(tmp)
            runner.select()
            self.assertEqual(runner.close(), 0)
            self.assertEqual(runner.session.rows[-1], {'kind': 'composed-closed', 'funded': False, 'submitted': False})
            self.assertEqual(runner.fund({}), {'error': 'runner session unavailable'})
            self.assertEqual(runner.submit({'sender': SENDER, 'receiver': RECEIVER}),
                             {'error': 'runner session unavailable'})
            runner = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
            runner.session = None
            self.assertEqual(runner.fund({}), {'error': 'runner session unavailable'})
            self.assertIsNone(runner.close())

    def test_session_waits_are_bounded_and_a_lingering_process_is_killed(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(cf.RunnerSession, 'CLOSE_SECONDS', 0.5):
            runner, _ = self.runner(tmp, mode='silent', seconds=lambda kind: 0.5)
            with self.assertRaisesRegex(cf.RestartRefused, r'planned no pair \(timeout, exit killed'):
                runner.select()
            runner, _ = self.runner(tmp, mode='fund-hang', seconds=lambda kind: {'submit': 5, 'fund': 0.5}[kind])
            plan = runner.select()
            result = runner.fund(plan)
            self.assertEqual(result['hash'], 'f' * 64)
            self.assertIn('not observed to its process result (timeout)', result['error'])
            self.assertIn('killed', str(runner.close()))
            runner, _ = self.runner(tmp, mode='linger')
            runner.select()
            began = time_now()
            self.assertEqual(runner.close(), 'killed: -9')
            self.assertLess(time_now() - began, 5)
            self.assertEqual(runner.session.rows[-1], {'kind': 'composed-closed', 'funded': False, 'submitted': False})

    def test_the_funding_rows_share_one_fund_bound(self):
        # Each row alone arrives within the bound; together they exceed it: the second wait gets only what is left.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(cf.RunnerSession, 'CLOSE_SECONDS', 0.5):
            runner, _ = self.runner(tmp, mode='fund-slow', seconds=lambda kind: {'submit': 5, 'fund': 1.5}[kind])
            plan = runner.select()
            result = runner.fund(plan)
            self.assertEqual(result['hash'], 'f' * 64)
            self.assertIn('not observed to its process result (timeout)', result['error'])
            runner.close()

    def test_a_failed_or_unparsable_session_step_is_an_error_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner, _ = self.runner(tmp, mode='fund-fail')
            plan = runner.select()
            result = runner.fund(plan)
            self.assertIn('not observed to its process result (fail)', result['error'])
            self.assertEqual(result['hash'], 'f' * 64)
            self.assertEqual(runner.close(), 1)
            runner, _ = self.runner(tmp, mode='fund-other')
            result = runner.fund(runner.select())
            self.assertIn('not observed to its process result (row)', result['error'])
            runner.close()
            runner, _ = self.runner(tmp, mode='bad-plan')
            with self.assertRaisesRegex(cf.RestartRefused, 'malformed'):
                runner.select()
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            (assembly / 'ordinary-runner-node.txt').write_text('/nonexistent/node\n')
            runner = cf.OrdinaryRunner(assembly, emit=lambda line: None, seconds=lambda kind: 1)
            with self.assertRaisesRegex(cf.RestartRefused, 'unavailable: FileNotFoundError'):
                runner.select()
        session = cf.RunnerSession.__new__(cf.RunnerSession)
        session.queue, session.rows, session.emit, session.clock = cf.queue.Queue(), [], lambda line: None, time_now
        for line in ('{"kind": "composed-funding-submitted", "hash": "%s", "nonce": "x"}\n' % ('f' * 64), None):
            session.queue.put(line)
        runner = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
        runner.session, runner.seconds = session, lambda kind: 1
        session.send = lambda line: True
        self.assertIn('lacks integer coordinates', runner.fund({})['error'])
        self.assertIn('no funding submission row (exit)', runner.fund({})['error'])
        session.queue = cf.queue.Queue()
        for line in ('{"kind": "ordinary-submitted", "hash": "%s", "nonce": "x"}\n' % ('a' * 64), '[1]\n', None):
            session.queue.put(line)
        self.assertIn('lacks integer coordinates', runner.submit({'sender': SENDER, 'receiver': RECEIVER})['error'])
        self.assertIn('no submission row (exit)', runner.submit({'sender': SENDER, 'receiver': RECEIVER})['error'])

    def test_runner_rows_and_the_canonical_result(self):
        code = ('import json, time; print(json.dumps({"kind": "early"})); print("plain line", flush=True); '
                'time.sleep(30)')
        rows = []
        self.assertEqual(cf.runner_rows([sys.executable, '-c', code], {}, '/', rows.append, 1)[0], 'timeout')
        self.assertEqual([json.loads(r) for r in rows],
                         [{'kind': 'early'}, {'kind': 'runner-output', 'message': 'plain line'}])
        self.assertEqual(cf.runner_rows(['/nonexistent/runner'], {}, '/', rows.append, 1),
                         ('unavailable: FileNotFoundError', []))
        runner = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
        final = {'kind': 'ordinary-phase', 'phase': 'canonical-final', 'status': 'PASS', 'hash': H}
        sub = {'hash': H, 'nonce': 0, 'sender': SENDER, 'receiver': RECEIVER}
        for got, code_, status in (([final], 0, cf.PASS), ([final], 1, cf.FAIL), ([final, final], 0, cf.FAIL),
                                   ([dict(final, status='FAIL')], 0, cf.FAIL),
                                   ([dict(final, hash='cd' * 32)], 0, cf.FAIL), ([], 'timeout', cf.FAIL)):
            runner.run = lambda *args, got=got, code_=code_: (code_, got)
            runner.seconds = lambda kind: 9
            self.assertEqual(runner.canonical(sub)['status'], status)
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            (assembly / 'ordinary-runner-node.txt').write_text(sys.executable + '\n')
            seen = []
            runner = cf.OrdinaryRunner(assembly, emit=lambda line: None,
                                       seconds=lambda kind: {'submit': 7, 'canonical': 9}[kind])
            with mock.patch.object(cf, 'runner_rows', side_effect=lambda *a: seen.append((a[0][2:], a[4])) or (0, [])):
                runner.canonical(sub)
            self.assertEqual(seen, [(['reconcile', H, '0', SENDER, RECEIVER], 9)])
            self.assertEqual(runner.env['RWA_CHAIN_PROVIDER_URL'], 'http://127.0.0.1:7950')


class Pre10Attempt31Tests(Base):
    """Pre10 attempt-31 findings F31-01 (every bound checked after its observation is complete), F31-02 (errors caught
    only at read sites; any other error stops before the validator's new start) and F31-03 (runner amounts and
    coordinates taken only as the decimal strings the runner prints). The first eight tests are the reviewer's
    detached remaining-boundaries cases, now refusing; each has its at-bound sibling where a bound is involved."""

    # ---- remaining-boundaries.py cases ----

    def test_f31_02_a_non_read_timing_scope_error_stops_before_the_validator_start(self):
        import contextlib
        h = Harness()
        ctx = h.context()
        @contextlib.contextmanager
        def scope():
            yield
            raise TypeError('unexpected non-read timing scope error')
        ctx.timing_scope = scope
        checks, record, _ = h.run(ctx)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertIn('non-read timing scope error', checks['validator4.persisted_store_validated']['observed']['reason'])
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertEqual(record['fault_errors'], [])

    def test_f31_01_a_canonical_result_completed_after_its_bound_fails(self):
        for delta, status in ((121, cf.FAIL), (120.1, cf.FAIL), (120, cf.PASS)):
            with self.subTest(delta=delta):
                h = Harness()
                ctx = h.context()
                def late():
                    h.world.complete()
                    h.world.t += delta
                h.canonical_hook = late
                checks, record, _ = h.run(ctx)
                self.assertEqual(ctx.canonical_seconds, 120)
                self.assertStatus(checks, 'canonical_completion', status)
                self.assertEqual(rp.overall(list(checks.values())), status)
                if status == cf.FAIL:
                    self.assertEqual(checks['canonical_completion']['observed']['reason'],
                                     'canonical reconciliation completed after its sealed bound')

    def test_f31_01_a_plan_row_completed_after_its_bound_is_never_taken(self):
        for extra, want in ((0.01, (None, 'late')), (0.0, ('composed-plan', 'row'))):
            with self.subTest(extra=extra):
                t = [0.0]
                class Queue:
                    def get(self, timeout):
                        t[0] += timeout + extra
                        return json.dumps({'kind': 'composed-plan'}) + '\n'   # a line as the stdout reader yields it
                session = cf.RunnerSession.__new__(cf.RunnerSession)
                session.clock, session.queue, session.emit, session.rows = (lambda: t[0]), Queue(), \
                    (lambda line: None), []
                row, rows, reason = session.until(('composed-plan',), 20)
                self.assertEqual(((row or {}).get('kind'), reason), want)
                self.assertEqual(rows, [{'kind': 'composed-plan'}])      # a late row is recorded, never taken

    def test_f31_01_a_reload_read_completed_after_its_bound_fails(self):
        for delta, status in ((3, cf.FAIL), (2.1, cf.FAIL), (2, cf.PASS)):
            with self.subTest(delta=delta):
                h = Harness()
                ctx = h.context()
                real = h.restart_log
                def late_reload(evidence):
                    h.world.t += delta
                    return real(evidence)
                ctx.restart_log = late_reload
                checks, _, _ = h.run(ctx)
                self.assertEqual(ctx.reload_seconds, 2)
                for role in ('observer1', 'validator4'):
                    self.assertStatus(checks, role + '.reload_from_storage', status)
                self.assertEqual(rp.overall(list(checks.values())), status)
                if status == cf.FAIL:
                    self.assertIn('completed after the reload bound',
                                  checks['validator4.reload_from_storage']['observed']['new_log_error'])

    def test_f31_01_an_agreement_read_completed_after_its_bound_is_never_taken(self):
        for delta, agreed in ((7, False), (6.1, False), (6, True)):
            with self.subTest(delta=delta):
                h = Harness()
                ctx = h.context()
                h.world.complete()
                calls = [0]
                def late_agreement(port, path):
                    calls[0] += 1
                    if calls[0] == 1:
                        h.world.t += delta
                    return h.world.get(port, path)
                ok, observed = rp.shard_agreement(cf.Chain(late_agreement), 1, cf.shard_nodes(SHARDS, 1), 0, ctx.clock,
                                                  ctx.sleep, ctx.agreement_seconds, RECEIVER)
                self.assertEqual(ctx.agreement_seconds, 6)
                self.assertIs(ok, agreed, observed)
                if not agreed:
                    self.assertEqual((observed['reason'], observed['agreed_late']),
                                     ('agreement reads completed after the bound', True))

    def test_f31_02_a_non_read_evidence_output_error_stops_before_the_validator_start(self):
        h = Harness()
        ctx = h.context()
        def emit(line):
            if json.loads(line).get('kind') == 'composed-submitted':
                raise OSError('non-read evidence output unavailable')
        ctx.emit = emit
        checks, record, submitter = h.run(ctx)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertEqual(record['fault_errors'], [])
        self.assertEqual(submitter.calls, 1)

    def test_f31_02_a_budget_stop_in_a_reload_read_is_never_a_failed_read(self):
        h = Harness()
        ctx = h.context()
        read = h.restart_log
        calls = [0]
        def alarm_once(evidence):
            calls[0] += 1
            if calls[0] == 1:
                raise cf.BudgetExceeded('synthetic one-shot cap signal')
            return read(evidence)
        ctx.restart_log = alarm_once
        checks, _, _ = h.run(ctx)
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(checks['budget']['observed']['reason'], 'synthetic one-shot cap signal')
        self.assertEqual(calls[0], 1)
        # Likewise in the original record read.
        h = Harness()
        ctx = h.context()
        def alarm(evidence):
            raise cf.BudgetExceeded('synthetic cap signal in the original record read')
        ctx.original_log = alarm
        checks, _, _ = h.run(ctx)
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertEqual(checks['budget']['observed']['reason'], 'synthetic cap signal in the original record read')

    def test_f31_03_a_malformed_plan_amount_is_refused_never_converted(self):
        good = {'kind': 'composed-plan', 'funder': FUNDER, 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0,
                'destinationShard': 1, 'fundValue': str(FUND), 'value': '7'}
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'ordinary-runner-node.txt').write_text(sys.executable + '\n')
            def runner(row):
                class Rows:
                    def __init__(self, *args):
                        self.exit = None
                    def until(self, *args):
                        return row, [], 'row'
                    def close(self):
                        return 0
                return cf.OrdinaryRunner(tmp, lambda line: None, lambda kind: 20, session=Rows)
            self.assertEqual(runner(good).select(), {**{k: good[k] for k in ('funder', 'sender', 'receiver',
                                                                              'sourceShard', 'destinationShard')},
                                                     'fundValue': FUND, 'value': 7})
            for key in ('value', 'fundValue'):
                for bad in (7.9, 7.0, True, 7, '7.9', '07', '-7', '+7', ' 7', '', None, '1e3', '7\n'):
                    with self.subTest(key=key, bad=bad):
                        with self.assertRaisesRegex(cf.RestartRefused, 'not a decimal string'):
                            runner(dict(good, **{key: bad})).select()

    # ---- the same three patterns elsewhere in the kit ----

    def test_f31_03_runner_coordinates_are_decimal_strings_only(self):
        self.assertEqual([cf.decimal(v) for v in ('0', '7', '1000000000000000000')], [0, 7, 10 ** 18])
        for bad in (0, 7, 7.0, True, False, '07', '-1', '1.0', '', ' 1', '1 ', None, b'7', '٧'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cf.decimal(bad)
        funding = {'kind': 'composed-funding-submitted', 'hash': 'f' * 64, 'nonce': '3', 'value': '1000',
                   'gasLimit': '50000', 'gasPrice': '1000000000', 'funder': FUNDER, 'sender': SENDER, 'shard': 0}
        funded = {'kind': 'composed-funded', 'hash': 'f' * 64, 'status': 'PASS'}
        submitted = {'kind': 'ordinary-submitted', 'hash': 'a' * 64, 'nonce': '0', 'value': '7', 'gasLimit': '50000',
                     'gasPrice': '1000000000', 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0,
                     'destinationShard': 1}
        def runner(*rows):
            queue_ = list(rows)
            session = mock.Mock()
            session.send.return_value = True
            session.until.side_effect = lambda kinds, seconds: (queue_.pop(0), [], 'row')
            r = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
            r.session, r.seconds = session, (lambda kind: 5)
            return r
        pair = {'sender': SENDER, 'receiver': RECEIVER}
        self.assertEqual(runner(funding, funded).fund(pair)['value'], 1000)
        self.assertEqual(runner(submitted).submit(pair)['value'], 7)
        for key in ('nonce', 'value', 'gasLimit', 'gasPrice'):
            for bad in (3, 1000.0, True, '3.0', '-3'):
                with self.subTest(key=key, bad=bad):
                    self.assertIn('lacks integer coordinates', runner(dict(funding, **{key: bad}), funded).fund(pair)
                                  ['error'])
                    self.assertIn('lacks integer coordinates', runner(dict(submitted, **{key: bad})).submit(pair)
                                  ['error'])

    def test_f31_01_runner_results_completed_after_their_bound_are_refused(self):
        def runner(rows, step):
            t = [0.0]
            queue_ = list(rows)
            session = mock.Mock()
            session.send.return_value = True
            def until(kinds, seconds):
                t[0] += step
                return queue_.pop(0), [], 'row'
            session.until.side_effect = until
            r = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
            r.session, r.seconds, r.clock = session, (lambda kind: 5), (lambda: t[0])
            r.close = lambda: None
            return r
        funding = {'hash': 'f' * 64, 'nonce': '3', 'value': '1000', 'gasLimit': '1', 'gasPrice': '1'}
        funded = {'hash': 'f' * 64, 'status': 'PASS'}
        submitted = {'hash': 'a' * 64, 'nonce': '0', 'value': '7', 'gasLimit': '1', 'gasPrice': '1'}
        pair = {'sender': SENDER, 'receiver': RECEIVER}
        self.assertNotIn('error', runner([funding, funded], 2.5).fund(pair))                   # at the bound
        self.assertEqual(runner([funding, funded], 2.6).fund(pair)['error'], 'funding result completed after its bound')
        self.assertNotIn('error', runner([submitted], 5).submit(pair))
        self.assertEqual(runner([submitted], 5.1).submit(pair)['error'], 'submission row completed after its bound')
        plan = {'funder': FUNDER, 'sender': SENDER, 'receiver': RECEIVER, 'sourceShard': 0, 'destinationShard': 1,
                'fundValue': '1000', 'value': '7'}
        for step, refused in ((5, False), (5.1, True)):
            with self.subTest(plan_step=step):
                r = runner([plan], step)
                made = r.session
                r.session, r.session_class = None, (lambda *args: made)
                r.node, r.entry, r.env, r.assembly, r.emit = 'node', 'entry', {}, Path('/'), (lambda line: None)
                if refused:
                    with self.assertRaisesRegex(cf.RestartRefused, 'plan completed after its bound'):
                        r.select()
                else:
                    self.assertEqual(r.select()['value'], 7)
        # The canonical process: its start-up and output handling inside the bound, timestamped after its rows.
        final = {'kind': 'ordinary-phase', 'phase': 'canonical-final', 'status': 'PASS', 'hash': H}
        sub = {'hash': H, 'nonce': 0, 'sender': SENDER, 'receiver': RECEIVER}
        for spent, status in ((9, cf.PASS), (9.1, cf.FAIL)):
            with self.subTest(canonical=spent):
                t = [0.0]
                r = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
                r.seconds, r.clock = (lambda kind: 9), (lambda: t[0])
                r.run = lambda *args: (t.__setitem__(0, t[0] + spent), (0, [final]))[1]
                got = r.canonical(sub)
                self.assertEqual((got['status'], got['completed_in_bound']), (status, status == cf.PASS))

    def test_f31_01_an_original_record_read_after_the_reload_bound_fails(self):
        h = Harness()
        ctx = h.context()
        real = h.original_log
        def late_original(evidence):
            h.world.t += 3
            return real(evidence)
        ctx.original_log = late_original
        checks, _, _ = h.run(ctx)
        self.assertStatus(checks, 'validator4.reload_from_storage', cf.FAIL)
        self.assertIn('original record read completed after the reload bound',
                      checks['validator4.reload_from_storage']['observed']['original_record_error'])

    def test_f31_02_window_and_snapshot_read_errors_are_recorded_at_their_read_site(self):
        # A read error where the read happens is recorded and the validator is started again; the window never
        # opens and an unreadable snapshot never holds.
        h = Harness()
        real = cf.overlap_snapshot
        def snapshot(ctx, src, dst, source):
            if source is not None:
                raise cf.Malformed('snapshot block unreadable')
            return real(ctx, src, dst, source)
        with mock.patch.object(cf, 'overlap_snapshot', snapshot):
            checks, record, _ = h.run()
        self.assertEqual(h.events[-1], ('start', 'validator4'))
        self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
        self.assertTrue(record['fault_errors'] and all(e.startswith('snapshot Malformed') for e in record['fault_errors']),
                        record['fault_errors'])
        h = Harness()
        with mock.patch.object(cf, 'window_state', side_effect=cf.Malformed('source block unreadable')):
            checks, record, _ = h.run()
        self.assertEqual(h.events[-1], ('start', 'validator4'))
        self.assertEqual(checks['window']['observed']['state'], 'read-error')
        self.assertEqual(record['fault_errors'], ['window Malformed: source block unreadable'])

    def test_f31_02_a_raised_submission_error_stops_before_the_validator_start_and_is_resolved_read_only(self):
        h = Harness()
        def submit(pair):
            h.submits.append(pair)
            h.world.execute_source()
            h.world.sender = dict(h.world.sender, nonce=1)
            raise TypeError('non-read error in the submission call')
        h.submit = submit
        checks, record, submitter = h.run()
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertStatus(checks, 'validator4.persisted_store_validated', cf.FAIL)
        self.assertEqual(record['submission'], {'error': 'submission call did not return'})
        self.assertIn('submission_disposition', checks)           # resolved read-only, never resent
        self.assertEqual((submitter.calls, len(h.submits)), (1, 1))
        self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)


class Pre10Attempt32Tests(Base):
    """Pre10 attempt-32 finding F32-02 (the rest of the F31-02 contract): an unexpected error of the destination
    observer's restart, nested in the validator's 'at_restart' observation, is never the observer's own failed check;
    it propagates and the validator stays down until the run ends. Its sweep: a destination node without a readable
    status is never taken as a stopped one in the overlap."""

    def test_f32_02_an_unexpected_observer_restart_error_leaves_the_validator_down(self):
        # remaining-review.py case 1: RuntimeError('unexpected non-read observer restart error'), and the other
        # non-role-local exceptions alike.
        for error in (RuntimeError('unexpected non-read observer restart error'), TypeError('not an object'),
                      KeyError('port'), OSError('pidfd'), ValueError('operands')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                h.refuse['observer1'] = error
                checks, record, submitter = h.run()
                self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
                self.assertStatus(checks, 'procedure_error', cf.FAIL)
                self.assertTrue(checks['procedure_error']['observed']['error'].startswith(
                    'NestedRestartError: destination observer restart observer1: %s' % type(error).__name__),
                    checks['procedure_error']['observed'])
                self.assertIn(('stop', 'validator4'), h.events)
                self.assertNotIn(('start', 'validator4'), h.events)          # down until the run ends
                self.assertStatus(checks, 'validator4.persisted_store_validated', rp.NOT_RUN)
                self.assertStatus(checks, 'observer1.persisted_store_validated', cf.FAIL)
                self.assertEqual(record['stopped']['validator_left_down'], 'validator4')
                self.assertEqual(h.restarts, ['validator4', 'observer1'])
                self.assertEqual(h.stops, 1)                                  # the replacement shutdown still runs
                self.assertEqual((submitter.calls, len(h.submits)), (1, 1))  # never resent
                # F33-01: the read-only reconciliation (Runbook OP-09) still ran, within the cap, under the
                # recorded original hash, and the disposition is the precise continuing one (no resend).
                self.assertEqual(h.canonicals, [H])
                for cid in ('canonical_completion', 'single_settlement', 'head_agreement', 'transfer_disposition'):
                    self.assertIn(cid, checks)
                self.assertEqual(record['transfer_disposition']['hash'], H)
                self.assertEqual(record['transfer_disposition']['disposition'],
                                 'continuing: the original hash is not settled in the observed final ranges; '
                                 'never resent')
                self.assertNotIn('budget', [c for c in checks if checks[c]['status'] == cf.FAIL])

    def test_f32_02_a_procedure_stop_in_the_observer_restart_passes_unchanged(self):
        h = Harness()
        h.refuse['observer1'] = cf.BudgetExceeded('synthetic cap signal in the nested restart')
        checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertNotIn('procedure_error', checks)
        self.assertNotIn(('start', 'validator4'), h.events)

    def test_f32_02_the_nested_context_passes_only_role_local_errors_as_the_roles_result(self):
        ctx = Harness().context()
        for error, raised in ((cf.RestartRefused('r'), cf.RestartRefused), (cf.RestartFailed('f'), cf.RestartFailed),
                              (cf.BudgetExceeded('b'), cf.BudgetExceeded), (cf.ResendRefused('s'), cf.ResendRefused),
                              (RuntimeError('u'), cf.NestedRestartError), (OSError('o'), cf.NestedRestartError)):
            with self.subTest(error=type(error).__name__):
                def restart_role(role_id, observe=None):
                    raise error
                ctx.restart_role = restart_role
                with self.assertRaises(raised) as caught:
                    cf.NestedRestart(ctx).restart_role('observer1', observe=lambda moment: None)
                self.assertEqual(type(caught.exception), raised)
        ctx.restart_role = lambda role_id, observe=None: {'role': role_id, 'observed': observe('at_restart')}
        nested = cf.NestedRestart(ctx)
        self.assertEqual(nested.restart_role('observer1', observe=lambda m: m), {'role': 'observer1',
                                                                                  'observed': 'at_restart'})
        self.assertIs(nested.clock, ctx.clock)
        self.assertEqual(nested.reload_seconds, ctx.reload_seconds)

    def test_f32_sweep_an_unreadable_destination_node_at_the_validator_moment_fails_the_overlap(self):
        # Between the observer's new start and the validator's: one destination node (the observer's replacement,
        # or the other validator) serves no readable status. It is not a stopped role at the validator's moment, so
        # it is never left out of the head condition: the overlap fails (before: excluded from "live", held).
        for port, role in ((10001, 'observer1'), (9505, 'validator5')):
            with self.subTest(role=role):
                h = Harness()
                get = h.world.get
                def unreadable(p, path, get=get, h=h, port=port):
                    between = ('start', 'observer1') in h.events and ('start', 'validator4') not in h.events
                    if between and p == port and path == '/node/status':
                        return None
                    return get(p, path)
                h.world.get = unreadable
                checks, record, _ = h.run()
                self.assertStatus(checks, 'maintenance_overlap', cf.FAIL)
                moments = checks['maintenance_overlap']['observed']['moments']
                self.assertEqual(moments['validator4.at_restart'],
                                 'a destination node outside the stopped roles served no readable status: ' + role)
                self.assertIn(('start', 'validator4'), h.events)


def time_now():
    import time
    return time.monotonic()


class Pre10Attempt33Tests(Base):
    """Pre10 attempt-33 findings and their inventory rows: F33-01 every procedure stop after the submission still
    runs the read-only reconciliation (or, at the cap, records the precise continuing disposition); F33-02 an
    incomplete record is never a shorter complete one (runner rows here; /proc records in the role and procedure
    tests); F33-03 ProcedureStop and its subclasses pass every handler inside the cap unchanged."""

    def raw(self, h, ctx=None):
        h.submitter = cf.SingleSubmission(h.select, h.submit, fund=h.fund, close=h.close)
        return cf.composed(ctx or h.context(), h.submitter, h.canonical)

    def test_f33_01_a_refused_resend_in_the_observation_is_reconciled_read_only(self):
        # A second submission from inside the nested observer restart: refused (never sent), the validator left
        # down, the original hash still reconciled read-only, and single_submission recorded once, with the reason.
        h = Harness()
        h.on_moment = lambda role, moment: role == 'observer1' and moment == 'before_stop' and \
            h.submitter.submit(h.select())
        checks, record = self.raw(h)
        ids = [c['id'] for c in checks]
        self.assertEqual(ids.count('single_submission'), 1, ids)
        single = checks[ids.index('single_submission')]
        self.assertEqual((single['status'], single['observed']), (cf.FAIL, {'calls': 2, 'reason':
                                                                            'composed fault resend refused'}))
        self.assertEqual(len(h.submits), 1)
        self.assertEqual(h.canonicals, [H])                                  # reconciled under the original hash
        self.assertEqual(record['transfer_disposition']['hash'], H)
        self.assertTrue(record['stopped']['error'].startswith('ResendRefused'), record['stopped'])
        self.assertNotIn(('start', 'validator4'), h.events)
        by = {c['id']: c for c in checks}
        self.assertEqual(by['observer1.persisted_store_validated']['status'], cf.FAIL)
        self.assertEqual(by['validator4.persisted_store_validated']['status'], rp.NOT_RUN)
        self.assertEqual(rp.overall(checks), cf.FAIL)

    def test_f33_01_the_cap_during_the_reconciliation_after_a_stop_keeps_the_precise_disposition(self):
        h = Harness()
        h.refuse['observer1'] = RuntimeError('unexpected non-read observer restart error')
        def cap():
            raise cf.BudgetExceeded('OP-05 cap reached')
        h.canonical_hook = cap
        checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual(by['budget']['status'], cf.FAIL)
        self.assertEqual(h.canonicals, [H])                                  # the reconciliation was entered
        self.assertNotIn(('start', 'validator4'), h.events)
        self.assertEqual(record['stopped']['validator_left_down'], 'validator4')
        disposition = record['transfer_disposition']
        self.assertEqual(disposition['hash'], H)
        self.assertEqual(disposition['disposition'], 'continuing: the original hash %s is recorded; its read-only '
                         'reconciliation did not complete before the procedure ended; never resent' % H)
        self.assertEqual(disposition['reconciliation'], 'not completed')
        self.assertEqual(disposition['ended_by'], ['OP-05 cap reached', record['stopped']['error']])
        self.assertEqual((disposition['calls'], len(h.submits)), (1, 1))

    def test_f33_01_a_stop_raised_by_the_submission_call_is_resolved_read_only(self):
        # The submission call itself raises a procedure stop (not the cap): the reply is ambiguous, so the
        # unhashed read-only disposition runs before the stop propagates; nothing is resent.
        h = Harness()
        def submit(pair):
            h.submits.append(pair)
            h.world.submitted()
            raise cf.ResendRefused('synthetic stop raised by the submission call')
        h.submit = submit
        checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertIn('submission_disposition', by)
        self.assertEqual(record['transfer_disposition'], record['submission_disposition'])
        self.assertEqual(record['stopped']['validator_left_down'], 'validator4')
        self.assertNotIn(('start', 'validator4'), h.events)
        ids = [c['id'] for c in checks]
        self.assertEqual(ids.count('single_submission'), 1, ids)
        self.assertEqual(by['single_submission']['status'], cf.FAIL)
        self.assertEqual(by['single_submission']['observed']['reason'], 'synthetic stop raised by the submission call')
        self.assertEqual(len(h.submits), 1)

    def test_f33_01_a_stop_before_the_submission_reconciles_nothing_and_propagates(self):
        h = Harness()
        h.on_moment = lambda role, moment: role == 'validator4' and moment == 'at_restart' and \
            (_ for _ in ()).throw(cf.NestedRestartError('synthetic stop before the submission'))
        checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual(h.submits, [])
        self.assertEqual(h.canonicals, [])
        self.assertEqual(record['transfer_disposition']['disposition'], 'no submission made: nothing to reconcile')
        self.assertTrue(by['procedure_error']['observed']['error'].startswith('NestedRestartError'))
        self.assertNotIn(('start', 'validator4'), h.events)

    def test_f33_01_an_interrupted_funding_keeps_the_funding_hash(self):
        # The cap, or any error outside the read sites, after the funding was sent and before the submission: no
        # transfer to reconcile, the funding hash recorded with the disposition.
        # F34-02: an unexpected error of the funding readback itself is resolved by the funding disposition
        # (test_f34_02_*); here the error arises after the readback, in the pre-state reads outside any read site.
        for error, cid in ((cf.BudgetExceeded('OP-05 cap reached'), 'budget'),
                           (RuntimeError('unexpected error after the funding'), 'procedure_error')):
            with self.subTest(cid):
                h = Harness()
                get = h.world.get
                def after_funding(port, path, get=get, h=h, error=error):
                    if h.funds:
                        raise error
                    return get(port, path)
                if cid == 'budget':
                    h.world.get = after_funding
                    checks, record = self.raw(h)
                else:
                    with mock.patch.object(cf, 'account_at', side_effect=error):
                        checks, record = self.raw(h)
                    self.assertEqual({c['id']: c for c in checks}['funding']['status'], cf.PASS)
                by = {c['id']: c for c in checks}
                self.assertEqual(by[cid]['status'], cf.FAIL)
                disposition = record['transfer_disposition']
                self.assertEqual((disposition['disposition'], disposition['reconciliation'], disposition['funding'],
                                  disposition['calls']), ('no submission made: nothing to reconcile', 'not needed',
                                                          FH, 0))
                self.assertEqual(disposition['ended_by'], [str(error) if cid == 'budget' else
                                                           by['procedure_error']['observed']['error']])
                self.assertEqual(h.submits, [])

    def test_f33_01_an_unexpected_error_of_the_validator_restart_check_is_reconciled_then_propagates(self):
        # Not a procedure stop and not role-local: restart_checked itself fails after the validator's restart (its
        # evidence is not a record). The reconciliation still runs; then the error is the procedure's.
        h = Harness()
        restart = h.restart_role
        def restart_role(role_id, observe=None):
            evidence = restart(role_id, observe=observe)
            return ['not a record'] if role_id == 'validator4' else evidence
        h.restart_role = restart_role
        checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual(h.canonicals, [H])
        self.assertIn('head_agreement', by)
        self.assertEqual(record['transfer_disposition']['hash'], H)
        self.assertTrue(by['procedure_error']['observed']['error'].startswith('AttributeError'))
        # F34-01: the validator is down only as observed through stop_role, before the reconciliation.
        self.assertEqual(record['stopped']['validator_left_down'], 'validator4')
        self.assertNotIn('validator_state', record['stopped'])
        self.assertEqual((h.stop_roles, by['validator_left_down']['status']), ([('validator4', 0)], cf.PASS))
        self.assertEqual(by['validator4.persisted_store_validated']['status'], rp.NOT_RUN)
        self.assertEqual(len(h.submits), 1)

    def test_f33_01_an_error_in_the_restart_records_never_skips_the_reconciliation(self):
        h = Harness()
        with mock.patch.object(cf, 'record_restarts', side_effect=RuntimeError('synthetic record error')):
            checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual(h.canonicals, [H])
        self.assertEqual(by['procedure_error']['observed']['error'], 'RuntimeError: synthetic record error')
        self.assertEqual(record['transfer_disposition']['hash'], H)
        self.assertIn('single_submission', by)

    def funding_world(self, h):
        # The funding lands above the pre-funding final nonce (18): final once the funding call returns.
        h.world.final[0] = 18
        fund = h.fund
        def funded(pair):
            out = fund(pair)
            h.world.final[0] = 20
            return out
        return funded

    def test_f33_inventory_an_unhashed_funding_reply_is_recovered_read_only(self):
        for reply in ({'error': 'no funding submission row (timeout)'}, 'raise'):
            with self.subTest(reply=reply):
                h = Harness()
                funded = self.funding_world(h)
                def fund(pair, funded=funded, reply=reply):
                    funded(pair)
                    if reply == 'raise':
                        raise RuntimeError('funding reply lost')
                    return reply
                h.fund = fund
                checks, record, submitter = h.run()
                disposition = record['funding_disposition']
                self.assertEqual((disposition['recovered_hash'], disposition['hash'], disposition['settled']),
                                 (FH, FH, True))
                self.assertEqual(disposition['disposition'], 'settled: the funding executed under hash %s; no '
                                 'transfer was submitted' % FH)
                self.assertEqual((submitter.fund_calls, submitter.calls, h.submits), (1, 0, []))
                self.assertStatus(checks, 'funding_disposition', cf.PASS)
                self.assertEqual(rp.overall(list(checks.values())), cf.FAIL)
                self.assertEqual(record['transfer_disposition']['funding_disposition'], disposition['disposition'])

    def test_f33_inventory_an_unhashed_funding_without_one_single_funding_row_is_continuing(self):
        def late_scan(h):
            # The first final-block read completes after the fund bound (40 s): its rows, even the one funding row,
            # are never taken.
            get, done = h.world.get, []
            def slow(port, path):
                if path.startswith('/block/') and not done:
                    done.append(path)
                    h.world.t += 41
                return get(port, path)
            h.world.get = slow
        for name, edit, want in (
                ('other value', lambda h: setattr(h.world, 'funding_value', str(FUND + 1)),
                 'continuing: 1 row(s) to the fresh sender, 0 matching the funding; no single funding; never resent'),
                ('another sender', lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: [
                    t.update(sender=NAMED) for mb in b['miniBlocks'] for t in mb['transactions']
                    if t['receiver'] == SENDER])),
                 'continuing: 1 row(s) to the fresh sender, 0 matching the funding; no single funding; never resent'),
                ('two rows', lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b['miniBlocks'].append(
                    {'hash': hx('mb2'), 'type': 'TxBlock', 'sourceShard': 0, 'destinationShard': 0, 'transactions': [
                        {'hash': 'cd' * 32, 'type': 'normal', 'sender': FUNDER, 'receiver': SENDER,
                         'value': str(FUND), 'status': 'success'}]}))),
                 'continuing: 2 row(s) to the fresh sender, 2 matching the funding; no single funding; never resent'),
                ('unreadable block', lambda h: setattr(h.world, 'block_edit', (10000, 19, lambda b: b.pop('hash'))),
                 'continuing: the source final blocks are unreadable within the bound; never resent'),
                ('late scan', late_scan,
                 'continuing: the source final blocks were read only after the bound; never resent')):
            with self.subTest(name):
                h = Harness()
                funded = self.funding_world(h)
                h.fund = lambda pair, funded=funded: dict(funded(pair), error='no funded row (timeout)', hash=None)
                edit(h)
                checks, record, _ = h.run()
                self.assertEqual(record['funding_disposition']['disposition'], want)
                self.assertNotIn('hash', record['funding_disposition'])
                self.assertStatus(checks, 'funding_disposition', cf.FAIL)
                self.assertEqual(h.submits, [])

    def test_f33_inventory_a_late_or_unsettled_funding_is_read_back_under_its_hash(self):
        h = Harness()
        fund = h.fund
        def late(pair):
            h.world.t += 41                                    # the reply after its 40 s bound
            return fund(pair)
        h.fund = late
        checks, record, _ = h.run()
        self.assertEqual(checks['funding']['condition'], 'the funding reply arrives within its sealed bound')
        self.assertEqual((record['funding_disposition']['hash'], record['funding_disposition']['settled']), (FH, True))
        h = Harness()
        h.world.funding_status = 'fail'
        checks, record, _ = h.run()
        self.assertStatus(checks, 'funding', cf.FAIL)
        self.assertEqual(record['funding_disposition']['disposition'], 'continuing: the funding hash %s is not '
                         'settled within its bound; never resent' % FH)
        self.assertEqual(h.submits, [])
        # An invalid reply that carries a hash, read back unsettled: its disposition continues and fails.
        h = Harness()
        h.world.funding_status = 'fail'
        fund = h.fund
        h.fund = lambda pair: dict(fund(pair), error='synthetic reply error')
        checks, record, _ = h.run()
        disposition = record['funding_disposition']
        self.assertEqual((disposition['hash'], disposition['settled']), (FH, False))
        self.assertEqual(disposition['disposition'], 'continuing: the funding hash %s is not settled within the '
                         'bound; never resent' % FH)
        self.assertStatus(checks, 'funding_disposition', cf.FAIL)
        self.assertEqual(h.submits, [])

    def test_f33_inventory_no_funding_without_a_readable_pre_funding_final_nonce(self):
        h = Harness()
        h.world.stopped.add(10000)                             # the source observer serves no status
        checks, record, submitter = h.run()
        self.assertStatus(checks, 'preconditions', cf.FAIL)
        self.assertNotIn('procedure_error', checks)            # refused at the check, never by a later error
        self.assertEqual((submitter.fund_calls, h.funds), (0, []))
        self.assertEqual(record['transfer_disposition']['disposition'], 'no submission made: nothing to reconcile')

    def test_f33_inventory_the_cap_in_the_funding_disposition_is_never_a_failed_read(self):
        h = Harness()
        h.fund = lambda pair: h.funds.append(pair) or {'error': 'no funding submission row (timeout)'}
        get = h.world.get
        def capped(port, path):
            if h.funds or path.startswith('/block/'):
                raise cf.BudgetExceeded('OP-05 cap reached')
            return get(port, path)
        h.world.get = capped
        checks, record, _ = h.run()
        self.assertStatus(checks, 'budget', cf.FAIL)
        self.assertNotIn('funding_disposition', record)
        self.assertEqual(record['transfer_disposition']['ended_by'], ['OP-05 cap reached'])

    def test_f33_03_the_cap_in_the_unhashed_disposition_is_never_a_failed_read(self):
        h = Harness()
        def submit(pair):
            h.submits.append(pair)
            raise TimeoutError('reply lost')
        h.submit = submit
        with mock.patch.object(cf, 'unhashed_disposition', side_effect=cf.BudgetExceeded('OP-05 cap reached')):
            by, record, _ = h.run()
        self.assertEqual(by['budget']['status'], cf.FAIL)
        self.assertNotIn('procedure_error', by)
        disposition = record['transfer_disposition']
        self.assertEqual((disposition['reconciliation'], disposition['ended_by'], disposition['calls']),
                         ('not completed', ['exactly one submission with a 64-hex hash', 'OP-05 cap reached'], 1))
        self.assertEqual(len(h.submits), 1)

    def test_f33_03_the_cap_in_the_restart_records_is_never_a_failed_record(self):
        h = Harness()
        with mock.patch.object(cf, 'record_restarts', side_effect=cf.BudgetExceeded('OP-05 cap reached')):
            by, record, _ = h.run()
        self.assertEqual(by['budget']['status'], cf.FAIL)
        self.assertNotIn('procedure_error', by)
        self.assertEqual(h.canonicals, [])                  # the cap ends the procedure: no read after it
        disposition = record['transfer_disposition']
        self.assertEqual((disposition['hash'], disposition['reconciliation'], disposition['ended_by'],
                          disposition['calls']), (H, 'not completed', ['OP-05 cap reached'], 1))
        self.assertEqual(len(h.submits), 1)

    def test_f33_03_the_cap_in_the_validator_observation_is_never_reconciled_after_it(self):
        # The cap leaves no time: no read-only read runs after it; the recorded hash continues, never resent.
        h = Harness()
        h.refuse['observer1'] = cf.BudgetExceeded('synthetic cap signal in the nested restart')
        by, record, _ = h.run()
        self.assertEqual(by['budget']['status'], cf.FAIL)
        self.assertEqual(h.canonicals, [])
        self.assertNotIn('stopped', record)
        self.assertNotIn('transfer_disposition', by)        # the reconciliation's closing check never ran
        self.assertNotIn('single_submission', by)
        disposition = record['transfer_disposition']
        self.assertEqual((disposition['hash'], disposition['reconciliation'], disposition['calls']),
                         (H, 'not completed', 1))
        self.assertEqual(len(h.submits), 1)

    def test_f33_03_the_cap_in_the_funding_call_is_never_a_failed_call(self):
        # The cap leaves no time for the funding's read-only disposition: no read after it, never a second funding.
        h = Harness()
        def fund(pair):
            h.funds.append(pair)
            raise cf.BudgetExceeded('OP-05 cap reached')
        h.fund = fund
        by, record, submitter = h.run()
        self.assertEqual(by['budget']['status'], cf.FAIL)
        self.assertNotIn('procedure_error', by)
        self.assertNotIn('funding_disposition', by)
        self.assertNotIn('funding_disposition', record)
        disposition = record['transfer_disposition']
        self.assertEqual((disposition['funding_disposition'], disposition['calls'], disposition['ended_by']),
                         (None, 0, ['OP-05 cap reached']))
        self.assertEqual((submitter.fund_calls, len(h.funds), h.submits), (1, 1, []))

    def test_f33_inventory_every_ending_is_named(self):
        # A FAIL check without a reason or error is named by its condition; a stop record without an error by the
        # validator state it records; never an empty (None) entry.
        fail = lambda cid, **observed: {'id': cid, 'status': cf.FAIL, 'condition': 'cond ' + cid,  # noqa: E731
                                        'observed': observed}
        out = cf.interrupted_disposition(
            {'submission': {'hash': H}, 'stopped': {'validator_state': 'not established: the error arose in its '
                                                                       'restart check'}},
            2, [fail('single_submission', calls=2), fail('budget', reason='cap')])
        self.assertEqual(out['ended_by'], ['cond single_submission', 'cap',
                                           'not established: the error arose in its restart check'])
        out = cf.interrupted_disposition({'submission': {'hash': H}, 'stopped': {}}, 1, [])
        self.assertIsNone(out['ended_by'])

    def test_f33_01_interrupted_disposition_branches(self):
        fail = lambda cid, **observed: {'id': cid, 'status': cf.FAIL, 'observed': observed}  # noqa: E731
        out = cf.interrupted_disposition({'submission': {'hash': H.upper()}}, 1, [fail('budget', reason='cap')])
        self.assertEqual((out['hash'], out['ended_by'], out['reconciliation']), (H, ['cap'], 'not completed'))
        out = cf.interrupted_disposition({'submission': {'error': 'submission call did not return'}}, 1, [])
        self.assertNotIn('hash', out)
        self.assertEqual(out['disposition'], 'continuing: the submission reply is ambiguous (submission call did not '
                         'return) and its read-only disposition did not complete before the procedure ended; never '
                         'resent')
        self.assertIsNone(out['ended_by'])
        for sub in (None, {'hash': 'ab'}, {'hash': 5}, 'text'):
            with self.subTest(sub=sub):
                out = cf.interrupted_disposition({'submission': sub}, 1, [])
                self.assertNotIn('hash', out)
                self.assertTrue(out['disposition'].startswith('continuing: the submission reply is ambiguous'))
        out = cf.interrupted_disposition({'funding': {'hash': FH}, 'stopped': {'error': 'X: y'}}, 0,
                                         [{'id': 'budget', 'status': cf.PASS, 'observed': {'reason': 'fits'}}])
        self.assertEqual((out['funding'], out['ended_by'], out['reconciliation']), (FH, ['X: y'], 'not needed'))

    def test_f33_03_the_cap_alarm_is_disarmed_before_every_shutdown_handler(self):
        # replacement_shutdown, stop_replacements and the runner session close run after the alarm scope: no
        # procedure stop can arise there, so their broad handlers can never absorb one.
        import signal
        seen = {}
        h = Harness()
        stop = h.stop_replacements
        def stop_replacements():
            seen['stop'] = (signal.getitimer(signal.ITIMER_REAL), signal.getsignal(signal.SIGALRM))
            return stop()
        def close():
            seen['close'] = (signal.getitimer(signal.ITIMER_REAL), signal.getsignal(signal.SIGALRM))
        h.stop_replacements, h.close = stop_replacements, close
        def inside():
            seen['inside'] = signal.getitimer(signal.ITIMER_REAL)
        h.canonical_hook = inside
        previous = signal.getsignal(signal.SIGALRM)
        self.raw(h)
        self.assertGreater(seen['inside'][0], 0)                             # armed inside the cap
        self.assertEqual(seen['stop'], ((0.0, 0.0), previous))
        self.assertEqual(seen['close'], ((0.0, 0.0), previous))

    def test_f33_03_procedure_stops_are_disjoint_from_every_narrow_caught_type(self):
        import http.client
        import queue
        import tomllib
        rr = sys.modules['role_restart']
        self.assertIs(cf.ProcedureStop, rp.ProcedureStop)
        self.assertIs(rp.ProcedureStop, rr.ProcedureStop)
        stops = (cf.ProcedureStop, cf.BudgetExceeded, cf.ResendRefused, cf.NestedRestartError)
        for stop in stops[1:]:
            self.assertTrue(issubclass(stop, cf.ProcedureStop))
        narrow = (*cf.READ_ERRORS, cf.Malformed, OSError, ValueError, LookupError, TypeError, KeyError, IndexError,
                  FileNotFoundError, FileExistsError, ProcessLookupError, BrokenPipeError, UnicodeDecodeError,
                  json.JSONDecodeError, tomllib.TOMLDecodeError, http.client.HTTPException, queue.Empty,
                  subprocess.TimeoutExpired, rr.RestartRefused, rr.RestartFailed)
        for stop in stops:
            for caught in narrow:
                with self.subTest(stop=stop.__name__, caught=caught.__name__):
                    self.assertFalse(issubclass(stop, caught))
                    self.assertFalse(issubclass(caught, cf.ProcedureStop))
        self.assertEqual(cf.ProcedureStop.__bases__, (Exception,))

    def test_f33_02_an_incomplete_runner_row_is_never_a_row(self):
        final = {'kind': 'ordinary-phase', 'phase': 'canonical-final', 'status': 'PASS', 'hash': H}
        code = 'import json, sys; sys.stdout.write(json.dumps(%r))' % final           # no newline: cut mid-row
        rows = []
        exit_code, got = cf.runner_rows([sys.executable, '-c', code], {}, '/', rows.append, 5)
        self.assertEqual(exit_code, 0)
        self.assertEqual(got, [{'kind': 'runner-output', 'message': json.dumps(final), 'incomplete': True}])
        runner = cf.OrdinaryRunner.__new__(cf.OrdinaryRunner)
        runner.seconds = lambda kind: 9
        runner.run = lambda *args: cf.runner_rows([sys.executable, '-c', code], {}, '/', rows.append, 5)
        self.assertEqual(runner.canonical({'hash': H, 'nonce': 0, 'sender': SENDER, 'receiver': RECEIVER})['status'],
                         cf.FAIL)
        complete = 'import json; print(json.dumps(%r))' % final
        runner.run = lambda *args: cf.runner_rows([sys.executable, '-c', complete], {}, '/', rows.append, 5)
        self.assertEqual(runner.canonical({'hash': H, 'nonce': 0, 'sender': SENDER, 'receiver': RECEIVER})['status'],
                         cf.PASS)
        self.assertEqual(cf.parse_row('{"kind": "composed-plan"}', lambda line: None),
                         {'kind': 'runner-output', 'message': '{"kind": "composed-plan"}', 'incomplete': True})
        self.assertEqual(cf.parse_row('{"kind": "composed-plan"}\n', lambda line: None), {'kind': 'composed-plan'})
        self.assertEqual(cf.parse_row('{"kind": \n', lambda line: None),
                         {'kind': 'runner-output', 'message': '{"kind": '})
        self.assertIsNone(cf.parse_row('[1]\n', lambda line: None))


class Pre10Attempt34Tests(Base):
    """Pre10 review of 35ec30e: F34-01 (the validator down only on positive observations), F34-02 (a raising funding
    readback resolved by the funding disposition), F34-05 (the refused-resend reason survives the cap)."""

    raw = Pre10Attempt33Tests.raw

    def failed_restarts(self):
        """Inventory path 19 (the validator's start fails or its restart check fails) and path 20 (restart_checked
        itself raises after the restart): each with a submission made."""
        def raising(h):
            real = h.restart_role
            def restart(role_id, observe=None):
                evidence = real(role_id, observe)
                if role_id == 'validator4':
                    raise RestartFailed('persisted start-up refused by the node (exit 1): validator4')
                return evidence
            h.restart_role = restart
        def same_pid(h):
            real = h.restart_role
            def restart(role_id, observe=None):
                evidence = real(role_id, observe)
                return dict(evidence, new_pid=evidence['old_pid']) if role_id == 'validator4' else evidence
            h.restart_role = restart
        def not_a_record(h):
            real = h.restart_role
            def restart(role_id, observe=None):
                evidence = real(role_id, observe)
                return ['not a record'] if role_id == 'validator4' else evidence
            h.restart_role = restart
        return (('19: start refused', raising, False), ('19: restart check failed', same_pid, False),
                ('20: restart_checked raised', not_a_record, True))

    def test_f34_01_a_failed_validator_restart_is_down_before_the_reconciliation(self):
        for name, setup, raises in self.failed_restarts():
            with self.subTest(name):
                h = Harness()
                setup(h)
                checks, record = self.raw(h)
                by = {c['id']: c for c in checks}
                # stop_role ran once, for the validator, before the first canonical read; then reconciliation.
                self.assertEqual(h.stop_roles, [('validator4', 0)])
                self.assertEqual(h.canonicals, [H])
                self.assertEqual(by['validator_left_down']['status'], cf.PASS)
                self.assertEqual(record['validator_down'], {'replacements': [], 'graceful': True,
                                                            'remaining_pids': [], 'role': 'validator4', 'down': True})
                self.assertEqual(record['transfer_disposition']['hash'], H)
                self.assertEqual(len(h.submits), 1)
                if raises:
                    self.assertEqual(record['stopped']['validator_left_down'], 'validator4')
                    self.assertNotIn('validator_state', record['stopped'])
        # The successful path never stops the validator.
        h = Harness()
        checks, record = self.raw(h)
        self.assertEqual((h.stop_roles, 'validator_left_down' in {c['id'] for c in checks}), ([], False))

    def test_f34_01_an_unexpected_restart_error_is_never_labelled_left_down(self):
        # Only a procedure stop is labelled down by the restart itself; an unexpected error is not, both before any
        # submission (nothing else observes the validator) and after one (stop_role decides, the reason stays).
        h = Harness()
        with mock.patch.object(cf, 'restart_checked', side_effect=RuntimeError('synthetic error before the restart')):
            checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual((h.submits, h.stop_roles, h.canonicals), ([], [], []))
        self.assertNotIn('validator_left_down', record['stopped'])
        self.assertEqual(record['stopped']['validator_state'],
                         'not established: the error arose in its restart check')
        reason = by['validator4.persisted_store_validated']['observed']['reason']
        self.assertIn('unexpected error in its restart (RuntimeError)', reason)
        self.assertNotIn('left down', reason)
        name, setup, raises = self.failed_restarts()[2]
        h = Harness()
        setup(h)
        checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual((len(h.submits), h.stop_roles), (1, [('validator4', 0)]))
        reason = by['validator4.persisted_store_validated']['observed']['reason']
        self.assertIn('unexpected error in its restart (AttributeError)', reason)
        self.assertNotIn('left down', reason)

    def test_f35_02_a_failed_validator_reload_is_down_before_the_reconciliation(self):
        # Pre10 F35-02: the validator restarted (persisted_store_validated PASS) but its reload from the persisted
        # store not shown (from genesis, a read after its bound, an unreadable new log): stopped through stop_role
        # and shown down before the first canonical read; then the read-only reconciliation.
        genesis = plain_line('DEBUG', 'Load blocks does nothing as start from genesis')
        def from_genesis(h, evidence, real):
            return genesis if evidence['role'] == 'validator4' else real(evidence)
        def unreadable(h, evidence, real):
            if evidence['role'] == 'validator4':
                raise OSError('new log unreadable')
            return real(evidence)
        def late(h, evidence, real):
            if evidence['role'] == 'validator4':
                h.world.t += 3
            return real(evidence)
        for name, reload in (('from genesis', from_genesis), ('unreadable', unreadable), ('late', late)):
            with self.subTest(name):
                h = Harness()
                ctx = h.context()
                real = h.restart_log
                ctx.restart_log = lambda evidence, h=h, real=real, reload=reload: reload(h, evidence, real)
                checks, record = self.raw(h, ctx)
                by = {c['id']: c for c in checks}
                self.assertEqual(by['validator4.persisted_store_validated']['status'], cf.PASS)
                self.assertEqual(by['validator4.reload_from_storage']['status'], cf.FAIL)
                self.assertEqual(h.stop_roles, [('validator4', 0)])          # before the first canonical read
                self.assertEqual(by['validator_left_down']['status'], cf.PASS)
                self.assertEqual(record['validator_down']['down'], True)
                self.assertEqual(h.canonicals, [H])
                self.assertEqual(record['transfer_disposition']['hash'], H)
                self.assertEqual(rp.overall(checks), cf.FAIL)
                self.assertNotIn('stopped', record)
        # A validator whose every restart check passed is never stopped, whatever the observer's reload shows.
        h = Harness()
        ctx = h.context()
        real = h.restart_log
        ctx.restart_log = lambda evidence: genesis if evidence['role'] == 'observer1' else real(evidence)
        checks, record = self.raw(h, ctx)
        by = {c['id']: c for c in checks}
        self.assertEqual((by['observer1.reload_from_storage']['status'], by['validator4.reload_from_storage']['status'],
                          h.stop_roles, 'validator_left_down' in by), (cf.FAIL, cf.PASS, [], False))

    def test_f34_01_a_validator_not_shown_down_fails_and_is_still_reconciled(self):
        not_down = (False, {'replacements': [{'role': 'validator4', 'exit': None}], 'graceful': False,
                            'remaining_pids': [200]})
        for outcome, observed in ((not_down, dict(not_down[1], role='validator4', down=False)),
                                  (cf.RestartRefused('command line of pid 9 unreadable or incomplete'),
                                   {'error': 'RestartRefused: command line of pid 9 unreadable or incomplete',
                                    'role': 'validator4', 'down': False}),
                                  (RuntimeError('pidfd unavailable'),
                                   {'error': 'RuntimeError: pidfd unavailable', 'role': 'validator4', 'down': False}),
                                  (None, {'error': 'LookupError: no stop observation available', 'role': 'validator4',
                                          'down': False})):
            for name, setup, raises in self.failed_restarts():
                with self.subTest(name, outcome=repr(outcome)):
                    h = Harness()
                    setup(h)
                    ctx = h.context()
                    if outcome is None:
                        ctx.stop_role = None
                    else:
                        h.role_down = outcome
                    checks, record = self.raw(h, ctx)
                    by = {c['id']: c for c in checks}
                    self.assertEqual(by['validator_left_down']['status'], cf.FAIL)
                    self.assertEqual(by['validator_left_down']['observed'], observed)
                    self.assertEqual(rp.overall(checks), cf.FAIL)
                    self.assertEqual(h.canonicals, [H])                  # the reconciliation still runs
                    self.assertEqual(record['transfer_disposition']['hash'], H)
                    if raises:
                        self.assertEqual(record['stopped']['validator_state'],
                                         'not established: its replacement was not shown stopped')
                        self.assertNotIn('validator_left_down', record['stopped'])

    def test_f34_01_a_procedure_stop_in_the_observation_is_shown_down_too(self):
        # A refused resend from the nested observer restart: the validator was never started again; it is down
        # only as observed, and a validator not shown down replaces the left-down label.
        for outcome, label in (((True, {'replacements': [], 'graceful': True, 'remaining_pids': []}), True),
                               ((False, {'replacements': [], 'graceful': True, 'remaining_pids': [100]}), False)):
            with self.subTest(down=label):
                h = Harness()
                h.role_down = outcome
                h.on_moment = lambda role, moment, h=h: role == 'observer1' and moment == 'before_stop' and \
                    h.submitter.submit(h.select())
                checks, record = self.raw(h)
                by = {c['id']: c for c in checks}
                self.assertEqual(h.stop_roles, [('validator4', 0)])
                self.assertEqual(by['validator_left_down']['status'], cf.PASS if label else cf.FAIL)
                self.assertEqual('validator_left_down' in record['stopped'], label)
                self.assertEqual(record['stopped'].get('validator_state'),
                                 None if label else 'not established: its replacement was not shown stopped')
                self.assertTrue(record['stopped']['error'].startswith('ResendRefused'))
                self.assertEqual(h.canonicals, [H])

    def test_f34_01_the_cap_in_the_stop_is_the_cap(self):
        for name, setup, raises in self.failed_restarts():
            with self.subTest(name):
                h = Harness()
                setup(h)
                h.role_down = cf.BudgetExceeded('OP-05 cap reached')
                checks, record = self.raw(h)
                by = {c['id']: c for c in checks}
                self.assertEqual(by['budget']['status'], cf.FAIL)
                self.assertNotIn('validator_left_down', by)              # never a failed stop
                self.assertEqual(h.canonicals, [])                       # no time is left: interrupted_disposition
                self.assertEqual(record['transfer_disposition']['hash'], H)
                self.assertIn('OP-05 cap reached', record['transfer_disposition']['ended_by'])

    def test_f34_02_a_raising_funding_readback_is_resolved_by_the_funding_disposition(self):
        for error in (RuntimeError('r'), KeyError('k'), TypeError('t'), OSError('o'), ValueError('v'),
                      AttributeError('a')):
            with self.subTest(error=type(error).__name__):
                h = Harness()
                real = cf.funding_settled
                calls = []
                def settled(*args, **kwargs):
                    calls.append(1)
                    if len(calls) == 1:
                        raise error
                    return real(*args, **kwargs)
                with mock.patch.object(cf, 'funding_settled', settled):
                    checks, record = self.raw(h)
                by = {c['id']: c for c in checks}
                self.assertEqual(by['funding']['status'], cf.FAIL)
                self.assertEqual(by['funding']['observed']['readback_error'], '%s: %s' % (type(error).__name__, error))
                self.assertNotIn('procedure_error', by)
                # The disposition read the same hash back read-only (its second readback), and nothing was resent.
                self.assertEqual(len(calls), 2)
                self.assertEqual((record['funding_disposition']['hash'], record['funding_disposition']['settled']),
                                 (FH, True))
                self.assertEqual(by['funding_disposition']['status'], cf.PASS)
                self.assertEqual((h.submitter.fund_calls, h.submits, len(h.funds)), (1, [], 1))
                self.assertEqual(record['transfer_disposition']['funding'], FH)
        # The cap in the readback is the cap: never a failed readback, no disposition run.
        h = Harness()
        with mock.patch.object(cf, 'funding_settled', side_effect=cf.BudgetExceeded('OP-05 cap reached')), \
                mock.patch.object(cf, 'funding_disposition', side_effect=AssertionError('not run')):
            checks, record = self.raw(h)
        by = {c['id']: c for c in checks}
        self.assertEqual((by['budget']['status'], 'funding' in by), (cf.FAIL, False))
        self.assertEqual(record['transfer_disposition']['funding'], FH)

    def test_f34_05_the_refused_resend_reason_survives_the_cap_after_its_check(self):
        # The one-shot cap is an asynchronous alarm: it can end the procedure right after single_submission is
        # closed and before the refusal propagates to composed's ResendRefused handler. The reason must already be
        # in the closed check.
        class CapAfterSingleSubmission(list):
            def append(self, item):
                super().append(item)
                if item['id'] == 'single_submission':
                    raise cf.BudgetExceeded('OP-05 cap reached')
        h = Harness()
        h.submitter = cf.SingleSubmission(h.select, h.submit, fund=h.fund, close=h.close)
        h.on_moment = lambda role, moment: role == 'observer1' and moment == 'before_stop' and \
            h.submitter.submit(h.select())
        checks, record = CapAfterSingleSubmission(), {}
        with self.assertRaises(cf.BudgetExceeded):
            cf._composed(h.context(), h.submitter, h.canonical, checks, record)
        single = [c for c in checks if c['id'] == 'single_submission']
        self.assertEqual(len(single), 1)
        self.assertEqual((single[0]['status'], single[0]['observed']),
                         (cf.FAIL, {'calls': 2, 'reason': 'composed fault resend refused'}))

    def test_f34_04_undecodable_runner_output_is_never_a_row(self):
        final = {'kind': 'ordinary-phase', 'phase': 'canonical-final', 'status': 'PASS', 'hash': H}
        out = json.dumps(final).encode() + b'\n\xff\xfe' + json.dumps(final).encode()[:-1] + b'\n' + b'{"kind": "x"}'
        error = subprocess.TimeoutExpired(['runner'], 5, output=out)
        rows = []
        with mock.patch.object(cf.subprocess, 'run', side_effect=error):
            code, got = cf.runner_rows(['runner'], {}, '/', rows.append, 5)
        self.assertEqual(code, 'timeout')
        self.assertEqual(got[0], final)
        self.assertEqual(got[1]['undecodable'], True)
        self.assertEqual(got[1]['kind'], 'runner-output')
        self.assertEqual(got[2], {'kind': 'runner-output', 'message': '{"kind": "x"}', 'incomplete': True})
        self.assertEqual(len(got), 3)
        self.assertEqual(len(rows), 3)


class SessionTests(Base):
    def test_session_takes_bounds_cap_and_composed_bounds_and_keeps_each_restart_timing(self):
        import test_role_restart as trr
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fx = trr.Fixture(Path(os.path.realpath(tmp.name)))
        fx.manifest['sp2_13_bounds'] = dict(trr.BOUNDS)
        fx.manifest['sp2_13_composed_bounds'] = {'submit_seconds': 20, 'window_seconds': 20, 'canonical_seconds': 120,
                                                 'fund_seconds': 40}

        class Running(trr.FakeProcesses):
            def running(self, wd, binary):
                return [{'pid': 1, 'start_ticks': 0}]

            def start_unix(self, ticks):
                return 700.0
        def read(port, path):
            return {'metrics': {'erd_shard_id': 0 if port in (9500, 10000) else 1}}
        persisted = fx.persisted()
        ctx, bounds = cf.session(fx.manifest, persisted, Running(fx, 'validator0'), read, fx.out, lambda row: None,
                                 clock=lambda: 900.0, sleep=lambda s: None, node_runner=fx.node_runner,
                                 reserved=([FUNDER], [FUNDER, NAMED]))
        self.assertEqual(bounds, dict(trr.BOUNDS, submit_seconds=20, window_seconds=20, canonical_seconds=120,
                                      fund_seconds=40))
        self.assertEqual((ctx.window_seconds, ctx.submit_seconds, ctx.canonical_seconds, ctx.fund_seconds, ctx.genesis,
                          ctx.reserved), (20, 20, 120, 40, [FUNDER], {FUNDER, NAMED}))
        self.assertEqual((ctx.budget.cap_deadline, ctx.budget.deadline), (1239.0, 1223.0))
        restarter = ctx.restart_role.__self__
        self.assertEqual((restarter.exit_deadline(), restarter.replacements_deadline()), (1223.0, 1239.0))
        self.assertEqual(ctx.original_log, restarter.original_log)
        self.assertEqual(ctx.stop_replacements, restarter.stop_replacements)
        self.assertEqual(ctx.stop_role, restarter.stop_role)          # F34-01: the session's own stop observation
        self.assertEqual(ctx.bound_after_submission(), 20 + 20 + 2 * 46 + 120 + 6)
        self.assertEqual(ctx.bound_before_funding(), 40 + 20 + 20 + 2 * 46 + 120 + 6)
        # A restart nested in another restart's observation keeps the outer restart's own timing record.
        restarter.timing = outer = {'role': 'validator4'}
        with ctx.timing_scope():
            restarter.timing = {'role': 'observer1'}
        self.assertIs(restarter.timing, outer)
        with self.assertRaises(KeyError), ctx.timing_scope():
            restarter.timing = {'role': 'observer1'}
            raise KeyError('x')
        self.assertIs(restarter.timing, outer)
        # Unsealed composed bounds, a stop floor not met or no running node: refused before anything is touched.
        for manifest in ({k: v for k, v in fx.manifest.items() if k != 'sp2_13_composed_bounds'},
                         dict(fx.manifest, sp2_13_bounds=dict(trr.BOUNDS, stop_seconds=8))):
            with self.assertRaises(cf.RestartRefused):
                cf.session(manifest, persisted, Running(fx, 'validator0'), read, fx.out, lambda row: None,
                           clock=lambda: 900.0, node_runner=fx.node_runner)
        class Stopped(Running):
            def running(self, wd, binary):
                return []
        with self.assertRaisesRegex(cf.RestartRefused, 'start time unavailable'):
            cf.session(fx.manifest, persisted, Stopped(fx, 'validator0'), read, fx.out, lambda row: None,
                       clock=lambda: 900.0, node_runner=fx.node_runner)

    def test_main_writes_the_composed_result_on_every_exit_path(self):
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
            with mock.patch.object(cf, 'run_composed', side_effect=TimeoutError('canonical read')), \
                    mock.patch('builtins.print'):
                out = Path(tmp) / 'composed'
                self.assertEqual(cf.main(['composed', str(assembly), sha, str(out)]), 1)
                result = json.loads((out / 'COMPOSED_FAULT.json').read_text())
                self.assertEqual((result['status'], result['schema'], result['procedure']),
                                 (cf.FAIL, cf.COMPOSED_SCHEMA, cf.PROCEDURE))
                self.assertIn('TimeoutError', json.dumps(result))
            # Only the composed mode: op05 and exit stay restart_procedure.py's.
            for mode in ('op05', 'exit', 'op10'):
                with self.subTest(mode=mode), self.assertRaises(SystemExit):
                    cf.main([mode, str(assembly), sha, str(Path(tmp) / mode)])
            with self.assertRaisesRegex(SystemExit, 'manifest digest differs'):
                cf.main(['composed', str(assembly), '0' * 64, str(Path(tmp) / 'other')])

    def test_run_composed_refusal_is_a_failed_session_before_any_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / 'composed'
            evidence.mkdir()
            record = {}
            with mock.patch.object(cf, 'PersistedStartup', side_effect=cf.RestartRefused('record unreadable')):
                checks = cf.run_composed(Path(tmp), {'operator_env': {'NATIVE_DRWA_STARTUP_RECORD': 'x'}}, evidence,
                                         lambda row: None, record)
            self.assertEqual([(c['id'], c['status']) for c in checks], [('session', cf.FAIL)])


if __name__ == '__main__':
    unittest.main()
