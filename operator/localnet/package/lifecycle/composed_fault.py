#!/usr/bin/env python3
"""SP2-13 composed fault (Plan UQ-07, the composed-fault case): one ordinary cross-shard value transfer between two
fresh run-time accounts in flight while the destination shard's validator and observer are restarted with the qualified persisted restart
(restart_procedure.restart_checked, role_restart.RoleRestarter, restart_procedure.reload_check, unchanged); its
settlement and completion after recovery, resolved read-only; never a resend.

Runs only inside an admitted session namespace (loopback only), after the coordinator's admission; it is not
run by any test. Reads are GETs to 127.0.0.1 role REST endpoints from the sealed manifest. The only writes to the
chain are two ordinary transfers through the sealed ordinary runner runtime (ordinary-composed.mjs session), each
sent once: the funding of the fresh sender from a genesis account (same shard) and the composed transfer; there is
no resubmission, nonce reset or storage wipe anywhere. The fresh sender's key exists only in the memory of the one
runner session process (pinned SDK UserSecretKey.generate); it is never written, printed or passed on argv, and the
process ends with the procedure. Only addresses reach the evidence.

  composed_fault.py composed <assembly> <manifest sha256> <evidence dir>

Rows are JSON lines on stdout; the final record is written once to <evidence dir>/COMPOSED_FAULT.json. The
post-shutdown exit check stays restart_procedure.py exit.

Order (every refusal before the submission leaves the chain untouched):
  1. the runner plans the pair without a transaction: a genesis funder, a fresh sender in the funder's shard and a
     fresh receiver in the next execution shard (no genesis, stake, delegation or reward role: every genesis
     account is a staked node owner that receives epoch rewards); topology, the fresh pair, the static facts of
     both destination roles, and the worst-case bound of the funding and everything after the submission must fit
     the cap;
  2. the sender is funded by one ordinary same-shard transfer, read back read-only as final on the source observer
     (one row, funder to sender, the planned value, at or below the observer's final nonce), and the pre-state
     must be exact: sender nonce 0 with exactly the funded balance, receiver nonce 0 with balance 0;
  3. the destination validator is stopped (upstream single-node stop). Every validator of the destination shard is
     in its consensus group (sealed consensus size = validator count), so the shard cannot commit a block while it
     is down. At that moment (restart_role observe 'at_restart', before the new start) the transfer is submitted
     once; the window opens when the source shard has executed it and the destination has not; inside the window
     the destination observer is restarted; the validator is then started with its persisted start-up;
     The validator goes first because the pinned node keeps consensus running for closeComponentsDelay (one
     RoundDuration) after SIGINT before it stops consensus (node/nodeRunner.go:1841); a submission before its exit
     could execute on the destination;
  4. after recovery, read-only reconciliation: canonical completion and one settlement under the original hash,
     the destination execution after both restarts, balances, nonce, reload and head agreement.
"""
import contextlib
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import restart_procedure as rp  # noqa: E402
from restart_procedure import (DECIMAL, FAIL, PASS, BudgetExceeded, Budget, Chain, Context, Malformed,  # noqa: E402
                               ProcedureStop, account_coordinates, block_coordinates, check, hex64, not_run,
                               procedure_error, replacement_shutdown, restart_checked, shard_agreement, shard_nodes,
                               topology, uint)
from role_restart import (META, LinuxProcesses, PersistedStartup, RestartFailed, RestartRefused,  # noqa: E402
                          RoleRestarter, first_node_start, require_stop_floor, restart_bounds)

COMPOSED_SCHEMA = 'drwa-sp2-13-composed-fault-v1'
PROCEDURE = 'Plan UQ-07 composed fault'
SCAN_LIMIT = 500                      # the bound lifecycle-proof.py uses for one observed run
TERMINAL = ('success', 'fail', 'invalid')
BECH32 = re.compile('erd1[02-9ac-hj-np-z]{58}')
# The composed-fault bounds the sealed manifest carries (seal-package.py), whole seconds in 1..600: the runner's
# submission (and its plan), the wait for the source execution, the runner's read-only canonical reconciliation,
# and the funding of the fresh sender with its read-only final readback.
COMPOSED_BOUND_KEYS = ('submit_seconds', 'window_seconds', 'canonical_seconds', 'fund_seconds')


class ResendRefused(ProcedureStop):
    pass


class NestedRestartError(ProcedureStop):
    """An error of the destination observer's restart, nested in the validator's 'at_restart' observation, that is
    neither a role-local refusal or failure (RestartRefused, RestartFailed) nor a procedure stop: it stops the
    procedure, so the validator's new process is never started and stays down until the run ends."""


class NestedRestart:
    """The context of the nested observer restart for restart_checked: the composed context itself, except that
    through its restart_role only RestartRefused and RestartFailed pass as the role's own result (restart_checked
    records them as its failed checks) and a ProcedureStop passes unchanged; any other exception becomes
    NestedRestartError."""

    def __init__(self, ctx):
        self.ctx = ctx

    def __getattr__(self, name):
        return getattr(self.ctx, name)

    def restart_role(self, role_id, observe=None):
        try:
            return self.ctx.restart_role(role_id, observe=observe)
        except (ProcedureStop, RestartRefused, RestartFailed):
            raise
        except Exception as error:
            raise NestedRestartError('destination observer restart %s: %s: %s'
                                     % (role_id, type(error).__name__, error)) from error


# What a loopback read or its validation can raise (restart_procedure.loopback_get refuses bad operands with
# ValueError; block_coordinates/block_rows raise Malformed). Caught only around the read itself (the window
# observation, the overlap snapshots); every other error, wherever it arises (evidence output, timing bookkeeping,
# the submission call, a budget stop, a refused resend), propagates.
READ_ERRORS = (Malformed, LookupError, TypeError, ValueError, OSError)


def decimal(value):
    """An amount or coordinate of a runner row exactly as the pinned runner prints it: every BigInt as a decimal
    string (ordinary-composed.mjs emit; sdk-core 15.4.1 Transaction nonce, value, gasLimit and gasPrice are bigint).
    Only a canonical decimal string is an integer; anything else (a JSON number, a fraction, a Boolean, a sign,
    leading zeros, a blank) is refused with ValueError, never converted."""
    if not isinstance(value, str) or not DECIMAL.fullmatch(value):
        raise ValueError('not a decimal string: %r' % (value,))
    return int(value)


def composed_bounds(manifest):
    bounds = manifest.get('sp2_13_composed_bounds')
    if not isinstance(bounds, dict) or set(bounds) != set(COMPOSED_BOUND_KEYS) or \
            any(type(bounds[k]) is not int or not 1 <= bounds[k] <= 600 for k in COMPOSED_BOUND_KEYS):
        raise RestartRefused('sealed composed-fault bounds unavailable: sp2_13_composed_bounds must hold exactly '
                             '%s, each 1..600' % ', '.join(COMPOSED_BOUND_KEYS))
    return dict(bounds)


def reserved_addresses(package):
    """Every address with a genesis, staking, delegation or reward role in the sealed package: each genesis.json
    account (with its delegation address) and every erd1 address named in nodesSetup.json (node owner/reward
    addresses), economics.toml (protocol sustainability, ecosystem growth, growth dividend, genesis minting sender),
    systemSmartContractsConfig.toml (owner and config-change addresses) or genesisSmartContracts.json (owners).
    The same rule as ordinary-composed-core.mjs reservedAddresses. Returns the genesis addresses (the possible
    funders) and the reserved set."""
    config = Path(package) / 'node/config'
    reserved = set()
    try:
        for name in ('nodesSetup.json', 'economics.toml', 'systemSmartContractsConfig.toml',
                     'genesisSmartContracts.json'):
            reserved.update(BECH32.findall((config / name).read_text()))
        accounts = json.loads((config / 'genesis.json').read_text())
    except (OSError, ValueError) as error:
        raise RestartRefused('sealed genesis or naming configuration unreadable: %s' % type(error).__name__)
    if not isinstance(accounts, list) or not accounts:
        raise RestartRefused('genesis.json holds no account')
    genesis = []
    for entry in accounts:
        if not isinstance(entry, dict) or not isinstance(entry.get('address'), str) or \
                not BECH32.fullmatch(entry['address']):
            raise RestartRefused('genesis.json account without an erd1 address')
        genesis.append(entry['address'])
        delegation = entry.get('delegation') or {}
        if delegation.get('address'):
            reserved.add(delegation['address'])
    reserved.update(genesis)
    return genesis, sorted(reserved)


def block_rows(block, shard, nonce, tx_hash=None, addresses=()):
    """Rows of the hash, and every row (any type: normal, unsigned, reward) sent by or to one of the addresses, of
    one validated block. Every miniblock must carry its hash, type and shards; every selected row its hash, type,
    receiver and value (and the sender for the hash's own row). A hash twice in one block is refused."""
    coordinates = block_coordinates(block, shard, nonce)
    miniblocks = block.get('miniBlocks', [])          # omitempty: absent when the block has none
    if not isinstance(miniblocks, list):
        raise Malformed('miniBlocks of block %s/%s is not a list' % (shard, nonce))
    rows, seen = [], set()
    for miniblock in miniblocks:
        if not isinstance(miniblock, dict) or not hex64(miniblock.get('hash')) or \
                not uint(miniblock.get('sourceShard')) or not uint(miniblock.get('destinationShard')) or \
                not isinstance(miniblock.get('type'), str) or not miniblock['type'] or \
                not isinstance(miniblock.get('transactions', []), list):
            raise Malformed('miniblock fields incomplete in block %s/%s' % (shard, nonce))
        for tx in miniblock.get('transactions', []):
            if not isinstance(tx, dict):
                raise Malformed('transaction entry is not an object in block %s/%s' % (shard, nonce))
            mine = tx_hash is not None and tx.get('hash') == tx_hash
            if not (mine or tx.get('sender') in addresses or tx.get('receiver') in addresses):
                continue
            row = {'blockNonce': coordinates['nonce'], 'blockHash': coordinates['hash'],
                   'blockRound': coordinates['round'], 'shard': coordinates['shard'],
                   'miniblockHash': miniblock['hash'], 'miniblockSource': miniblock['sourceShard'],
                   'miniblockDestination': miniblock['destinationShard'], 'miniblockType': miniblock['type'],
                   'hash': tx.get('hash'), 'type': tx.get('type'), 'sender': tx.get('sender'),
                   'receiver': tx.get('receiver'), 'value': tx.get('value'), 'status': tx.get('status')}
            if not hex64(row['hash']) or not isinstance(row['type'], str) or not row['type'] or \
                    not isinstance(row['receiver'], str) or not row['receiver'] or \
                    not isinstance(row['value'], str) or not DECIMAL.fullmatch(row['value']) or \
                    (mine and (not isinstance(row['sender'], str) or not row['sender'])):
                raise Malformed('row fields incomplete in block %s/%s: %s' % (shard, nonce, row['hash']))
            if row['hash'] in seen:
                raise Malformed('duplicate row %s in block %s/%s' % (row['hash'], shard, nonce))
            seen.add(row['hash'])
            rows.append(row)
    return rows


def scan(chain, port, shard, low, high, tx_hash, addresses):
    """Read-only block scan of one observed range; every nonce must be readable and well formed."""
    if high - low + 1 > SCAN_LIMIT:
        return None, {'reason': 'range exceeds %d nonces' % SCAN_LIMIT, 'low': low, 'high': high}
    rows, missing = [], []
    for nonce in range(max(1, low), high + 1):
        block = chain.block(port, nonce)
        if block is None:
            missing.append(nonce)
            continue
        try:
            rows.extend(block_rows(block, shard, nonce, tx_hash, addresses))
        except Malformed as error:
            return None, {'reason': str(error), 'low': low, 'high': high}
    if missing:
        return None, {'reason': 'blocks unavailable', 'missing': missing[:20], 'low': low, 'high': high}
    return rows, {'low': low, 'high': high}


def destination_pending(dtx, src, dst):
    """The destination node's positive not-executed observation: the pinned node answers a transaction it holds only
    in its pool (no destination block yet) with status 'pending', its shards and no block coordinates
    (node/external/transactionAPI/apiTransactionProcessor.go doGetTransaction :194-209, getApiResultFromObj
    :741-749; blockNonce and blockHash are omitempty, mx-chain-core-go v1.5.1 data/transaction/
    apiTransactionResult.go:39-40). Destination nodes hold cross-shard transactions of their shard pair in that pool
    (process/factory/interceptorscontainer/baseInterceptorsContainerFactory.go:236-241). Anything else (no answer,
    a failed or malformed read, another status, block coordinates, other shards) is no such observation."""
    return isinstance(dtx, dict) and dtx.get('status') == 'pending' and not {'blockNonce', 'blockHash'} & set(dtx) \
        and type(dtx.get('sourceShard')) is int and dtx['sourceShard'] == src and \
        type(dtx.get('destinationShard')) is int and dtx['destinationShard'] == dst


def window_state(chain, sub, source_port, destination_port):
    """open ONLY when both are positively observed: the source shard executed the transfer (status 'pending' at the
    source: executed there, not yet at the destination, process/txstatus/txStatusComputer.go:45-66) as the
    one row of the hash in the validated source block the transaction names, with that block's coordinates; and the
    destination node answers that it holds the transaction not executed (destination_pending). An unavailable,
    failed or malformed destination read is 'destination-unknown' once the source has executed, never open."""
    h, src, dst = sub['hash'], sub['sourceShard'], sub['destinationShard']
    observed = {'source': None, 'destination': None}
    tx = chain.transaction(source_port, h)
    executed = False
    if isinstance(tx, dict) and tx.get('status') == 'pending' and uint(tx.get('blockNonce')) and \
            tx['blockNonce'] > 0 and hex64(tx.get('blockHash')) and hex64(tx.get('miniblockHash')):
        try:
            block = chain.block(source_port, tx['blockNonce'])
            coordinates = block_coordinates(block, src, tx['blockNonce'])
            rows = [r for r in block_rows(block, src, tx['blockNonce'], h) if r['hash'] == h]
        except Malformed as error:
            observed['source'] = {'reason': str(error), 'blockNonce': tx['blockNonce']}
        else:
            executed = coordinates['hash'] == tx['blockHash'] and len(rows) == 1 and \
                rows[0]['miniblockHash'] == tx['miniblockHash'] and rows[0]['miniblockSource'] == src and \
                rows[0]['miniblockDestination'] == dst
            observed['source'] = {'shard': src, 'nonce': coordinates['nonce'], 'round': coordinates['round'],
                                  'hash': coordinates['hash'], 'miniblockHash': tx['miniblockHash'],
                                  'rows': len(rows), 'status': tx.get('status')}
    dtx = chain.transaction(destination_port, h)
    completed = unknown = False
    if dtx is None:
        observed['destination'] = {'reason': 'destination transaction read unavailable'}
    elif not isinstance(dtx, dict):
        unknown = True
        observed['destination'] = {'reason': 'destination transaction read malformed'}
    else:
        status = dtx.get('status')
        completed = status in TERMINAL
        observed['destination'] = {'status': status, 'blockNonce': dtx.get('blockNonce'),
                                   'blockHash': dtx.get('blockHash'), 'sourceShard': dtx.get('sourceShard'),
                                   'destinationShard': dtx.get('destinationShard')}
        if 'blockNonce' in dtx or 'blockHash' in dtx:
            try:
                if not uint(dtx.get('blockNonce')) or not hex64(dtx.get('blockHash')):
                    raise Malformed('destination block coordinates incomplete')
                rows = block_rows(chain.block(destination_port, dtx['blockNonce']), dst, dtx['blockNonce'], h)
            except Malformed as error:
                unknown = True
                observed['destination']['reason'] = str(error)
            else:
                completed = completed or any(r['hash'] == h and r['miniblockDestination'] == dst for r in rows)
    if completed:
        return 'destination-completed', observed
    if unknown:
        return 'destination-unknown', observed
    if not executed:
        return 'source-pending', observed
    return ('open' if destination_pending(dtx, src, dst) else 'destination-unknown'), observed


def node_head(chain, node, shard, executed=None):
    """One node's status, its head block coordinates and, when it has it, the block of the executed nonce; None
    when the node does not serve a status of this shard (stopped)."""
    metrics = chain.status(node['port'])
    if not isinstance(metrics, dict) or metrics.get('erd_shard_id') != shard or not uint(metrics.get('erd_nonce')) \
            or not uint(metrics.get('erd_highest_final_nonce')):
        return None
    out = {'nonce': metrics['erd_nonce'], 'final': metrics['erd_highest_final_nonce'], 'head': None,
           'executed': None}
    try:
        out['head'] = block_coordinates(chain.block(node['port'], metrics['erd_nonce']), shard, metrics['erd_nonce'])
    except Malformed as error:
        out['head_reason'] = str(error)
    if executed is not None and metrics['erd_nonce'] >= executed:
        try:
            out['executed'] = block_coordinates(chain.block(node['port'], executed), shard, executed)
        except Malformed as error:
            out['executed_reason'] = str(error)
    return out


def overlap_snapshot(ctx, src, dst, source):
    """Block coordinates of every source and destination node at one moment of a restart; with no executed source
    block yet (source None), the heads only."""
    executed = None if source is None else source['nonce']
    return {'unix': ctx.clock(),
            'source': {n['id']: node_head(ctx.chain, n, src, executed) for n in shard_nodes(ctx.shards, src)},
            'destination': {n['id']: node_head(ctx.chain, n, dst) for n in shard_nodes(ctx.shards, dst)}}


def overlap_holds(snapshot, source, destination, role_id, down):
    """At this moment of a restart (the restarted role down, just before its new start) a live source node held
    the executed source block (same shard, nonce, round, hash), every live destination node's head was below the
    destination execution block (nonce and round), and the restarted role itself served no status. `down` holds the
    destination roles positively stopped at this moment (the restarted role and any role whose restart encloses
    it); every other destination node must serve a readable status of the shard: an unreadable one is never taken
    as stopped and so never escapes the head condition."""
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('source'), dict) or \
            not isinstance(snapshot.get('destination'), dict):
        return False, 'no snapshot'
    want = {k: source[k] for k in ('shard', 'nonce', 'round', 'hash')}
    held = [n for n in snapshot['source'].values()
            if n and n['executed'] and {k: n['executed'][k] for k in want} == want]
    if not held:
        return False, 'no live source node held the executed source block'
    unread = sorted(k for k, n in snapshot['destination'].items() if n is None and k not in down)
    if unread:
        return False, 'a destination node outside the stopped roles served no readable status: %s' % ', '.join(unread)
    live = [n for n in snapshot['destination'].values() if n is not None]
    if not live:
        return False, 'no live destination node'
    if any(n['head'] is None or n['head']['nonce'] >= destination['nonce'] or
           n['head']['round'] >= destination['round'] for n in live):
        return False, 'a destination head had reached the execution block or is unreadable'
    if role_id not in snapshot['destination'] or snapshot['destination'][role_id] is not None:
        return False, 'restarted role still served its status'
    return True, 'held'


class SingleSubmission:
    """The runner session's plan, funding and submission. The funding and the submission can each be called once;
    a second call is refused and counted, so it fails the attempt. close() ends the session process."""

    def __init__(self, select, submit, fund=None, close=None):
        self._select, self._submit, self.calls = select, submit, 0
        self._fund, self._close, self.fund_calls = fund, close, 0

    def select(self):
        return self._select()

    def fund(self, pair):
        self.fund_calls += 1
        if self.fund_calls != 1:
            raise ResendRefused('composed fault funding resend refused')
        return self._fund(pair)

    def submit(self, pair):
        self.calls += 1
        if self.calls != 1:
            raise ResendRefused('composed fault resend refused')
        return self._submit(pair)

    def close(self):
        if self._close is not None:
            self._close()


def valid_submission(sub, pair):
    """The runner's submission record: a 64-hex hash, the planned sender, receiver and shards, and exactly the planned
    value (an integer equal to plan.value, so every later settlement and balance check is bound to the plan)."""
    return (isinstance(sub, dict) and isinstance(sub.get('hash'), str) and rp.HASH.fullmatch(sub['hash'].lower())
            and sub.get('sender') == pair['sender'] and sub.get('receiver') == pair['receiver']
            and sub.get('sourceShard') == pair['sourceShard'] and sub.get('destinationShard') == pair['destinationShard']
            and sub['sourceShard'] != sub['destinationShard']
            and all(type(sub.get(k)) is int and sub[k] >= 0 for k in ('nonce', 'value', 'gasLimit', 'gasPrice'))
            and type(pair.get('value')) is int and sub['value'] == pair['value'])


class ComposedContext(Context):
    """The OP-05 context plus the composed-fault bounds, the genesis and reserved addresses and the restarter's timing
    scope (a restart nested inside another restart's observation keeps each role's own timing record)."""

    def __init__(self, *args, window_seconds=20, poll_seconds=0.25, submit_seconds=20, canonical_seconds=120,
                 fund_seconds=40, genesis=(), reserved=(), timing_scope=contextlib.nullcontext, stop_role=None,
                 **kwargs):
        super().__init__(*args, **kwargs)
        # stop_role(role_id) -> (down, record): the restarter's stop of a role after its failed restart; None: no
        # observation, so a failed validator restart is never shown down (validator_left_down FAIL).
        self.stop_role = stop_role
        self.window_seconds, self.poll_seconds = window_seconds, poll_seconds
        self.submit_seconds, self.canonical_seconds = submit_seconds, canonical_seconds
        self.fund_seconds = fund_seconds
        self.genesis, self.reserved = list(genesis), set(reserved)
        self.timing_scope = timing_scope

    def bound_after_submission(self):
        """Worst case of everything after the submission starts: the submission, the window, two restarts at the
        OP-05 role bound (stop + ready + reload + agreement) and the canonical reconciliation with one more
        agreement; the replacement shutdown has its own reserve in the budget."""
        return (self.submit_seconds + self.window_seconds + 2 * self.role_bound_seconds + self.canonical_seconds +
                self.agreement_seconds)

    def bound_before_funding(self):
        """The funding with its final readback, then everything after the submission."""
        return self.fund_seconds + self.bound_after_submission()


def check_budget(ctx, bound=None):
    return ctx.budget is not None and ctx.role_bound_seconds is not None and \
        ctx.budget.fits(ctx.bound_before_funding() if bound is None else bound)


def composed(ctx, submitter, canonical):
    """The composed fault inside the cap (real-time alarm at its deadline), then the graceful stop of every
    replacement, on success and on failure. Never resubmits: any second submission call, from anywhere, is refused
    and fails the attempt."""
    checks, record = [], {}
    try:
        if ctx.budget is None:
            raise RestartRefused('no sealed budget')
        with ctx.budget.alarm():
            _composed(ctx, submitter, canonical, checks, record)
    except BudgetExceeded as error:
        checks.append(check('budget', False, 'the composed fault ends within the cap',
                            {'reason': str(error), **ctx.budget.evidence()}))
    except ResendRefused as error:
        # After a stop in the validator's observation _composed has already closed single_submission with the
        # refusal (FAIL): the refusal is added to it, never a second check of the same id.
        prior = [c for c in checks if c['id'] == 'single_submission']
        if prior and all(c['status'] == FAIL and isinstance(c.get('observed'), dict) for c in prior):
            for c in prior:
                c['observed'].setdefault('reason', str(error))
        else:
            checks.append(check('single_submission', False, 'exactly one submission, never resent',
                                {'calls': submitter.calls, 'reason': str(error)}))
    except Exception as error:      # recorded with the state reached so far, never an escape
        checks.append(procedure_error('composed fault', error, {'calls': submitter.calls}))
    finally:
        if 'transfer_disposition' not in record:
            record['transfer_disposition'] = interrupted_disposition(record, submitter.calls, checks)
        try:
            submitter.close()           # the runner session (and the fresh key in its memory) ends here
        except Exception as error:
            checks.append(procedure_error('composed fault runner session close', error, {}))
        replacement_shutdown(ctx, checks)
    return checks, record


class Fault:
    """observe(moment) of the destination validator's restart. 'before_stop': the heads, no transfer yet.
    'at_restart' (the validator has exited; its new process is not yet started): the one submission, the window
    and, inside it, the destination observer's restart; then the snapshot just before the validator's new start.
    Errors are caught only where a read happens: a failed window read ends the window (never open) and a failed
    snapshot read is that snapshot's result (it never holds); both are recorded. Any other error (evidence output,
    timing bookkeeping, the submission call, a budget stop, a refused resend) propagates out of the observation, so
    the validator's new process is not started and its restart fails (restart_checked), or the procedure stops.
    The nested observer restart is the observer's own failed check only on RestartRefused or RestartFailed; any
    other error of it stops the procedure (NestedRestartError), the validator never started."""

    def __init__(self, ctx, submitter, pair, source_observer, destination_observer):
        self.ctx, self.submitter, self.pair = ctx, submitter, pair
        self.source_observer, self.destination_observer = source_observer, destination_observer
        self.src, self.dst = pair['sourceShard'], pair['destinationShard']
        self.sub, self.window, self.source, self.observer, self.errors = None, None, None, None, []

    def __call__(self, moment):
        if moment == 'at_restart':
            self.fault()
        return self.snapshot(self.source)

    def snapshot(self, source):
        """overlap_snapshot, a read: its read errors are its recorded result (overlap_holds: 'no snapshot')."""
        try:
            return overlap_snapshot(self.ctx, self.src, self.dst, source)
        except READ_ERRORS as error:
            self.errors.append('snapshot %s: %s' % (type(error).__name__, error))
            return {'error': '%s: %s' % (type(error).__name__, error)}

    def fault(self):
        ctx = self.ctx
        submit_deadline = ctx.clock() + ctx.submit_seconds
        # Ambiguous until its reply is read: recorded before the call, so that whatever the call raises the
        # submission is resolved read-only afterwards (unhashed_disposition), never resent. The runner returns its
        # own reply failures as {'error': ...}; anything it raises propagates.
        self.sub = {'error': 'submission call did not return'}
        sub = self.submitter.submit(self.pair)
        replied = ctx.clock()           # after the reply: a late reply is recorded, never a window
        self.sub = sub
        if not valid_submission(sub, self.pair):
            return
        sub['hash'] = sub['hash'].lower()
        ctx.emit(json.dumps({'kind': 'composed-submitted', 'hash': sub['hash'], 'nonce': sub['nonce']},
                            sort_keys=True))
        if replied > submit_deadline:
            self.window = {'state': 'submit-bound-exceeded',
                           'observed': {'replied_unix': replied, 'deadline_unix': submit_deadline}}
            return
        # Every observation is timestamped after its reads complete; one that completes after the window deadline
        # is never taken, whatever it shows.
        deadline = ctx.clock() + ctx.window_seconds
        while True:
            try:
                state, observed = window_state(ctx.chain, sub, self.source_observer['port'],
                                               self.destination_observer['port'])
            except READ_ERRORS as error:    # the read site: a failed window read is recorded and never an open window
                state, observed = 'read-error', {'error': '%s: %s' % (type(error).__name__, error)}
                self.errors.append('window %s' % observed['error'])
            at = ctx.clock()
            if at > deadline:
                state, observed = 'window-bound-exceeded', {'observed_unix': at, 'deadline_unix': deadline,
                                                            'late': {'state': state, 'observed': observed}}
            ctx.emit(json.dumps({'kind': 'composed-window', 'state': state, 'observed': observed}, sort_keys=True))
            if state != 'source-pending' or at >= deadline:
                break
            ctx.sleep(min(ctx.poll_seconds, max(0, deadline - ctx.clock())))
        self.window = {'state': state, 'observed': observed}
        if state != 'open':
            return
        self.source = observed['source']
        role_id = self.destination_observer['id']
        source = self.source
        with ctx.timing_scope():
            self.observer = restart_checked(NestedRestart(ctx), role_id, role_id + '.',
                                            observe=lambda moment: self.snapshot(source))


def valid_funding(funding, pair):
    """The runner's funding record without an error: the planned funder, sender and value, a 64-hex hash and integer
    coordinates."""
    return (isinstance(funding, dict) and 'error' not in funding and isinstance(funding.get('hash'), str) and
            rp.HASH.fullmatch(funding['hash'].lower()) is not None and funding.get('funder') == pair['funder'] and
            funding.get('sender') == pair['sender'] and funding.get('value') == pair['fundValue'] and
            all(type(funding.get(k)) is int and funding[k] >= 0 for k in ('nonce', 'gasLimit', 'gasPrice')))


def funding_settled(ctx, pair, funding, port, deadline):
    """Read-only, on the source observer, until the deadline: the funding hash executed with status success in a
    block at or below the observer's highest final nonce, that block's coordinates equal the transaction's, and the
    block holds exactly one row of the hash: funder to sender, the planned value, inside the source shard."""
    src, h = pair['sourceShard'], funding['hash']
    last = None
    while True:
        status = ctx.chain.status(port)
        tx = ctx.chain.transaction(port, h)
        final = status.get('erd_highest_final_nonce') if isinstance(status, dict) else None
        last = {'final': final, 'status': tx.get('status') if isinstance(tx, dict) else None,
                'blockNonce': tx.get('blockNonce') if isinstance(tx, dict) else None}
        if isinstance(tx, dict) and tx.get('status') == 'success' and uint(final) and uint(tx.get('blockNonce')) and \
                0 < tx['blockNonce'] <= final and hex64(tx.get('blockHash')) and hex64(tx.get('miniblockHash')):
            try:
                block = ctx.chain.block(port, tx['blockNonce'])
                coordinates = block_coordinates(block, src, tx['blockNonce'])
                rows = [r for r in block_rows(block, src, tx['blockNonce'], h) if r['hash'] == h]
            except Malformed as error:
                return False, dict(last, reason=str(error))
            at = ctx.clock()            # after the block read: a readback completed after the bound is refused
            ok = coordinates['hash'] == tx['blockHash'] and len(rows) == 1 and \
                rows[0]['sender'] == pair['funder'] and rows[0]['receiver'] == pair['sender'] and \
                rows[0]['value'] == str(pair['fundValue']) and rows[0]['miniblockHash'] == tx['miniblockHash'] and \
                rows[0]['miniblockSource'] == src and rows[0]['miniblockDestination'] == src
            out = dict(last, block={k: coordinates[k] for k in ('shard', 'nonce', 'round', 'hash')}, rows=rows,
                       observed_unix=at, deadline_unix=deadline)
            if at > deadline:
                return False, dict(out, reason='funding readback completed after the bound')
            return ok, out
        if ctx.clock() >= deadline:
            return False, dict(last, reason='funding not final on the source observer within the bound')
        ctx.sleep(min(ctx.poll_seconds, max(0, deadline - ctx.clock())))


def funding_disposition(ctx, pair, funding, port, record, checks):
    """Runbook OP-09 for a funding that did not pass (an invalid, ambiguous or late reply, or a call that raised):
    resolved read-only on the source observer within one fund bound (clipped to the cap), never resent. With a
    64-hex hash in the reply, its final readback (funding_settled). Without one, the rows to the fresh sender in the
    source shard's final blocks after the pre-funding final nonce: exactly one row, from the funder with the planned
    value inside the source shard, recovers the hash, which is then read back. Anything else is a precise continuing
    disposition. Recorded as funding_disposition."""
    src = pair['sourceShard']
    deadline = ctx.clock() + (ctx.fund_seconds if ctx.budget is None else ctx.budget.clip(ctx.fund_seconds))
    out = {}
    try:
        h = funding.get('hash') if isinstance(funding, dict) else None
        h = h.lower() if isinstance(h, str) and rp.HASH.fullmatch(h.lower()) else None
        if h is None:
            last = None
            while True:
                final = (ctx.chain.status(port) or {}).get('erd_highest_final_nonce')
                rows, info = scan(ctx.chain, port, src, record['funding_start_final'] + 1, final, None,
                                  {pair['sender']}) if uint(final) else (None, {'reason': 'source final unreadable'})
                at = ctx.clock()    # after the reads: a scan completed after the bound is never taken
                last = {'final': final, 'scan': info, 'rows': rows, 'observed_unix': at, 'deadline_unix': deadline}
                if at > deadline:
                    last['late'] = True
                    break
                if (rows and any(r['receiver'] == pair['sender'] for r in rows)) or at >= deadline:
                    break
                ctx.sleep(min(ctx.poll_seconds, max(0, deadline - ctx.clock())))
            out.update(last)
            received = [r for r in last['rows'] or [] if r['receiver'] == pair['sender']]
            matching = [r for r in received if r['sender'] == pair['funder'] and r['value'] == str(pair['fundValue'])
                        and r['miniblockSource'] == src and r['miniblockDestination'] == src]
            if last.get('late'):
                out['disposition'] = 'continuing: the source final blocks were read only after the bound; never resent'
            elif last['rows'] is None:
                out['disposition'] = 'continuing: the source final blocks are unreadable within the bound; never resent'
            elif not received:
                out['disposition'] = ('continuing: no row to the fresh sender up to source final nonce %s; the funding '
                                      'may still be pending; never resent' % final)
            elif len(received) == 1 and len(matching) == 1:
                h = out['recovered_hash'] = matching[0]['hash'].lower()
            else:
                out['disposition'] = ('continuing: %d row(s) to the fresh sender, %d matching the funding; no single '
                                      'funding; never resent' % (len(received), len(matching)))
        if h is not None:
            ok, settled = funding_settled(ctx, pair, {'hash': h}, port, deadline)
            out.update(hash=h, settled=ok, settlement=settled, disposition=(
                'settled: the funding executed under hash %s; no transfer was submitted' % h if ok else
                'continuing: the funding hash %s is not settled within the bound; never resent' % h))
    except ProcedureStop:            # the cap: never a failed read
        raise
    except Exception as error:
        out['disposition'] = ('continuing: the read-only funding disposition did not complete (%s: %s); never resent'
                              % (type(error).__name__, error))
    record['funding_disposition'] = out
    checks.append(check('funding_disposition', out.get('settled') is True, 'the funding that did not pass is resolved '
                        'read-only: settled under its hash, or its precise continuing state is recorded', out))


def interrupted_disposition(record, calls, checks):
    """The transfer's disposition when the procedure ended before its read-only reconciliation completed (the cap,
    or an error outside every read site): precise from what was recorded, never a resend. With a recorded original
    hash that hash continues; with an ambiguous reply the submission is undetermined; with no call nothing was sent.
    The funding, when it was sent, is recorded with it."""
    sub = record.get('submission')
    # Every ending is named: a check's reason or error, else its condition; never an empty entry.
    reason = [c['observed'].get('reason') or c['observed'].get('error') or c.get('condition') for c in checks
              if c['id'] in ('budget', 'procedure_error', 'single_submission') and c['status'] == FAIL and
              isinstance(c.get('observed'), dict)]
    if isinstance(record.get('stopped'), dict):        # a stop in the validator's observation that ended it too
        reason.append(record['stopped'].get('error') or record['stopped'].get('validator_state'))
    reason = [r for r in reason if r]
    out = {'calls': calls, 'reconciliation': 'not completed', 'ended_by': reason or None,
           'funding': (record.get('funding') or {}).get('hash') if isinstance(record.get('funding'), dict) else None,
           'funding_disposition': (record.get('funding_disposition') or {}).get('disposition')
           if isinstance(record.get('funding_disposition'), dict) else None}
    if calls == 0:
        out.update(reconciliation='not needed', disposition='no submission made: nothing to reconcile')
    elif isinstance(sub, dict) and isinstance(sub.get('hash'), str) and rp.HASH.fullmatch(sub['hash'].lower()):
        out.update(hash=sub['hash'].lower(), disposition='continuing: the original hash %s is recorded; its read-only '
                   'reconciliation did not complete before the procedure ended; never resent' % sub['hash'].lower())
    else:
        out.update(submission=sub, disposition='continuing: the submission reply is ambiguous (%s) and its read-only '
                   'disposition did not complete before the procedure ended; never resent'
                   % ((sub or {}).get('error') if isinstance(sub, dict) else 'not recorded'))
    return out


def _composed(ctx, submitter, canonical, checks, record):
    try:
        pair = submitter.select()
    except RestartRefused as error:   # e.g. the runner planned no fresh pair
        checks.append(check('pair_eligibility', False, 'the ordinary runner plans a genesis funder and a fresh '
                            'cross-shard pair', {'reason': str(error)}))
        return
    src, dst = pair['sourceShard'], pair['destinationShard']
    if src == dst or src not in ctx.shards or dst not in ctx.shards or src == META or dst == META:
        checks.append(check('pair', False, 'sender and receiver are user accounts in two different execution '
                            'shards', pair))
        return
    lacking = [name for name, present in (('source observer', ctx.shards[src].get('observers')),
                                          ('destination observer', ctx.shards[dst].get('observers')),
                                          ('destination validator', ctx.shards[dst].get('validators')))
               if not present]
    if lacking:
        checks.append(check('topology', False, 'a source observer, a destination observer and a destination '
                            'validator are sealed and serving', {'lacking': lacking}))
        return
    reserved = ctx.reserved
    checks.append(check('pair_eligibility',
                        pair['sender'] not in reserved and pair['receiver'] not in reserved and
                        pair['sender'] != pair['receiver'] and pair['funder'] in ctx.genesis and
                        type(pair.get('fundValue')) is int and pair['fundValue'] > 0 and
                        type(pair.get('value')) is int and 0 < pair['value'] < pair['fundValue'],
                        'sender and receiver are fresh run-time addresses with no genesis, staking, delegation or '
                        'reward role (no genesis account, no address named in nodesSetup.json, economics.toml, '
                        'systemSmartContractsConfig.toml or genesisSmartContracts.json); the funder is a genesis '
                        'account; the planned value is positive and below the funded value', {'pair': pair,
                                                                    'reserved_addresses': len(reserved)}))
    if checks[-1]['status'] != PASS:
        return
    source_observer = ctx.shards[src]['observers'][0]
    destination_observer = ctx.shards[dst]['observers'][0]
    destination_validator = ctx.shards[dst]['validators'][0]
    try:
        ctx.check_roles([destination_validator['id'], destination_observer['id']])
    except RestartRefused as error:
        checks.append(check('roles', False, 'both destination roles have their sealed working directory, ./node, '
                            'main config and persisted operands before the funding', {'reason': str(error)}))
        return
    need = ctx.bound_before_funding() if ctx.role_bound_seconds is not None else None
    checks.append(check('budget', check_budget(ctx), 'the worst-case bound of the funding with its final readback '
                        'and everything after the submission (submit + window + two restarts at the OP-05 role bound '
                        '+ canonical + agreement) fits the remaining cap before the funding',
                        {'bound_seconds': need, **ctx.budget.evidence()}))
    if checks[-1]['status'] != PASS:
        return
    # The source shard's final nonce before the funding: where a read-only funding disposition begins.
    before = ctx.chain.status(source_observer['port'])
    if not isinstance(before, dict) or not uint(before.get('erd_highest_final_nonce')):
        checks.append(check('preconditions', False, 'the source observer final nonce is readable before the funding',
                            {'status': before}))
        return
    record['funding_start_final'] = before['erd_highest_final_nonce']
    # The one funding transfer, then its read-only final readback, both within fund_seconds.
    deadline = ctx.clock() + ctx.fund_seconds
    # Ambiguous until its reply is read: recorded before the call, never retried. The runner returns its own reply
    # failures as {'error': ...}; anything the call raises is resolved read-only (funding_disposition) and then
    # propagates (a failed procedure; nothing more is sent). The cap leaves no time for it (interrupted_disposition).
    record['funding'] = {'error': 'funding call did not return'}
    try:
        funding = submitter.fund(pair)
    except BudgetExceeded:
        raise
    except Exception:
        funding_disposition(ctx, pair, record['funding'], source_observer['port'], record, checks)
        raise
    replied = ctx.clock()           # after the reply: a reply after the bound is refused, whatever it holds
    record['funding'] = funding
    if not valid_funding(funding, pair):
        checks.append(check('funding', False, 'one ordinary same-shard transfer from the genesis funder to the fresh '
                            'sender, sent once', {'funding': funding}))
        funding_disposition(ctx, pair, funding, source_observer['port'], record, checks)
        return
    if replied > deadline:
        checks.append(check('funding', False, 'the funding reply arrives within its sealed bound',
                            {'funding': funding, 'replied_unix': replied, 'deadline_unix': deadline}))
        funding_disposition(ctx, pair, funding, source_observer['port'], record, checks)
        return
    funding['hash'] = funding['hash'].lower()
    try:
        ok, settled = funding_settled(ctx, pair, funding, source_observer['port'], deadline)
    except ProcedureStop:            # the cap: no time is left (interrupted_disposition)
        raise
    except Exception as error:      # a readback that raised: resolved read-only under its hash, never resent
        checks.append(check('funding', False, 'the funding is read back on the source observer',
                            {'funding': funding, 'readback_error': '%s: %s' % (type(error).__name__, error)}))
        funding_disposition(ctx, pair, funding, source_observer['port'], record, checks)
        return
    record['funding_settlement'] = settled
    checks.append(check('funding', ok, 'the funding executed with status success in one row (funder to sender, the '
                        'planned value, inside the source shard) of a source block at or below the source observer\'s '
                        'highest final nonce, read back before the destination validator stops',
                        {'funding': funding, 'settlement': settled}))
    if not ok:                      # its read-only readback is its disposition: continuing, never resent
        record['funding_disposition'] = {'hash': funding['hash'], 'settled': False, 'settlement': settled,
                                         'disposition': 'continuing: the funding hash %s is not settled within its '
                                         'bound; never resent' % funding['hash']}
        return
    start = {'source': ctx.chain.status(source_observer['port']),
             'destination': ctx.chain.status(destination_observer['port'])}
    if not all(isinstance(s, dict) and uint(s.get('erd_highest_final_nonce')) for s in start.values()) or \
            start['source']['erd_highest_final_nonce'] < settled['block']['nonce']:
        checks.append(check('preconditions', False, 'observer final nonces readable before submission, the source '
                            'one at or above the funding block', {'status': start, 'funding_block': settled['block']}))
        return
    # Before-state at exactly the final nonce where the scanned ranges begin; exact for fresh accounts.
    sender0 = account_at(ctx.chain, source_observer['port'], pair['sender'], start['source']['erd_highest_final_nonce'])
    receiver0 = account_at(ctx.chain, destination_observer['port'], pair['receiver'],
                           start['destination']['erd_highest_final_nonce'])
    if sender0 is None or receiver0 is None:
        checks.append(check('preconditions', False, 'both accounts readable at the pre-submission final nonces',
                            {'status': start, 'sender': sender0, 'receiver': receiver0}))
        return
    checks.append(check('pre_state', sender0['nonce'] == 0 and sender0['balance'] == str(pair['fundValue']) and
                        receiver0['nonce'] == 0 and receiver0['balance'] == '0',
                        'exact pre-state at the pre-submission final nonces: sender nonce 0 holding exactly the '
                        'funded value, receiver nonce 0 with balance 0',
                        {'sender': sender0, 'receiver': receiver0, 'fundValue': str(pair['fundValue'])}))
    if checks[-1]['status'] != PASS:
        return
    record.update(pair=pair, start=start, sender_before=sender0, receiver_before=receiver0)
    fault = Fault(ctx, submitter, pair, source_observer, destination_observer)
    restarted, validator, stopped = [], None, None
    try:
        validator_checks, validator = restart_checked(ctx, destination_validator['id'],
                                                      destination_validator['id'] + '.', observe=fault)
    except BudgetExceeded:
        raise                       # the cap: no time is left for anything but the recorded disposition
    except Exception as error:
        # Anything else that ends the validator's restart_checked: a procedure stop from inside its observation (a
        # nested-restart error, a refused resend), raised before its new process starts, so it stays down until the
        # run ends; or an unexpected error of restart_checked itself (role-local refusals and failures are already
        # its checks). After a submission the read-only reconciliation (Runbook OP-09) still runs within the
        # remaining cap; then the error propagates unchanged (composed records it).
        stopped = error
        down = isinstance(error, ProcedureStop)
        validator_checks = [not_run(destination_validator['id'] + '.persisted_store_validated', 'the destination '
                                    'validator is restarted with the persisted start-up', '%s in its restart (%s)%s'
                                    % ('procedure stopped' if down else 'unexpected error', type(error).__name__,
                                       '; the validator is left down' if down else ''))]
        record['stopped'] = {'error': '%s: %s' % (type(error).__name__, error),
                             **({'validator_left_down': destination_validator['id']} if down else
                                {'validator_state': 'not established: the error arose in its restart check'})}
    finally:
        record.update(submission=fault.sub, window=fault.window, fault_errors=fault.errors)
    if fault.sub is None:        # refused or failed before the at_restart moment: nothing was submitted
        checks.extend(validator_checks)
        if stopped is not None:
            raise stopped
        return
    # A submission was made. When the validator's restart ended in failure (an error, or any of its restart checks
    # not passed: a start refused, not ready, not the wrapped persisted start, or its reload from the persisted store
    # not shown), it stays down while the accepted work is resolved read-only (Runbook OP-09): its replacement, if one
    # was started, is stopped first.
    if stopped is not None or any(c['status'] != PASS for c in validator_checks):
        leave_down(ctx, destination_validator['id'], checks, record)
    if not valid_submission(fault.sub, pair):
        checks.extend(validator_checks)
        checks.append(check('single_submission', False, 'exactly one submission with a 64-hex hash',
                            {'calls': submitter.calls, 'submission': fault.sub}))
        # Accepted or ambiguous work is resolved read-only (Runbook OP-09), never resent.
        try:
            unhashed_disposition(ctx, pair, start, sender0, canonical, checks, record)
        except ProcedureStop:            # the cap, a refused resend or a nested-restart stop: never a failed read
            raise
        except Exception as error:
            checks.append(procedure_error('composed fault unhashed disposition', error, {}))
        if 'submission_disposition' not in record:
            record['submission_disposition'] = {
                'disposition': 'continuing: the read-only disposition did not complete; never resent'}
        record['transfer_disposition'] = record['submission_disposition']
        if stopped is not None:
            raise stopped
        return
    sub = fault.sub
    opened = fault.window is not None and fault.window['state'] == 'open'
    observer_id = destination_observer['id']
    try:
        record_restarts(checks, record, fault, opened, observer_id, stopped, validator_checks, validator, restarted)
    except ProcedureStop:            # the cap: never a failed record
        raise
    except Exception as error:      # an error in these records never skips the read-only reconciliation
        checks.append(procedure_error('composed fault restart records', error, {}))
    record['restarts'] = restarted
    # Read-only reconciliation on every path after an accepted submission: success, missed or unreadable window,
    # refused or failed restart, a procedure stop in the observation, or an unexpected error.
    try:
        reconcile(ctx, sub, pair, start, fault.source, opened, observer_id, destination_validator['id'], restarted,
                  canonical, checks, record)
    except ProcedureStop:            # the cap, a refused resend or a nested-restart stop: never a failed read
        raise
    except Exception as error:
        checks.append(procedure_error('composed fault reconciliation', error, {}))
    transfer_disposition(checks, record, sub['hash'])
    resend = stopped if isinstance(stopped, ResendRefused) else None
    checks.append(check('single_submission', submitter.calls == 1 and resend is None,
                        'exactly one submission, never resent',
                        {'calls': submitter.calls, **({'reason': str(resend)} if resend is not None else {})}))
    if stopped is not None:
        raise stopped


def leave_down(ctx, role_id, checks, record):
    """The destination validator after its failed restart: stopped through the restarter (stop_role) and down only on
    its positive observations (every replacement wrapper exited, no running process of the role). Recorded as
    validator_left_down before the read-only reconciliation; an observation that fails or is unavailable is a FAIL,
    never taken as down. Nothing is restarted."""
    try:
        if ctx.stop_role is None:
            raise LookupError('no stop observation available')
        down, observed = ctx.stop_role(role_id)
    except ProcedureStop:            # the cap: never a failed stop
        raise
    except Exception as error:
        down, observed = False, {'error': '%s: %s' % (type(error).__name__, error)}
    record['validator_down'] = dict(observed, role=role_id, down=down is True)
    stopped = record.get('stopped')
    if isinstance(stopped, dict):
        if down is True:
            stopped.pop('validator_state', None)
            stopped['validator_left_down'] = role_id
        else:
            stopped.pop('validator_left_down', None)
            stopped['validator_state'] = 'not established: its replacement was not shown stopped'
    checks.append(check('validator_left_down', down is True, 'after a failed restart the destination validator is '
                        'down before the read-only reconciliation: every replacement started for it stopped and no '
                        'process of the role running', record['validator_down']))


def record_restarts(checks, record, fault, opened, observer_id, stopped, validator_checks, validator, restarted):
    """The window check and both roles' restart checks after a hashed submission; the restarted roles' evidence is
    appended to `restarted` for the reconciliation."""
    if opened:
        checks.append(check('window', True, 'source executed and destination positively observed as not executed, '
                            'within the window bound, while the destination validator was down',
                            fault.window['observed']))
    else:
        state = (fault.window or {}).get('state')
        reason = {'destination-completed': 'window missed',
                  'destination-unknown': 'destination not positively observed as not executed (unavailable, failed '
                                         'or malformed read, or another status)',
                  'submit-bound-exceeded': 'submission reply after its sealed bound',
                  'window-bound-exceeded': 'window observation completed after its sealed bound',
                  'read-error': 'window read failed: %s' % fault.errors,
                  None: 'window not observed: %s' % (fault.errors or 'no observation')}.get(state, 'window not observed')
        checks.append(check('window', False, 'source executed and destination positively observed as not executed, '
                            'within the window bound, while the destination validator was down',
                            {**((fault.window or {}).get('observed') or {}), 'reason': reason, 'state': state}))
    if fault.observer is None and opened and stopped is not None:
        checks.append(check(observer_id + '.persisted_store_validated', False, 'the destination observer is restarted '
                            'inside the window', {'reason': 'its restart ended the procedure', **record['stopped']}))
    elif fault.observer is None:
        checks.append(not_run(observer_id + '.persisted_store_validated', 'the destination observer is restarted '
                              'inside the window', 'window not open' if not opened else 'restart not reached'))
    else:
        observer_checks, observer = fault.observer
        checks.extend(observer_checks)
        if observer is not None:
            restarted.append(observer)
    checks.extend(validator_checks)
    if validator is not None:
        restarted.append(validator)


def transfer_disposition(checks, record, tx_hash):
    """The recorded outcome of the original transfer after its read-only reconciliation (Runbook OP-09): settled
    under the original hash, or a precise continuing disposition; never a resend."""
    status = {c['id']: c['status'] for c in checks}
    settled = status.get('canonical_completion') == PASS and status.get('single_settlement') == PASS
    record['transfer_disposition'] = {
        'hash': tx_hash, 'canonical_completion': status.get('canonical_completion'),
        'single_settlement': status.get('single_settlement'),
        'disposition': 'settled under the original hash' if settled else
        'continuing: the original hash is not settled in the observed final ranges; never resent'}
    checks.append(check('transfer_disposition', settled, 'the original transfer is resolved read-only: canonical '
                        'completion and one settlement under the original hash', record['transfer_disposition']))


def account_at(chain, port, address, nonce):
    """The account at exactly one final block nonce, with validated coordinates, or None."""
    return account_coordinates(chain.account(port, address, nonce), address, nonce)


def settlement_row_holds(row, sub, shard, coordinates=None):
    """One row of the original hash in `shard`: the submitted sender, receiver and value, the submitted shards on
    its miniblock and, for the source leg, the block coordinates observed when the window opened."""
    ok = row['hash'] == sub['hash'] and row['shard'] == shard and row['sender'] == sub['sender'] and \
        row['receiver'] == sub['receiver'] and row['value'] == str(sub['value']) and \
        row['miniblockSource'] == sub['sourceShard'] and row['miniblockDestination'] == sub['destinationShard']
    if coordinates is not None:
        ok = ok and (row['shard'], row['blockNonce'], row['blockRound'], row['blockHash']) == \
            (coordinates['shard'], coordinates['nonce'], coordinates['round'], coordinates['hash'])
    return ok


def serving_node(ctx, shard, preferred):
    """The preferred node when it serves this shard's status, else the first sealed node of the shard that does."""
    for node in [preferred] + [n for n in shard_nodes(ctx.shards, shard) if n is not preferred]:
        metrics = ctx.chain.status(node['port'])
        if isinstance(metrics, dict) and metrics.get('erd_shard_id') == shard and \
                uint(metrics.get('erd_highest_final_nonce')):
            return node, metrics['erd_highest_final_nonce']
    return None, None


def unhashed_disposition(ctx, pair, start, sender0, canonical, checks, record):
    """No hash came back: resolve read-only what was accepted. Within the window bound, scan the source shard's final
    blocks from the pre-submission final nonce for rows sent by the sender and read the sender nonce at the final
    nonce. One matching row with the sender nonce advanced once recovers the original hash, which is then resolved
    canonically and on the destination shard. Only a settled original transfer passes; every other state is a precise
    continuing disposition. Never a resend."""
    src, dst = pair['sourceShard'], pair['destinationShard']
    observer = ctx.shards[src]['observers'][0]
    deadline, last = ctx.clock() + ctx.window_seconds, None
    while True:
        node, final = serving_node(ctx, src, observer)
        if node is not None:
            rows, info = scan(ctx.chain, node['port'], src, start['source']['erd_highest_final_nonce'] + 1, final,
                              None, {pair['sender']})
            sender = account_at(ctx.chain, node['port'], pair['sender'], final)
            last = {'node': node['id'], 'final': final, 'rows': rows, 'scan': info, 'sender_after': sender}
        at = ctx.clock()                # after the reads: a read completed after the bound is never taken
        if at > deadline:
            last = {'reason': 'source read completed after the window bound', 'observed_unix': at,
                    'deadline_unix': deadline, 'late': last}
            break
        if last is not None and last['rows'] is not None and last['sender_after'] is not None and \
                (last['rows'] or last['sender_after']['nonce'] != sender0['nonce']):
            break
        if at >= deadline:
            break
        ctx.sleep(min(ctx.poll_seconds, max(0, deadline - ctx.clock())))
    settled = False
    if last is not None and 'late' in last:
        disposition = 'continuing: source shard final state read only after the bound; never resent'
    elif last is None or last['rows'] is None or last['sender_after'] is None:
        disposition = 'continuing: source shard final state unreadable within the bound; never resent'
    else:
        sent = [r for r in last['rows'] if r['sender'] == pair['sender']]
        moved = last['sender_after']['nonce'] - sender0['nonce']
        matching = [r for r in sent if r['receiver'] == pair['receiver'] and r['value'] == str(pair['value']) and
                    r['miniblockSource'] == src and r['miniblockDestination'] == dst]
        if not sent and moved == 0:
            disposition = ('continuing: not consumed at source final nonce %d; the original may still be pending; '
                           'never resent' % last['final'])
        elif len(sent) == 1 and len(matching) == 1 and moved == 1:
            recovered = {'hash': matching[0]['hash'], 'nonce': sender0['nonce'], 'sender': pair['sender'],
                         'receiver': pair['receiver'], 'value': pair['value'], 'sourceShard': src,
                         'destinationShard': dst}
            last['recovered_hash'] = recovered['hash']
            last['canonical'] = canonical_read(ctx, canonical, recovered)
            dst_node, dst_final = serving_node(ctx, dst, ctx.shards[dst]['observers'][0])
            dst_rows, dst_scan = (None, {'reason': 'no serving node'}) if dst_node is None else scan(
                ctx.chain, dst_node['port'], dst, start['destination']['erd_highest_final_nonce'] + 1, dst_final,
                recovered['hash'], {pair['receiver']})
            mine = [r for r in dst_rows or [] if r['hash'] == recovered['hash']]
            last.update(destination_final=dst_final, destination_rows=mine, destination_scan=dst_scan)
            # The recovered source row (matching: planned parties, value and shards) and the one destination row
            # are the planned transfer.
            settled = isinstance(last['canonical'], dict) and last['canonical'].get('status') == PASS and \
                last['canonical'].get('hash') == recovered['hash'] and len(mine) == 1 and \
                settlement_row_holds(mine[0], recovered, dst)
            disposition = ('settled: the original transfer recovered as hash %s from its source row, with canonical '
                           'completion and one destination row, both with the planned value' % recovered['hash']
                           if settled else
                           'continuing: accepted at source under hash %s; destination leg not settled at final '
                           'nonce %s; never resent' % (recovered['hash'], dst_final))
        else:
            disposition = ('continuing: %d sender row(s), %d matching the pair, sender nonce advanced by %d; no '
                           'single original transfer; never resent' % (len(sent), len(matching), moved))
    record['submission_disposition'] = {'disposition': disposition, **(last or {})}
    checks.append(check('submission_disposition', settled, 'the unhashed submission is resolved read-only to a '
                        'settled original transfer; otherwise its precise continuing state is recorded',
                        record['submission_disposition']))


def canonical_read(ctx, canonical, sub):
    """The existing canonical observation within canonical_seconds, timestamped after it returns: a result that
    completed after the bound is FAIL whatever it holds; an exception or timeout is its failed result, never an
    escape and never a pass."""
    deadline = ctx.clock() + ctx.canonical_seconds
    try:
        result = canonical(sub)
    except ProcedureStop:            # the cap, a refused resend or a nested-restart stop: never a failed read
        raise
    except Exception as error:
        return {'status': FAIL, 'hash': None, 'error': type(error).__name__ + ': ' + str(error)}
    at = ctx.clock()
    if at > deadline:
        return {'status': FAIL, 'hash': None, 'reason': 'canonical reconciliation completed after its sealed bound',
                'observed_unix': at, 'deadline_unix': deadline, 'late': result}
    return result


def reconcile(ctx, sub, pair, start, source, opened, observer_id, validator_id, restarted, canonical, checks,
              record):
    """The read-only reconciliation of the original hash: canonical completion, single settlement, the in-flight
    overlap (when the window opened), no other balance change, sender nonce, balances and head agreement at or
    above the destination execution block. Reads go to the sealed observers, or to another serving node of the
    shard when an observer is down."""
    src, dst, h = pair['sourceShard'], pair['destinationShard'], sub['hash']
    result = canonical_read(ctx, canonical, sub)
    checks.append(check('canonical_completion', isinstance(result, dict) and result.get('status') == PASS and
                        result.get('hash') == h,
                        'existing observeOrdinary and observeOrdinaryCanonical reach a final, notarized source and '
                        'destination leg under the original hash', result))
    src_node, src_final = serving_node(ctx, src, ctx.shards[src]['observers'][0])
    dst_node, dst_final = serving_node(ctx, dst, ctx.shards[dst]['observers'][0])
    record['reconciliation_nodes'] = {'source': src_node and src_node['id'], 'destination': dst_node and dst_node['id']}
    src_rows = dst_rows = None
    if src_node is not None and dst_node is not None:
        # From the first nonce above the final block seen before submission, through the final block now.
        src_rows, src_scan = scan(ctx.chain, src_node['port'], src, start['source']['erd_highest_final_nonce'] + 1,
                                  src_final, h, {pair['sender']})
        dst_rows, dst_scan = scan(ctx.chain, dst_node['port'], dst,
                                  start['destination']['erd_highest_final_nonce'] + 1, dst_final, h,
                                  {pair['receiver']})
    else:
        src_scan = dst_scan = {'reason': 'no serving node', 'source': src_final, 'destination': dst_final}
    destination = None
    if src_rows is None or dst_rows is None:
        checks.append(check('single_settlement', False, 'exactly one source and one destination execution row',
                            {'source_scan': src_scan, 'destination_scan': dst_scan}))
    else:
        mine_src = [r for r in src_rows if r['hash'] == h]
        mine_dst = [r for r in dst_rows if r['hash'] == h]
        others = [r for r in src_rows if r['sender'] == pair['sender'] and r['hash'] != h]
        changes = [r for r in src_rows + dst_rows if r['hash'] != h]
        record['other_balance_rows'] = changes
        ok = sub['value'] == pair['value'] and len(mine_src) == 1 and len(mine_dst) == 1 and \
            settlement_row_holds(mine_src[0], sub, src, source) and settlement_row_holds(mine_dst[0], sub, dst)
        checks.append(check('single_settlement', ok,
                            'exactly one source-shard row (at the block coordinates of the window when it opened) and '
                            'one destination-shard row for the original hash, with the submitted sender, receiver, '
                            'shards and the planned value, in the observed final ranges (no duplicate completion)',
                            {'source': mine_src, 'destination': mine_dst, 'source_scan': src_scan,
                             'destination_scan': dst_scan, 'planned_value': pair['value']}))
        record['other_sender_rows'] = others
        if ok:
            row = mine_dst[0]
            destination = {'shard': row['shard'], 'nonce': row['blockNonce'], 'round': row['blockRound'],
                           'hash': row['blockHash']}
    if opened:
        # The moments at which each restarted role was down with its new process not yet started: the observer's
        # restart and, after it, the validator's. In flight at both, the destination executed only after both.
        by_role = {e['role']: e for e in restarted}
        moments = {}
        # Positively stopped at each moment: the observer's restart runs inside the validator's (its exit observed).
        for role_id, down in ((observer_id, {observer_id, validator_id}), (validator_id, {validator_id})):
            snapshot = ((by_role.get(role_id) or {}).get('overlap') or {}).get('at_restart')
            moments[role_id + '.at_restart'] = (
                (False, 'role not restarted') if role_id not in by_role else
                overlap_holds(snapshot, source, destination, role_id, down) if destination else
                (False, 'destination execution block not established'))
        checks.append(check('maintenance_overlap', len(by_role) == 2 and all(ok for ok, _ in moments.values()),
                            'at the restart of the destination observer and then of the destination validator (each '
                            'down, its new process not yet started), a live source node held the executed source '
                            'block and every live destination head was below the destination execution block',
                            {'source': source, 'destination': destination, 'restarted': sorted(by_role),
                             'moments': {k: v[1] for k, v in moments.items()},
                             'snapshots': {e['role']: e.get('overlap') for e in restarted}}))
    changes = record.get('other_balance_rows')
    checks.append(check('no_other_balance_change', changes == [],
                        'no reward, result or other transaction to or from either account in the scanned final '
                        'ranges besides the original hash', {'rows': changes}))
    # After-state at exactly the final nonces where the scanned ranges end.
    sender1 = account_at(ctx.chain, src_node['port'], pair['sender'], src_final) if src_node else None
    receiver1 = account_at(ctx.chain, dst_node['port'], pair['receiver'], dst_final) if dst_node else None
    s0, r0 = record['sender_before'], record['receiver_before']
    s1, r1 = sender1 or {}, receiver1 or {}
    other_rows = record.get('other_sender_rows')
    checks.append(check('sender_nonce', sub['nonce'] == s0.get('nonce') and s1.get('nonce') == s0.get('nonce', -2) + 1
                        and other_rows == [],
                        'transaction nonce equals the sender nonce before submission, the sender nonce advanced '
                        'exactly once, and no other sender transaction is in the scanned source range',
                        {'before': s0.get('nonce'), 'transaction': sub['nonce'], 'after': s1.get('nonce'),
                         'other_sender_rows': other_rows}))
    fee = sub['gasLimit'] * sub['gasPrice']
    try:
        balances = {'sender_before': int(s0['balance']), 'sender_after': int(s1['balance']),
                    'receiver_before': int(r0['balance']), 'receiver_after': int(r1['balance'])}
    except (KeyError, TypeError, ValueError):
        balances = None
    value = pair['value']
    checks.append(check('balances', balances is not None and
                        balances['sender_after'] == balances['sender_before'] - value - fee and
                        balances['receiver_after'] == balances['receiver_before'] + value,
                        'sender debited the planned value + gasLimit*gasPrice and receiver credited the planned '
                        'value, exactly', {'balances': balances, 'value': value, 'submitted_value': sub['value'],
                                           'fee': fee}))
    # After recovery every destination node, both restarted roles included, is final at or above the destination
    # execution block, not syncing, with equal block coordinates and receiver account at the common final nonce.
    above = max([e['status_before']['erd_highest_final_nonce'] for e in restarted] +
                [start['destination']['erd_highest_final_nonce']] +
                ([destination['nonce'] - 1] if destination else []))
    seconds = ctx.agreement_seconds if ctx.budget is None else ctx.budget.clip(ctx.agreement_seconds)
    ok, observed = shard_agreement(ctx.chain, dst, shard_nodes(ctx.shards, dst), above, ctx.clock, ctx.sleep,
                                   seconds, pair['receiver'])
    checks.append(check('head_agreement', ok and destination is not None,
                        'every destination-shard node final above %d (at or above the destination execution block), '
                        'not syncing, with equal block coordinates and receiver account at the common final nonce'
                        % above, observed))


# ---- the sealed ordinary runner (used only by main, inside the admitted session) ----

def runner_rows(command, env, cwd, emit, timeout):
    """The runner's JSON rows and exit; a timeout is exit 'timeout' with the rows it printed, an unstartable runner
    exit 'unavailable'."""
    try:
        done = subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        code, stdout = done.returncode, done.stdout
    except subprocess.TimeoutExpired as error:
        code, stdout = 'timeout', error.stdout or ''
    except OSError as error:
        code, stdout = 'unavailable: ' + type(error).__name__, ''
    # A timeout's partial output is bytes: each line is decoded strictly, and one that is not UTF-8 is kept as
    # runner output, never a row (never decoded with replacement characters).
    pieces = stdout.split(b'\n' if isinstance(stdout, bytes) else '\n')
    rows = []
    for index, piece in enumerate(pieces):
        last = index == len(pieces) - 1
        if last and not piece:
            break
        if isinstance(piece, bytes):
            try:
                piece = piece.decode('utf-8')
            except UnicodeDecodeError:
                row = {'kind': 'runner-output', 'message': repr(piece), 'undecodable': True}
                emit(json.dumps(row, sort_keys=True))
                rows.append(row)
                continue
        row = parse_row(piece if last else piece + '\n', emit)
        if row is not None:
            rows.append(row)
    return code, rows


def parse_row(line, emit):
    """One complete runner row: a JSON object on a line that ends in its newline. A line without its newline (the
    output of a runner that ended or was cut mid-row) is kept as runner output and is never a row, whatever it
    holds; so is a line that is not JSON."""
    if not line.endswith('\n'):
        row = {'kind': 'runner-output', 'message': line, 'incomplete': True}
    else:
        try:
            row = json.loads(line)
        except ValueError:
            row = {'kind': 'runner-output', 'message': line[:-1]}
    if isinstance(row, dict):
        emit(json.dumps(row, sort_keys=True))
        return row
    return None


class RunnerSession:
    """One ordinary-composed.mjs session process: it holds the fresh sender's key in its memory only. Commands go to
    its stdin; its JSON rows are read from stdout, each wait bounded. close() ends its input, waits a bounded time
    and kills it if it is still running."""

    CLOSE_SECONDS = 5

    def __init__(self, command, env, cwd, emit, popen=subprocess.Popen, clock=time.monotonic):
        self.emit, self.clock = emit, clock
        self.rows, self.exit = [], None
        self.proc = popen(command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.queue = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.queue.put(line)
        finally:
            self.queue.put(None)

    def send(self, line):
        """A command line to the session; False when its input is closed."""
        try:
            self.proc.stdin.write(line + '\n')
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, OSError, ValueError):
            return False

    def until(self, kinds, seconds):
        """Rows until one of `kinds`, a FAIL step, the end of output or the bound: (row or None, rows, reason).
        Each row is timestamped after it is read, parsed and emitted: a row completed after the bound is recorded
        and never taken ('late')."""
        deadline, rows = self.clock() + seconds, []
        while True:
            left = deadline - self.clock()
            if left <= 0:
                return None, rows, 'timeout'
            try:
                line = self.queue.get(timeout=left)
            except queue.Empty:
                return None, rows, 'timeout'
            if line is None:
                self.queue.put(None)
                return None, rows, 'exit'
            row = parse_row(line, self.emit)
            late = self.clock() > deadline
            if row is not None:
                rows.append(row)
                self.rows.append(row)
            if late:
                return None, rows, 'late'
            if row is None:
                continue
            if row.get('kind') in kinds:
                return row, rows, 'row'
            if row.get('kind') == 'ordinary-step' and row.get('status') == FAIL:
                return None, rows, 'fail'

    def close(self):
        if self.exit is not None:
            return self.exit
        with contextlib.suppress(OSError, ValueError):
            self.proc.stdin.close()
        try:
            self.exit = self.proc.wait(timeout=self.CLOSE_SECONDS)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.exit = 'killed: %s' % self.proc.wait()
        self.reader.join(timeout=self.CLOSE_SECONDS)
        while True:                     # the rows it printed last (its close row) belong to the evidence too
            try:
                line = self.queue.get_nowait()
            except queue.Empty:
                break
            if line is not None:
                row = parse_row(line, self.emit)
                if row is not None:
                    self.rows.append(row)
        return self.exit


class OrdinaryRunner:
    """The sealed ordinary runner runtime (run-ordinary.sh environment) with the composed entry. seconds(kind) is
    the bound of one call ('submit', 'fund' or 'canonical'), clipped to the remaining cap. The plan, the funding and
    the submission go through one session process; the reconciliation is a separate read-only call. Each call is
    timestamped on `clock` after its result is complete (rows read, parsed and emitted): a result completed after
    its bound is refused, whatever it holds. Amounts and coordinates are taken only as the decimal strings the
    runner prints (decimal), never converted from another form."""

    clock = staticmethod(time.monotonic)

    def __init__(self, assembly, emit, seconds, session=RunnerSession):
        self.assembly, self.emit, self.seconds, self.session_class = Path(assembly), emit, seconds, session
        self.node = (self.assembly / 'ordinary-runner-node.txt').read_text().strip()
        self.entry = str(self.assembly / 'ordinary-runner-source/packages/multiversx-execution-driver/'
                                         'ordinary-composed.mjs')
        self.env = {'PATH': '/usr/bin:/bin', 'RWA_CHAIN_PROVIDER_URL': 'http://127.0.0.1:7950',
                    'RWA_CHAIN_EXPECTED_ID': 'local-testnet',
                    'RWA_DRWA_LOCALNET_PACKAGE': str(self.assembly / 'package'),
                    'RWA_DRWA_LOCALNET_MANIFEST': str(self.assembly / 'manifest.json')}
        self.session = None

    def run(self, kind, *args):
        return runner_rows([self.node, self.entry, *map(str, args)], self.env, str(self.assembly), self.emit,
                           self.seconds(kind))

    def select(self):
        """The plan (addresses only, no transaction) from a new session process."""
        if self.session is not None:
            raise RestartRefused('ordinary runner session already started')
        end = self.clock() + self.seconds('submit')
        try:
            self.session = self.session_class([self.node, self.entry, 'session'], self.env, str(self.assembly),
                                              self.emit)
        except OSError as error:
            raise RestartRefused('ordinary runner unavailable: %s' % type(error).__name__)
        row, _, reason = self.session.until(('composed-plan',), end - self.clock())
        if row is None:
            self.close()
            raise RestartRefused('ordinary runner planned no pair (%s, exit %s)' % (reason, self.session.exit))
        try:
            plan = {k: row[k] for k in ('funder', 'sender', 'receiver', 'sourceShard', 'destinationShard')}
            plan['fundValue'] = decimal(row['fundValue'])
            plan['value'] = decimal(row['value'])
        except (KeyError, TypeError, ValueError):
            self.close()
            raise RestartRefused('ordinary runner plan lacks its coordinates or an amount is not a decimal string')
        if not all(isinstance(plan[k], str) and BECH32.fullmatch(plan[k]) for k in ('funder', 'sender', 'receiver')) \
                or not all(type(plan[k]) is int for k in ('sourceShard', 'destinationShard')):
            self.close()
            raise RestartRefused('ordinary runner plan coordinates malformed')
        if self.clock() > end:
            self.close()
            raise RestartRefused('ordinary runner plan completed after its bound')
        return plan

    def fund(self, pair):
        """The one funding, its submission row and its process result within ONE fund bound (budgeted once)."""
        if self.session is None:
            return {'error': 'runner session unavailable'}
        end = self.clock() + self.seconds('fund')
        if not self.session.send('fund'):
            return {'error': 'runner session unavailable'}
        sent, _, reason = self.session.until(('composed-funding-submitted',), end - self.clock())
        if sent is None:
            return {'error': 'no funding submission row (%s)' % reason}
        out = {k: sent.get(k) for k in ('hash', 'funder', 'sender', 'shard')}
        try:
            out.update({k: decimal(sent[k]) for k in ('nonce', 'value', 'gasLimit', 'gasPrice')})
        except (KeyError, TypeError, ValueError):
            return {'error': 'funding row lacks integer coordinates (decimal strings)', **out}
        done, _, reason = self.session.until(('composed-funded',), end - self.clock())
        if done is None or done.get('hash') != out['hash'] or done.get('status') != PASS:
            return {'error': 'funding not observed to its process result (%s)' % reason, **out}
        if self.clock() > end:
            return {'error': 'funding result completed after its bound', **out}
        return out

    def submit(self, pair):
        if self.session is None:
            return {'error': 'runner session unavailable'}
        end = self.clock() + self.seconds('submit')
        if not self.session.send('submit %s %s' % (pair['sender'], pair['receiver'])):
            return {'error': 'runner session unavailable'}
        row, _, reason = self.session.until(('ordinary-submitted',), end - self.clock())
        if row is None:
            return {'error': 'no submission row (%s)' % reason}
        out = {k: row.get(k) for k in ('hash', 'sender', 'receiver', 'sourceShard', 'destinationShard')}
        try:
            out.update({k: decimal(row[k]) for k in ('nonce', 'value', 'gasLimit', 'gasPrice')})
        except (KeyError, TypeError, ValueError):
            return {'error': 'submission row lacks integer coordinates (decimal strings)', **out}
        if self.clock() > end:
            return {'error': 'submission row completed after its bound', **out}
        return out

    def close(self):
        if self.session is not None:
            return self.session.close()
        return None

    def canonical(self, sub):
        """The read-only reconciliation process; its start-up, run and output handling all inside the one canonical
        bound (subprocess timeout bounds only the wait), the completion timestamped after its rows are emitted."""
        end = self.clock() + self.seconds('canonical')
        code, rows = self.run('canonical', 'reconcile', sub['hash'], sub['nonce'], sub['sender'], sub['receiver'])
        at = self.clock()
        final = [r for r in rows if r.get('kind') == 'ordinary-phase' and r.get('phase') == 'canonical-final']
        ok = code == 0 and len(final) == 1 and final[0].get('status') == PASS and final[0].get('hash') == sub['hash'] \
            and at <= end
        return {'status': PASS if ok else FAIL, 'hash': final[0].get('hash') if final else None, 'exit': code,
                'canonical': final[0] if final else None, 'completed_in_bound': at <= end}


# ---- session wiring (used only by main, inside the admitted session) ----

def session(manifest, persisted, processes, read, evidence, emit, clock=time.time, sleep=time.sleep,
            node_runner=None, reserved=((), ())):
    """The composed-fault context from the sealed manifest, as restart_procedure.session builds the OP-05 one: the
    restart, reload and agreement bounds from sp2_13_bounds, the composed bounds from sp2_13_composed_bounds, the
    stop floor from the pinned node_runner and the cap from the start time of the earliest running sealed node
    process; every wait for a process exit bounded by that cap. Refusals raise RestartRefused before any role is
    touched and before any submission."""
    bounds = restart_bounds(manifest)
    extra = composed_bounds(manifest)
    restarter = RoleRestarter(manifest, persisted, processes, read, evidence, emit, clock=clock, sleep=sleep,
                              stop_seconds=bounds['stop_seconds'], ready_seconds=bounds['ready_seconds'])
    require_stop_floor(manifest, node_runner)
    first, starts = first_node_start(manifest, processes)
    budget = Budget(first, restarter.runtime_seconds, bounds['spare_seconds'], clock, starts,
                    reserve=bounds['stop_seconds'] + 2)
    restarter.exit_deadline = lambda: budget.deadline
    restarter.replacements_deadline = lambda: budget.cap_deadline

    @contextlib.contextmanager
    def timing_scope():
        # restart_role keeps its record in restarter.timing; a restart nested in another restart's observation
        # gets its own record, and the outer restart continues writing into its own afterwards.
        outer = restarter.timing
        try:
            yield
        finally:
            restarter.timing = outer

    chain = Chain(read)
    ctx = ComposedContext(chain, topology(manifest, chain), restarter.restart_role, restarter.restart_log,
                          clock=clock, sleep=sleep, emit=lambda line: emit(json.loads(line)),
                          reload_seconds=bounds['reload_seconds'], agreement_seconds=bounds['agreement_seconds'],
                          budget=budget, role_bound_seconds=sum(bounds[k] for k in (
                              'stop_seconds', 'ready_seconds', 'reload_seconds', 'agreement_seconds')),
                          restart_timing=lambda: dict(restarter.timing), stop_replacements=restarter.stop_replacements,
                          check_roles=lambda role_ids: [restarter.static(role_id) for role_id in role_ids],
                          original_log=restarter.original_log, window_seconds=extra['window_seconds'],
                          submit_seconds=extra['submit_seconds'], canonical_seconds=extra['canonical_seconds'],
                          fund_seconds=extra['fund_seconds'], genesis=reserved[0], reserved=reserved[1],
                          timing_scope=timing_scope, stop_role=restarter.stop_role)
    return ctx, dict(bounds, **extra)


def run_composed(assembly, manifest, evidence, row, record):
    derived = evidence.parent / 'sp2-13-persisted-startup'
    derived.mkdir(mode=0o700, exist_ok=True)
    try:
        persisted = PersistedStartup(manifest['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], derived, manifest)
        row({'kind': 'composed-persisted-startup', **persisted.evidence()})
        record['persisted_startup'] = persisted.evidence()
        ctx, bounds = session(manifest, persisted, LinuxProcesses(), rp.loopback_get, evidence, row,
                              node_runner=Path(assembly) / 'pinned/node-source/node/nodeRunner.go',
                              reserved=reserved_addresses(Path(assembly) / 'package'))
    except RestartRefused as error:   # bounds, stop floor, start times, topology or genesis unavailable
        return [rp.session_refused(error)]
    record['bounds'] = bounds
    row({'kind': 'composed-budget', **ctx.budget.evidence()})
    bound = {'canonical': ctx.canonical_seconds, 'fund': ctx.fund_seconds, 'submit': ctx.submit_seconds}
    runner = OrdinaryRunner(assembly, emit=lambda line: print(line, flush=True),
                            seconds=lambda kind: ctx.budget.clip(bound[kind]))
    submitter = SingleSubmission(runner.select, runner.submit, fund=runner.fund, close=runner.close)
    checks, composed_record = composed(ctx, submitter, runner.canonical)
    record.update(composed_record, budget=ctx.budget.evidence())
    return checks


PROCEDURES = {'composed': ('COMPOSED_FAULT.json', COMPOSED_SCHEMA, PROCEDURE,
                           lambda *args: run_composed(*args))}


def main(argv):
    return rp.main(argv, procedures=PROCEDURES, exit_mode=False, usage=__doc__)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
