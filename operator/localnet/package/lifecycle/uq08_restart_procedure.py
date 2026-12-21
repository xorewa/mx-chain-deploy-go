#!/usr/bin/env python3
"""SP2-13 Runbook OP-05 (single-role persisted restart) and its post-shutdown exit check.

Runs only inside an admitted session namespace (loopback only), after the coordinator's admission; it is not
run by any test. Reads are GETs to 127.0.0.1 role REST endpoints from the sealed manifest. It sends no
transaction; there is no resubmission, nonce reset or storage wipe anywhere.

  restart_procedure.py op05 <assembly> <manifest sha256> <evidence dir>
  restart_procedure.py exit <assembly> <manifest sha256> <evidence dir>   (after the native shutdown)

Rows are JSON lines on stdout; the final record is written once to <evidence dir>/OP05_RESTART.json or
<evidence dir>/SP213_EXIT.json.
"""
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from role_restart import (META, LinuxProcesses, PersistedStartup, ProcedureStop, RestartRefused,  # noqa: E402
                          RoleRestarter, first_node_start, flag_value, loopback_port, op05_roles,
                          proc_exited, require_stop_floor, restart_bounds, selected_runtime_manifest)

PASS, FAIL, NOT_RUN = 'PASS', 'FAIL', 'NOT RUN'
HASH = re.compile('[0-9a-f]{64}')
# mx-chain-go 5123176d1f process/sync/storageBootstrap/baseStorageBootstrapper.go (logger "process/sync", L28):
#   L223 log.Debug("storageBootstrapper.loadBlocks", "LastHeader", ..., "HighestFinalBlockNonce",
#        headerInfo.HighestFinalBlockNonce, ...)        after a successful load from storage;
#   L130 log.Debug("Load blocks does nothing as start from genesis")    the from-genesis path.
# The node file logger (cmd/node/main.go attachFileLogger, mx-chain-logger-go v1.2.0 file.NewFileLogging) uses
# PlainFormatter: formatPlainString "%s[%s] %s %s %s %s\n" (level, time, [logger name] padded to 20, correlation,
# message padded to 40, arguments), each argument "%s = %s " (formatArgsNoAnsi). The L134/L209 LogIfError fields
# "function = storageBootstrapper.loadBlocks" do not match: the message must be followed by "LastHeader = ".
RELOADED = re.compile(r'\[process/sync\]\s.*?\sstorageBootstrapper\.loadBlocks\s+LastHeader = .*?'
                      r' HighestFinalBlockNonce = ([0-9]+) ')
# A record is located by a marker that does not depend on its fields, and only that record is then parsed, as a
# whole line of the PlainFormatter form (mx-chain-logger-go v1.2.0 constants.go formatPlainString, plainFormatter.go,
# commonConverters.go: time "2006-01-02 15:04:05.000", [logger name] padded to 20, correlation "[%s/%d/%d/%s]" padded
# to 14, message padded to 40, each argument "%s = %s "); a record not of that form refuses, never an earlier or a
# later one. The level is the 5-character upstream form ("INFO ", "DEBUG").
_TIME = r'\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\] '
_CORRELATION = r'\[[^\]\s/]*/[0-9]+/[0-9]+/[^\]\s]*\] +'


def _plain(level, logger, message):
    return re.escape(level) + _TIME + re.escape(('[%s]' % logger).ljust(20)) + ' ' + _CORRELATION + message


# The new process's load (pinned node 286d0e6590 baseStorageBootstrapper.go L226-233 log.Debug with LastHeader in the
# L284 displayBoostrapHeaderInfo form "shard %d, nonce %d, epoch %d, hash %s", logger.DisplayByteSlice lower-case
# hex; the notarized headers in the L273 displayBootstrapHeaders form "[...]"). Marker: the message
# storageBootstrapper.loadBlocks, not the L134/L212 LogIfError field "function = storageBootstrapper.loadBlocks".
LOADED_MARKER, LOADED_FIELD = 'storageBootstrapper.loadBlocks', 'function = storageBootstrapper.loadBlocks'
LOADED_LINE = re.compile(_plain('DEBUG', 'process/sync', re.escape(LOADED_MARKER.ljust(40)) + ' ') +
                         r'LastHeader = shard ([0-9]+), nonce ([0-9]+), epoch ([0-9]+), hash ([0-9a-f]{64}) '
                         r'LastCrossNotarizedHeaders = \[[^\]]*\] LastSelfNotarizedHeaders = \[[^\]]*\] '
                         r'HighestFinalBlockNonce = ([0-9]+) NodesCoordinatorConfigKey = [0-9a-f]* '
                         r'EpochStartTriggerConfigKey = [0-9a-f]* ')
# The original process's own record of each block it committed: process/block/shardblock.go L1351 and
# metablock.go L1437 log.Info("shard|meta block has been committed successfully", "epoch", "shard", "round",
# "nonce", "hash") at the end of CommitBlock. The bootstrap record that storageBootstrapper.loadBlocks reloads is
# written later in the same CommitBlock (shardblock.go L1465 / metablock.go L1550 prepareDataForBootStorer,
# baseProcess.go L2175 bootStorer.Put keyed by the header round) with LastHeader = this header and
# HighestFinalBlockNonce = forkDetector.GetHighestSettledBlockInfo (shardblock.go L1396, metablock.go L1508), the
# value the same commit publishes as erd_highest_final_nonce (metrics.go L122/L137). A node therefore commits and
# persists blocks after SIGINT, during its close (attempt 25): the persisted state is bounded by the original
# process's last commit, not by a status read taken before the stop. Marker: the message text, logged by those two
# calls only in the pinned tree; both messages are longer than 40, so unpadded.
COMMIT_MARKER = 'committed successfully'
COMMITTED_LINE = re.compile(_plain('INFO ', 'process/block',
                                   r'(?:shard|meta) block has been committed successfully ') +
                            r'epoch = ([0-9]+) shard = ([0-9]+) round = ([0-9]+) nonce = ([0-9]+) '
                            r'hash = ([0-9a-f]{64}) ')
GENESIS_ONLY = 'Load blocks does nothing as start from genesis'
OP05_SCHEMA = 'drwa-sp2-13-op05-restart-v1'
EXIT_SCHEMA = 'drwa-sp2-13-shutdown-exit-v1'
# Package-owned runtime processes (Runbook OP-05: "confirm no package-owned runtime or TermUI process remains"):
# the node, seednode, proxy and TermUI images and the native timeout wrappers that run them in the panes.
RUNTIME_NAMES = ('node', 'seednode', 'proxy', 'termui', 'timeout')


class BudgetExceeded(ProcedureStop):
    pass


def loopback_get(port, path):
    """One GET to 127.0.0.1 without any proxy; None when unavailable."""
    if type(port) is not int or not path.startswith('/'):
        raise ValueError('loopback read operands differ')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open('http://127.0.0.1:%d%s' % (port, path), timeout=5) as response:
            envelope = json.load(response)
    except (OSError, ValueError, http.client.HTTPException):   # incl. a truncated or malformed HTTP reply
        return None
    if not isinstance(envelope, dict) or envelope.get('code') != 'successful' or envelope.get('error'):
        return None
    return envelope.get('data')


class Chain:
    def __init__(self, get):
        self.get = get

    def status(self, port):
        data = self.get(port, '/node/status')
        return data.get('metrics') if isinstance(data, dict) else None

    def transaction(self, port, tx_hash):
        data = self.get(port, '/transaction/%s?withResults=true' % tx_hash)
        return data.get('transaction') if isinstance(data, dict) else None

    def block(self, port, nonce):
        data = self.get(port, '/block/by-nonce/%d?withTxs=true' % nonce)
        return data.get('block') if isinstance(data, dict) else None

    def account(self, port, address, block_nonce=None):
        query = '' if block_nonce is None else '?blockNonce=%d' % block_nonce
        data = self.get(port, '/address/%s%s' % (address, query))
        return data if isinstance(data, dict) and isinstance(data.get('account'), dict) else None


def check(cid, ok, condition, observed):
    return {'id': cid, 'status': PASS if ok else FAIL, 'condition': condition, 'observed': observed}


def not_run(cid, condition, reason):
    return {'id': cid, 'status': NOT_RUN, 'condition': condition, 'observed': {'reason': reason}}


def overall(checks):
    return PASS if checks and all(c['status'] == PASS for c in checks) else FAIL


def topology(manifest, chain):
    """Roles by shard: observers from their sealed -destination-shard-as-observer, validators from a status read."""
    shards = {}
    for role in manifest['roles']:
        argv = role['argv']
        port = loopback_port(flag_value(argv, '-rest-api-interface'))
        if role['id'].startswith('observer'):
            value = flag_value(argv, '-destination-shard-as-observer')
            shard, kind = (META if value == 'metachain' else int(value)), 'observers'
        else:
            metrics = chain.status(port)
            if not metrics or type(metrics.get('erd_shard_id')) is not int:
                raise RestartRefused('validator shard unavailable: ' + role['id'])
            shard, kind = metrics['erd_shard_id'], 'validators'
        group = shards.setdefault(shard, {'observers': [], 'validators': []})
        group[kind].append({'id': role['id'], 'port': port})
    for group in shards.values():
        for kind in group:
            group[kind].sort(key=lambda r: int(re.sub('[^0-9]', '', r['id'])))
    return shards


class Malformed(Exception):
    """A native API object lacks a field or carries one of the wrong form; nothing is inferred from it."""


DECIMAL = re.compile('0|[1-9][0-9]*')


def hex64(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def uint(value):
    return type(value) is int and value >= 0


def block_coordinates(block, shard, nonce):
    """Shard, nonce, round, hash and state root of one /block/by-nonce read (mx-chain-core-go v1.5.1 api.Block),
    each present and of its native form, with the shard and nonce that were requested."""
    if not isinstance(block, dict):
        raise Malformed('block %s/%s unavailable' % (shard, nonce))
    coordinates = {k: block.get(k) for k in ('shard', 'nonce', 'round', 'hash', 'stateRootHash')}
    if not uint(coordinates['shard']) or coordinates['shard'] != shard or not uint(coordinates['nonce']) or \
            coordinates['nonce'] != nonce or not uint(coordinates['round']) or not hex64(coordinates['hash']) or \
            not hex64(coordinates['stateRootHash']):
        raise Malformed('block coordinates differ from %s/%s or are incomplete: %s'
                        % (shard, nonce, json.dumps(coordinates, sort_keys=True)))
    return coordinates


def account_coordinates(got, address, nonce):
    """An /address/<a>?blockNonce=N read: the account (address, nonce, balance) and its blockInfo (nonce, hash,
    rootHash), each present and of its native form, at exactly the requested block nonce; None otherwise."""
    if not isinstance(got, dict) or not isinstance(got.get('account'), dict) or \
            not isinstance(got.get('blockInfo'), dict):
        return None
    account, info = got['account'], got['blockInfo']
    out = {'address': account.get('address'), 'nonce': account.get('nonce'), 'balance': account.get('balance'),
           'blockNonce': info.get('nonce'), 'blockHash': info.get('hash'), 'rootHash': info.get('rootHash')}
    if out['address'] != address or not uint(out['nonce']) or not isinstance(out['balance'], str) or \
            not DECIMAL.fullmatch(out['balance']) or not uint(out['blockNonce']) or out['blockNonce'] != nonce or \
            not hex64(out['blockHash']) or not hex64(out['rootHash']):
        return None
    return out


def complete_lines(text):
    """The newline-terminated lines of a log read; a final line still being written is not one of them."""
    return (text or '').split('\n')[:-1]


def loaded_record(text):
    """The first storageBootstrapper.loadBlocks record of the new log, parsed as a whole line: (shard, nonce, epoch,
    hash, final); (None, reason) when there is none or the first one is not of the upstream form."""
    marked = [line for line in complete_lines(text) if LOADED_MARKER in line and LOADED_FIELD not in line]
    if not marked:
        return None, 'no storageBootstrapper.loadBlocks record'
    parsed = LOADED_LINE.fullmatch(marked[0])
    if parsed is None:
        return None, 'the first storageBootstrapper.loadBlocks record is malformed'
    shard, nonce, epoch, digest, final = parsed.groups()
    return {'shard': int(shard), 'nonce': int(nonce), 'epoch': int(epoch), 'hash': digest, 'final': int(final)}, None


def last_commit(text):
    """The last commit record of the original process's log, parsed as a whole line: (shard, nonce, epoch, hash,
    round); (None, reason) when the log is empty, its final line is truncated, it holds no commit record, or its
    last one is malformed. Never an earlier record."""
    if not text or not text.endswith('\n'):
        return None, 'original record empty or its final line truncated'
    marked = [line for line in complete_lines(text) if COMMIT_MARKER in line]
    if not marked:
        return None, 'original record holds no commit record'
    parsed = COMMITTED_LINE.fullmatch(marked[-1])
    if parsed is None:
        return None, 'the last commit record of the original process is malformed'
    epoch, shard, round_, nonce, digest = parsed.groups()
    return {'shard': int(shard), 'nonce': int(nonce), 'epoch': int(epoch), 'hash': digest, 'round': int(round_)}, None


def reload_check(cid, role_id, text, final_before, original, original_error=None, new_log_error=None):
    """The restarted process reloaded exactly what the original process persisted: the first upstream
    storageBootstrapper.loadBlocks record of the new log (DEBUG, enabled by the sealed -log-level), never the
    from-genesis path; its HighestFinalBlockNonce at least 1 and at least the pre-stop final nonce (no going
    backwards) and at most the nonce of the original process's last commit; its LastHeader equal, by shard, nonce,
    epoch and hash, to that last commit. Each record is the one its marker locates (the first load, the last
    commit), parsed as a whole line; a malformed, truncated or undecodable record, or any missing input (pre-stop
    final nonce, new or original record), fails: never an earlier or later record instead."""
    (loaded, loaded_reason), (committed, committed_reason) = loaded_record(text), last_commit(original)
    genesis = re.search(r'\[process/sync\]\s.*?\s' + re.escape(GENESIS_ONLY), text or '') is not None
    header = ('shard', 'nonce', 'epoch', 'hash')
    ok = (loaded is not None and committed is not None and not genesis and uint(final_before) and
          1 <= loaded['final'] and final_before <= loaded['final'] <= committed['nonce'] and
          all(loaded[k] == committed[k] for k in header))
    return check(cid, ok, 'new log of %s has storageBootstrapper.loadBlocks with max(1, pre-stop final nonce) <= '
                 'HighestFinalBlockNonce <= nonce of the original process\'s last "block has been committed '
                 'successfully" (its last commit record, whole and well-formed; never an earlier one), LastHeader '
                 '(shard, nonce, epoch, hash) equal to that commit, and no "%s"'
                 % (role_id, GENESIS_ONLY),
                 {'loaded_final_nonces': [int(n) for n in RELOADED.findall(text or '')][:3], 'loaded': loaded,
                  'loaded_reason': loaded_reason, 'pre_stop_final_nonce': final_before,
                  'original_last_commit': committed, 'original_reason': committed_reason,
                  'original_record_error': original_error, 'new_log_error': new_log_error,
                  'genesis_only': genesis})


def shard_agreement(chain, shard, nodes, above, clock, sleep, seconds, probe=None):
    """All shard nodes serve this shard, final above `above`, not syncing, and equal block coordinates (shard,
    nonce, round, hash, state root) at the common final nonce. An execution shard is compared on its probe account
    too (address, nonce, balance and blockInfo nonce, hash, root hash, the blockInfo hash equal to the head); the
    metachain holds no user account and is compared on its block coordinates alone."""
    if not nodes:
        return False, {'reason': 'no node of shard %s' % shard}
    if (shard == META) != (probe is None):
        return False, {'reason': 'the metachain has no probe account and every execution shard has one',
                       'shard': shard, 'probe': probe}
    deadline, last = clock() + seconds, None
    while True:
        agreed = False
        statuses = {n['id']: chain.status(n['port']) for n in nodes}
        metrics = {k: v if isinstance(v, dict) else {} for k, v in statuses.items()}
        finals = {k: v.get('erd_highest_final_nonce') for k, v in metrics.items()}
        syncing = {k: v.get('erd_is_syncing') for k, v in metrics.items()}
        shards = {k: v.get('erd_shard_id') for k, v in metrics.items()}
        if all(s == shard for s in shards.values()) and all(uint(f) for f in finals.values()) and \
                min(finals.values()) > above and all(type(s) is int and s == 0 for s in syncing.values()):
            common = min(finals.values())
            heads, reasons, accounts = {}, {}, {}
            for node in nodes:
                try:
                    heads[node['id']] = block_coordinates(chain.block(node['port'], common), shard, common)
                except Malformed as error:
                    heads[node['id']], reasons[node['id']] = None, str(error)
                if probe is not None:
                    accounts[node['id']] = account_coordinates(chain.account(node['port'], probe, common), probe,
                                                               common)
            last = {'shard': shard, 'common_final_nonce': common, 'above': above, 'heads': heads,
                    'head_reasons': reasons, 'probe': probe, 'accounts': accounts, 'finals': finals}
            head_values = list(heads.values())
            same = all(v is not None for v in head_values) and all(v == head_values[0] for v in head_values)
            account_values = list(accounts.values())
            same_accounts = probe is None or (
                all(v is not None for v in account_values) and all(v == account_values[0] for v in account_values)
                and same and account_values[0]['blockHash'] == head_values[0]['hash'])
            agreed = same and same_accounts
        else:
            last = {'shard': shard, 'above': above, 'finals': finals, 'syncing': syncing, 'shards': shards}
        at = clock()    # after the reads: an agreement whose reads completed after the bound is never taken
        if at > deadline:
            return False, dict(last, reason='agreement reads completed after the bound', observed_unix=at,
                               deadline_unix=deadline, agreed_late=agreed)
        if agreed:
            return True, last
        if at >= deadline:
            return False, last
        sleep(min(1, max(0, deadline - clock())))


class Budget:
    """The OP-05 cap (coordinator decision (d), 7 Dec): the native runtime limit, less the sealed spare, less the
    time elapsed since the earliest node process started, measured when OP-05 begins. Each role is admitted only
    when its worst-case bound still fits; every later wait is clipped to it; a real-time alarm at its deadline
    ends the procedure if anything overruns. The last `reserve` seconds of the cap are kept for the graceful stop
    of the replacement roles, which runs after the procedure on success and on failure."""

    def __init__(self, first_start, runtime_seconds, spare_seconds, clock, starts=None, reserve=0):
        self.clock, self.first_start, self.starts = clock, first_start, dict(starts or {})
        self.runtime_seconds, self.spare_seconds, self.reserve = runtime_seconds, spare_seconds, reserve
        self.cap_deadline = first_start + runtime_seconds - spare_seconds
        self.deadline = self.cap_deadline - reserve
        self.began = clock()
        self.cap_seconds = self.cap_deadline - self.began

    def remaining(self):
        return self.deadline - self.clock()

    def fits(self, seconds):
        return self.remaining() >= seconds

    def clip(self, seconds):
        return max(0.0, min(seconds, self.remaining()))

    def evidence(self):
        return {'first_node_start_unix': self.first_start, 'node_starts_unix': self.starts,
                'runtime_limit_seconds': self.runtime_seconds, 'spare_seconds': self.spare_seconds,
                'began_unix': self.began, 'elapsed_at_begin_seconds': self.began - self.first_start,
                'cap_seconds': self.cap_seconds, 'cap_deadline_unix': self.cap_deadline,
                'replacement_stop_reserve_seconds': self.reserve, 'procedure_deadline_unix': self.deadline,
                'remaining_seconds': self.remaining(), 'now_unix': self.clock()}

    @contextlib.contextmanager
    def alarm(self):
        def expire(signum, frame):
            raise BudgetExceeded('OP-05 cap reached')
        remaining = self.remaining()
        if remaining <= 0:
            raise BudgetExceeded('OP-05 cap exhausted before the procedure began')
        previous = signal.signal(signal.SIGALRM, expire)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)


class Context:
    def __init__(self, chain, shards, restart_role, restart_log, clock=time.time, sleep=time.sleep, emit=print,
                 settle_seconds=300, reload_seconds=None,
                 agreement_seconds=None, budget=None, role_bound_seconds=None, restart_timing=lambda: None,
                 stop_replacements=lambda: (True, []), check_roles=lambda role_ids: None, selected_roles=None,
                 original_log=None):
        self.check_roles = check_roles
        # original_log(evidence): the log of the original process of a restarted role (its own record of the blocks
        # it committed); None: no record, and every reload check fails.
        self.original_log = original_log
        # The sealed part of the OP-05 role set, [(shard, kind)] in plan order; None: the whole plan.
        self.selected_roles = selected_roles
        self.chain, self.shards, self.restart_role, self.restart_log = chain, shards, restart_role, restart_log
        self.clock, self.sleep, self.emit = clock, sleep, emit
        self.settle_seconds = settle_seconds
        self.reload_seconds = settle_seconds if reload_seconds is None else reload_seconds
        self.agreement_seconds = settle_seconds if agreement_seconds is None else agreement_seconds
        self.budget, self.role_bound_seconds, self.restart_timing = budget, role_bound_seconds, restart_timing
        self.stop_replacements = stop_replacements


def shard_nodes(shards, shard):
    group = shards[shard]
    return group['observers'] + group['validators']


def restart_plan(shards):
    """One observer and one validator of every shard, the metachain and at least one execution shard included.
    A shard lacking either role, or a missing metachain or execution shard, is reported, never skipped."""
    plan, missing = [], []
    if META not in shards:
        missing.append({'shard': META, 'lacking': ['observers', 'validators']})
    if not any(shard != META for shard in shards):
        missing.append({'shard': 'execution', 'lacking': ['observers', 'validators']})
    for shard in sorted(shards):
        lacking = [kind for kind in ('observers', 'validators') if not shards[shard].get(kind)]
        if lacking:
            missing.append({'shard': shard, 'lacking': lacking})
            continue
        plan += [(shard, shards[shard]['observers'][0]), (shard, shards[shard]['validators'][0])]
    return plan, missing


def restart_checked(ctx, role_id, prefix, observe=None):
    """restart_role plus its two node-side conditions; returns (checks, evidence or None)."""
    try:
        evidence = ctx.restart_role(role_id) if observe is None else ctx.restart_role(role_id, observe=observe)
    except ProcedureStop:
        raise
    except Exception as error:   # RestartRefused, RestartFailed or an unavailable process read
        return [check(prefix + 'persisted_store_validated', False,
                      'restart_role(%s) re-established the role with the persisted start-up' % role_id,
                      {'error': type(error).__name__, 'reason': str(error)})], None
    after = evidence.get('status_after') or {}
    checks = [check(prefix + 'persisted_store_validated',
                    evidence.get('new_pid') != evidence.get('old_pid') and
                    after.get('erd_shard_id') == (evidence.get('status_before') or {}).get('erd_shard_id'),
                    'new process of %s (persisted record, same working directory and binary) passed '
                    'validateDRWARestartStore and serves its status in the same shard' % role_id,
                    {'old_pid': evidence.get('old_pid'), 'new_pid': evidence.get('new_pid'),
                     'persisted_anchor': evidence.get('persisted_anchor'), 'status_after': after})]
    final_before = (evidence.get('status_before') or {}).get('erd_highest_final_nonce')
    deadline = ctx.clock() + ctx.reload_seconds
    new_log_error = None
    while True:   # the new log is read until a complete line shows either start-up path, within the reload bound
        try:      # read strictly; a read that fails (not decodable, unreadable) is retried within the bound only
            text, new_log_error = ctx.restart_log(evidence), None
        except ProcedureStop:       # a budget stop is never a failed read
            raise
        except Exception as error:
            text, new_log_error = None, '%s: %s' % (type(error).__name__, error)
        at = ctx.clock()            # after the read: a read completed after the bound is never taken
        if at > deadline:
            text, new_log_error = None, 'new log read completed after the reload bound (%s > %s)' % (at, deadline)
            break
        lines = complete_lines(text)
        if any(LOADED_MARKER in line and LOADED_FIELD not in line or GENESIS_ONLY in line for line in lines) or \
                at >= deadline:
            break
        ctx.sleep(min(1, max(0, deadline - ctx.clock())))
    original, original_error = None, None
    try:            # read after the original process's exit was positively observed (restart_role)
        if ctx.original_log is None:
            raise LookupError('no original process record')
        original = ctx.original_log(evidence)
    except ProcedureStop:
        raise
    except Exception as error:      # an unreadable record is never defaulted: the check fails
        original_error = '%s: %s' % (type(error).__name__, error)
    at = ctx.clock()                # the reload check's inputs are complete only now, within the same bound
    if at > deadline:
        original, original_error = None, 'original record read completed after the reload bound (%s > %s)' % (
            at, deadline)
    checks.append(reload_check(prefix + 'reload_from_storage', role_id, text, final_before, original,
                               original_error, new_log_error))
    return checks, evidence


def replacement_shutdown(ctx, checks):
    """OP-05 shutdown ownership: every replacement role this procedure started is stopped gracefully and its exit
    verified, whatever the procedure's outcome; the native stop.sh reaches only the native panes."""
    try:
        ok, rows = ctx.stop_replacements()
    except Exception as error:      # an unreadable process layer is a failed shutdown, never a skipped one
        ok, rows = False, [{'error': type(error).__name__, 'reason': str(error)}]
    checks.append(check('replacement_shutdown', ok, 'every replacement role started by this procedure received '
                        'signal 2 at its node process (upstream stopProcessByPort; its wrapper not signalled) and '
                        'exited gracefully within the cap (wrapper exit 0, node gone, upstream "terminating at '
                        'user\'s signal..." and no "force closing the node")', {'replacements': rows}))


def op05(ctx, probes):
    """One observer and one validator per shard, one role at a time, each followed by a read-only reconciliation,
    all inside the cap when a budget is given; then the graceful stop of every replacement, on success and on
    failure."""
    checks, roles = [], []
    try:
        with (ctx.budget.alarm() if ctx.budget is not None else contextlib.nullcontext()):
            _op05(ctx, probes, checks, roles)
    except BudgetExceeded as error:
        checks.append(check('budget', False, 'OP-05 ends within the cap', {'reason': str(error),
                                                                            **ctx.budget.evidence()}))
    except Exception as error:      # recorded with the roles reached so far, never an escape
        checks.append(procedure_error('OP-05', error, {'roles_recorded': [r.get('role') for r in roles
                                                                          if isinstance(r, dict)]}))
    finally:
        replacement_shutdown(ctx, checks)
    return checks, roles


def probe_precondition(shards, probes):
    """None, or the failed check: one genesis probe account per execution shard and none for the metachain. The
    same code runs before the live restarts (_op05) and in the dry preflight (op05_dry_preflight.py)."""
    unprobed = [s for s in shards if s != META and not probes.get(s)]
    if unprobed or probes.get(META) is not None:
        return check('probes', False, 'one genesis probe account per execution shard and none for the metachain',
                     {'unprobed': unprobed, 'metachain_probe': probes.get(META)})
    return None


def _op05(ctx, probes, checks, roles):
    plan, missing = restart_plan(ctx.shards)
    if missing:
        checks.append(check('topology', False, 'every shard, the metachain included, has an observer and a '
                            'validator to restart', {'missing': missing}))
        return
    failed = probe_precondition(ctx.shards, probes)
    if failed:
        checks.append(failed)
        return
    if ctx.selected_roles is not None:
        planned = [(shard, role['id'].rstrip('0123456789')) for shard, role in plan]
        if any(pair not in planned for pair in ctx.selected_roles):
            checks.append(check('role_set', False, 'every sealed OP-05 role of this package is in the plan',
                                {'sealed': ctx.selected_roles, 'planned': planned}))
            return
        plan = [entry for entry, pair in zip(plan, planned) if pair in ctx.selected_roles]
    # Every planned role's static facts (sealed working directory, ./node, main config, persisted operands) are
    # checked before the first role is touched; restart_role checks them again for its own role.
    try:
        ctx.check_roles([role['id'] for _, role in plan])
    except RestartRefused as error:
        checks.append(check('roles', False, 'every planned role has its sealed working directory, ./node, main '
                            'config and persisted operands before any role is touched', {'reason': str(error)}))
        return
    for shard, role in plan:
        if ctx.budget is not None and not ctx.budget.fits(ctx.role_bound_seconds):
            roles.append({'role': role['id'], 'shard': shard, 'result': 'not started: budget',
                          'bound_seconds': ctx.role_bound_seconds, 'remaining_seconds': ctx.budget.remaining()})
            checks.append(check('budget', False, 'the worst-case bound of %s fits the remaining cap' % role['id'],
                                {'role': role['id'], 'bound_seconds': ctx.role_bound_seconds,
                                 **ctx.budget.evidence()}))
            return
        entry = {'role': role['id'], 'shard': shard, 'started_unix': ctx.clock()}
        roles.append(entry)
        try:
            if not _op05_role(ctx, probes, checks, shard, role, entry):
                return
        finally:
            entry['ended_unix'] = ctx.clock()
            entry['duration_seconds'] = entry['ended_unix'] - entry['started_unix']
            entry['timing'] = ctx.restart_timing()
    for shard in sorted(ctx.shards):
        seconds = ctx.agreement_seconds if ctx.budget is None else ctx.budget.clip(ctx.agreement_seconds)
        if seconds <= 0:
            checks.append(check('budget', False, 'the final reconciliation of shard %s fits the remaining cap'
                                % shard, ctx.budget.evidence()))
            return
        before = max((ctx.chain.status(n['port']) or {}).get('erd_highest_final_nonce', 0)
                     for n in shard_nodes(ctx.shards, shard))
        ok, observed = shard_agreement(ctx.chain, shard, shard_nodes(ctx.shards, shard), before, ctx.clock,
                                       ctx.sleep, seconds, probes.get(shard))
        checks.append(check('reconciliation.shard_%s' % shard, ok,
                            'after all restarts shard %s progressed beyond %d with equal heads' % (shard, before),
                            observed))


def _op05_role(ctx, probes, checks, shard, role, entry):
    nodes = shard_nodes(ctx.shards, shard)
    prefix = '%s.' % role['id']
    before = ctx.chain.status(role['port']) or {}
    role_checks, evidence = restart_checked(ctx, role['id'], prefix)
    checks.extend(role_checks)
    entry['restart'] = evidence
    if evidence is None:
        checks.append(not_run(prefix + 'shard_agreement', 'restarted role agrees with its shard peers',
                              'restart not established'))
        return False
    above = max(before.get('erd_highest_final_nonce', 0), evidence['status_before']['erd_highest_final_nonce'])
    ok, observed = shard_agreement(ctx.chain, shard, nodes, above, ctx.clock, ctx.sleep, ctx.agreement_seconds,
                                   probes.get(shard))
    checks.append(check(prefix + 'shard_agreement', ok,
                        'every shard %s node final above %d and not syncing; equal block coordinates at the common '
                        'final nonce%s' % (shard, above, '; equal probe account there' if probes.get(shard) else
                                           ' (metachain: no user account)'), observed))
    return ok


def procedure_error(procedure, error, observed):
    return check('procedure_error', False, '%s ran without an unexpected exception or timeout' % procedure,
                 {'error': type(error).__name__ + ': ' + str(error), **observed})


def package_processes(package_root, proc_root=Path('/proc')):
    """Runtime processes whose working directory or command names the package root. A fact that cannot be read, or
    a record that is incomplete (a comm that is not one newline-terminated line, a non-empty command line without
    its terminating NUL), is never taken as absence: the entry is reported (unreadable) unless it is positively
    gone, its /proc directory no longer existing (ENOENT) or its complete stat record showing an exited, unreaped
    state (Z or X). The complete command line is matched as its raw bytes (the package root anywhere in it)."""
    root = os.fsencode(str(package_root))
    found = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / 'comm').read_text()
            if not comm.endswith('\n') or '\n' in comm[:-1]:
                raise ValueError('comm record incomplete')
            comm = comm[:-1]
            if comm not in RUNTIME_NAMES:
                continue
            cwd = os.fsencode(os.readlink(entry / 'cwd'))
            argv = (entry / 'cmdline').read_bytes()
            if argv and not argv.endswith(b'\0'):
                raise ValueError('command line record incomplete')
        except (OSError, ValueError) as error:
            if not proc_exited(entry):
                found.append({'pid': int(entry.name), 'unreadable': '%s: %s' % (type(error).__name__, error)})
            continue
        if cwd == root or cwd.startswith(root + b'/') or root in argv:
            found.append({'pid': int(entry.name), 'comm': comm, 'cwd': os.fsdecode(cwd)})
    return found


def exit_check(package_root, clock=time.monotonic, sleep=time.sleep, seconds=20, proc_root=Path('/proc')):
    """After the native shutdown: no package-owned runtime or TermUI process remains, observed within the bound
    (stop.sh has already interrupted and waited for its panes; this only confirms)."""
    deadline = clock() + seconds
    while True:
        remaining = package_processes(package_root, proc_root)
        at = clock()        # after the read: an absence observed only after the bound is never taken
        if not remaining or at >= deadline:
            break
        sleep(0.5)
    observed = {'remaining': remaining, 'package_root': str(package_root)}
    if at > deadline:
        observed.update(reason='process table read completed after the bound', observed_unix=at, deadline_unix=deadline)
    return [check('no_package_process_remains', not remaining and at <= deadline, 'after shutdown no package-owned '
                  '%s process remains' % '/'.join(RUNTIME_NAMES), observed)]


def result_record(schema, procedure, checks, record):
    return {'schema': schema, 'procedure': procedure, 'status': overall(checks), 'checks': checks,
            'evidence': record}


def write_once(path, record):
    with open(path, 'x') as stream:
        json.dump(record, stream, sort_keys=True, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


# ---- session wiring (used only by main, inside the admitted session) ----

def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def genesis_probes(package, shard_of):
    """The first genesis account (file order) of each execution shard; the metachain has none."""
    probes = {}
    for entry in json.loads((Path(package) / 'node/config/genesis.json').read_text()):
        shard = shard_of(entry['address'])
        probes.setdefault(shard, entry['address'])
    return probes


def session(mode, manifest, persisted, processes, read, evidence, emit, clock=time.time, sleep=time.sleep,
            context=None, node_runner=None, **extra):
    """The procedure context from the sealed manifest: restart, reload and agreement bounds from sp2_13_bounds and,
    for OP-05, the stop floor from the pinned node_runner (the same stop_floor predicate as dry preflight P12) and
    the cap from the start time of the earliest running sealed node process. Every wait for a process exit is
    bounded by that cap. Refusals raise RestartRefused before any role is touched."""
    bounds = restart_bounds(manifest)
    restarter = RoleRestarter(manifest, persisted, processes, read, evidence, emit, clock=clock, sleep=sleep,
                              stop_seconds=bounds['stop_seconds'], ready_seconds=bounds['ready_seconds'])
    budget, selected = None, None
    if mode == 'op05':
        selected = op05_roles(manifest)
        require_stop_floor(manifest, node_runner)
        first, starts = first_node_start(manifest, processes)
        budget = Budget(first, restarter.runtime_seconds, bounds['spare_seconds'], clock, starts,
                        reserve=bounds['stop_seconds'] + 2)
        restarter.exit_deadline = lambda: budget.deadline
        restarter.replacements_deadline = lambda: budget.cap_deadline
    chain = Chain(read)
    ctx = (context or Context)(chain, topology(manifest, chain), restarter.restart_role, restarter.restart_log, clock=clock,
                  sleep=sleep, emit=lambda line: emit(json.loads(line)),
                  reload_seconds=bounds['reload_seconds'], agreement_seconds=bounds['agreement_seconds'],
                  budget=budget, role_bound_seconds=sum(bounds[k] for k in ('stop_seconds', 'ready_seconds',
                                                                            'reload_seconds', 'agreement_seconds')),
                  restart_timing=lambda: dict(restarter.timing), stop_replacements=restarter.stop_replacements,
                  check_roles=lambda role_ids: [restarter.static(role_id) for role_id in role_ids],
                  selected_roles=selected, original_log=restarter.original_log, **extra)
    return ctx, bounds


def session_refused(error):
    """Bounds, start time or topology unavailable: no role was touched."""
    return check('session', False, 'sealed bounds, node start times and shard topology available',
                 {'reason': str(error)})


def procedure_context(mode, assembly, manifest, evidence, row, record, context=None, **extra):
    """The persisted start-up derivation and the session context; RestartRefused before any role is touched."""
    # Shared by the SP2-13 steps of one session: the derivation is deterministic and written once, so every
    # restarted role runs exactly the persisted command.
    derived = evidence.parent / 'sp2-13-persisted-startup'
    derived.mkdir(mode=0o700, exist_ok=True)
    persisted = PersistedStartup(manifest['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], derived, manifest)
    row({'kind': 'composed-persisted-startup', **persisted.evidence()})
    record['persisted_startup'] = persisted.evidence()
    ctx, bounds = session(mode, manifest, persisted, LinuxProcesses(), loopback_get, evidence, row,
                          context=context, node_runner=Path(assembly) / 'pinned/node-source/node/nodeRunner.go',
                          **extra)
    record['bounds'] = bounds
    if ctx.budget is not None:
        row({'kind': 'composed-budget', **ctx.budget.evidence()})
    return ctx


def run_op05(assembly, manifest, evidence, row, record):
    try:
        ctx = procedure_context('op05', assembly, manifest, evidence, row, record)
    except RestartRefused as error:
        return [session_refused(error)]
    spec = importlib.util.spec_from_file_location('frozen_launcher', assembly / 'operator/launch_startup_view.py')
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    checks, roles = op05(ctx, genesis_probes(assembly / 'package', launcher.p9_shard_of))
    record.update(roles=roles, budget=ctx.budget.evidence())
    return checks


# mode: (record file, schema, procedure, run); run is looked up when called.
PROCEDURES = {'op05': ('OP05_RESTART.json', OP05_SCHEMA, 'Runbook OP-05',
                       lambda *args: run_op05(*args))}


def main(argv, procedures=None, exit_mode=True, usage=None, runtime_kind='ordinary'):
    procedures = PROCEDURES if procedures is None else procedures
    modes = tuple(procedures) + (('exit',) if exit_mode else ())
    if len(argv) != 4 or argv[0] not in modes:
        raise SystemExit(usage or __doc__)
    mode, assembly, manifest_sha, evidence = argv[0], Path(argv[1]).resolve(strict=True), argv[2], Path(argv[3])
    manifest_path = assembly / 'manifest.json'
    if digest(manifest_path) != manifest_sha:
        raise SystemExit('manifest digest differs')
    manifest = selected_runtime_manifest(manifest_path, manifest_path.read_bytes())
    if mode == 'exit':
        evidence.mkdir(mode=0o700)
        try:
            checks = exit_check(Path(manifest['package_root']))
        except Exception as error:   # an unreadable process table is a failed confirmation, never an escape
            checks = [procedure_error('OP-05 shutdown', error, {})]
        result = result_record(EXIT_SCHEMA, 'Runbook OP-05 shutdown', checks, {})
        write_once(evidence / 'SP213_EXIT.json', result)
        print(json.dumps({'kind': 'composed-result', 'procedure': 'Runbook OP-05 shutdown',
                          'status': result['status']}, sort_keys=True), flush=True)
        return 0 if result['status'] == PASS else 1
    if runtime_kind not in ('ordinary', 'lifecycle'):
        raise SystemExit('unknown sealed runtime kind')
    inventory = runtime_kind + '-runtime.sha256'
    if digest(assembly / inventory) != manifest.get(runtime_kind + '_runtime_sha256'):
        raise SystemExit('sealed %s runtime inventory differs' % runtime_kind)
    subprocess.run(['sha256sum', '--check', '--status', inventory], cwd=assembly, check=True)
    evidence.mkdir(mode=0o700)
    evidence = evidence.resolve(strict=True)
    row = lambda r: print(json.dumps(r, sort_keys=True), flush=True)  # noqa: E731
    name, schema, procedure, run = procedures[mode]
    out = evidence / name
    record = {}
    try:
        checks = run(assembly, manifest, evidence, row, record)
    except Exception as error:      # every exit path writes its result record with the state reached so far
        checks = [procedure_error(procedure, error, {})]
    result = result_record(schema, procedure, checks, record)
    write_once(out, result)
    row({'kind': 'composed-result', 'procedure': procedure, 'status': result['status'], 'record': str(out)})
    return 0 if result['status'] == PASS else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
