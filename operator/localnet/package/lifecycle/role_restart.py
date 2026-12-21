#!/usr/bin/env python3
"""SP2-13 OP-05: restart_role(role_id), a single-role persisted restart in the same working directory.

Persisted is not a toggle. Node 286d0e6590 derives it from a validated start-up record only:
  cmd/node/drwaStartupRecord.go:320-356  readDRWAStartupRecord: Mode "persisted" carries no
                                         OriginalReleaseWaitMilliseconds/OriginalReleaseMaxBytes;
  cmd/node/drwaStartupRecord.go:416-417  Mode "persisted" if and only if Programmes is empty;
  cmd/node/drwaStartupRecord.go:425      Programmes equal the main config's DRWAInitialProgrammeInputs,
                                         so the restart main config carries none;
  cmd/node/drwaStartupRecord.go:360-385  startupConfiguration: the restart may omit only that list;
                                         RestartConfigDigest is the rest of the typed config;
  cmd/node/drwaStartupRecord.go:387-407  predecessorConfiguration: Predecessor is the original record
                                         with the same ChainID, GenesisEpoch, Identity, Limits, Profile,
                                         Release, Overlay, Nodes and minimums, and the same role;
  cmd/node/drwaStartupRecord.go:473      Persisted: !original.
  node/nodeRunner.go:108-111, 161-188    a Persisted start runs validateDRWARestartStore and takes no grant.
Original start-up (acquireDRWAOriginal) is the only grant path. This module never reads, reuses, writes or
reissues a grant, never changes grant issuance, never wipes storage and never resets a nonce.

Stop (coordinator decision, 7 Dec): the upstream signal, narrowed to one target. Upstream stopSingleValidator /
stopSingleObserver (scripts/testnet/include/validators.sh, observers.sh) call terminal.sh stopProcessByPort, which
is sendSignalToProcessByPort $port 2: signal 2 (SIGINT) to every pid of `lsof -t -i:<port>`. That selector also
returns every peer holding a connection to the port, so this module never signals by port. It sends the same
signal 2 to the ONE verified role process only, through a pidfd opened before its start ticks, executable
device/inode, cwd and argv are verified again, so a reused pid can never receive it.
Start: the upstream start functions cannot express Persisted (config.sh assembleNativeDRWAStartupConfigArgs always
passes config_<role>.toml, which carries the programme inputs). The start therefore runs the role's running
command in its sealed cwd with exactly two operands replaced, -config (restart main config) and
--drwa-startup-record (persisted record anchor), under its own five-second escalation wrapper. The original
native panes use a 20-second stop grace after X74's startup correction; this persisted-restart path sends SIGINT
to the verified child, never to its timeout wrapper, so its five-second escalation is not armed during a clean
restart. Both wrappers use LOCALNET_MAX_SECONDS from sealed package/local-overrides.sh as the runtime limit.
A persisted start without its exact wrapper is refused.
"""
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import select
import shlex
import signal
import subprocess
import time
import tomllib

INPUTS = 'DRWAInitialProgrammeInputs'
INPUTS_HEADER = '[[GeneralSettings.' + INPUTS + ']]'
ORIGINAL_KEYS = {'Mode', 'ChainID', 'GenesisEpoch', 'MinimumMaxEverTokens', 'MinimumRegistryProofBytes',
                 'OriginalReleaseWaitMilliseconds', 'OriginalReleaseMaxBytes', 'Nodes', 'Overlay', 'Profile',
                 'Release', 'Limits', 'Identity', 'Programmes', 'Roles'}
CARRIED_SCALARS = ('ChainID', 'GenesisEpoch', 'MinimumMaxEverTokens', 'MinimumRegistryProofBytes')
CARRIED_TABLES = ('Nodes', 'Overlay', 'Profile', 'Release', 'Limits', 'Identity')
ROLE_ID = re.compile(r'(validator|observer)([0-9]+)')
META = 4294967295
TIMEOUT_WRAPPER = ['/usr/bin/timeout', '--signal=INT', '--kill-after=5s']
RUNTIME_LIMIT = re.compile(r'export LOCALNET_MAX_SECONDS=([^\s]*)')


class ProcedureStop(Exception):
    """An error that ends the whole procedure rather than one role: never recorded as a failed restart. Every handler
    in this kit that can see one (inside the cap alarm) re-raises it unchanged. Defined here, the lowest module, so
    that the role layer can re-raise it too; restart_procedure re-exports it with its BudgetExceeded."""


class RestartRefused(Exception):
    """Refused before the role process was signalled; the role keeps running."""


class RestartFailed(Exception):
    """The role was stopped through the upstream mechanism, but its persisted start was not established."""


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def selected_runtime_manifest(manifest_path, raw):
    """Bind operational paths to the selected manifest, after its digest check."""
    manifest_path = Path(manifest_path).resolve(strict=True)
    public = json.loads(raw)
    expected = public.get('public_path_resolver_sha256')
    if expected is None:
        if not Path(public.get('package_root', '')).is_absolute():
            raise RestartRefused('legacy package root is not absolute')
        return public
    resolver = manifest_path.parent / 'public_manifest_paths.py'
    if (not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected) or
            resolver.is_symlink() or not resolver.is_file() or sha256(resolver.read_bytes()) != expected):
        raise RestartRefused('selected public path resolver differs')
    spec = importlib.util.spec_from_file_location('selected_lifecycle_public_paths', resolver)
    paths = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(paths)
    result = paths.selected_runtime_manifest(manifest_path, raw)
    if Path(result['package_root']) != manifest_path.parent / 'package':
        raise RestartRefused('selected lifecycle package root differs')
    return result


def parse_anchor(anchor):
    sha, _, rest = anchor.partition(':')
    size, _, path = rest.partition(':')
    if not re.fullmatch('[0-9a-f]{64}', sha) or not re.fullmatch('[1-9][0-9]*', size) or \
            not path.startswith('/') or os.path.normpath(path) != path:
        raise RestartRefused('persisted derivation failed: start-up anchor is not <sha256>:<bytes>:<absolute path>')
    return sha, int(size), Path(path)


def read_pinned(path, sha, size):
    """The checks of factory/core ReadDRWAPinnedStartupInput, read-only, before anything is derived."""
    path = Path(path)
    if path.is_symlink() or not path.is_file() or os.path.realpath(path) != str(path):
        raise RestartRefused('persisted derivation failed: pinned member is not a canonical regular file: ' + str(path))
    raw = path.read_bytes()
    if len(raw) != size or sha256(raw) != sha:
        raise RestartRefused('persisted derivation failed: pinned member differs from its pin: ' + str(path))
    return raw


def member(path, raw):
    return {'Path': str(path), 'SHA256': sha256(raw), 'Bytes': len(raw)}


# One field of a programme input table: a TOML basic string without escapes or control characters, as
# seal-package.py writes it.
INPUT_FIELD = re.compile(r'(Path|SHA256) = "([^"\\\x00-\x1f\x7f]*)"')


def restart_config_text(original, programmes):
    """The restart main config: the original bytes with exactly the [[GeneralSettings.DRWAInitialProgrammeInputs]]
    tables removed, every other byte kept. The node allows exactly this (cmd/node/drwaStartupRecord.go:372-374 at
    286d0e6590, "The restart may omit only the genesis-only input list"; a persisted record carries no programmes,
    bindDRWAStartupRecord :417-425) and itself re-derives the typed restart config of the predecessor and compares
    it (startupConfiguration :359-385, predecessorConfiguration :387-410).

    The node config is never parsed as a whole: it uses multi-line inline tables, which the node's own TOML
    reader accepts and TOML 1.0 does not. A narrow reader reads only the removed tables: each holds exactly one
    Path and one SHA256 basic string (blank and comment lines aside), and together they must equal the original
    record's Programmes. Anything else, or the input name anywhere outside those headers, refuses."""
    lines = original.split('\n')
    if original.count(INPUTS) != sum(1 for line in lines if line.strip() == INPUTS_HEADER):
        raise RestartRefused('persisted derivation failed: programme inputs named outside their table headers')
    out, found, i = [], [], 0
    while i < len(lines):
        if lines[i].strip() != INPUTS_HEADER:
            out.append(lines[i])
            i += 1
            continue
        entry, i = {}, i + 1
        while i < len(lines) and not lines[i].lstrip().startswith('['):
            field = lines[i].strip()
            if field and not field.startswith('#'):
                match = INPUT_FIELD.fullmatch(field)
                if not match or match.group(1) in entry:
                    raise RestartRefused('persisted derivation failed: a programme input table holds more than one '
                                         'Path and one SHA256 string')
                entry[match.group(1)] = match.group(2)
            i += 1
        if set(entry) != {'Path', 'SHA256'}:
            raise RestartRefused('persisted derivation failed: a programme input table lacks its Path or SHA256')
        found.append(entry)
    if not found:
        raise RestartRefused('persisted derivation failed: original main config has no programme inputs')
    if found != list(programmes):
        raise RestartRefused('persisted derivation failed: programme inputs differ from the original record')
    return '\n'.join(out)


def sealed_member(manifest, path, raw):
    """Byte equality of a pinned file with the sealed package: its SHA-256 and size equal the manifest member of
    the same package-relative path."""
    root = Path(manifest['package_root'])
    try:
        relative = Path(path).relative_to(root).as_posix()
    except ValueError:
        relative = None
    sealed = manifest.get('members', {}).get(relative) if relative else None
    if not isinstance(sealed, dict) or sealed.get('sha256') != sha256(raw) or sealed.get('bytes') != len(raw):
        raise RestartRefused('persisted derivation failed: not the sealed package member: ' + str(path))
    return {'member': relative, 'sha256': sealed['sha256'], 'bytes': sealed['bytes']}


def _value(value):
    if type(value) is bool:
        return 'true' if value else 'false'
    if type(value) is int or type(value) is str:
        return json.dumps(value, ensure_ascii=True)
    if type(value) is list and all(type(v) in (int, str) for v in value):
        return '[' + ', '.join(json.dumps(v, ensure_ascii=True) for v in value) + ']'
    raise RestartRefused('persisted derivation failed: unsupported start-up record value ' + repr(value)[:60])


def _table(name, table, out, array=False):
    out.append('')
    out.append(('[[%s]]' if array else '[%s]') % name)
    nested = []
    for key, value in table.items():
        if isinstance(value, dict):
            nested.append((key, value))
        else:
            out.append('%s = %s' % (key, _value(value)))
    for key, value in nested:
        _table(name + '.' + key, value, out)


def render_record(record):
    """TOML in the field style of seal-package.py; checked by parsing it back."""
    out = []
    for key, value in record.items():
        if not isinstance(value, (dict, list)) or (type(value) is list and not any(isinstance(v, dict) for v in value)):
            out.append('%s = %s' % (key, _value(value)))
    for key, value in record.items():
        if isinstance(value, dict):
            _table(key, value, out)
    for key, value in record.items():
        if type(value) is list and value and all(isinstance(v, dict) for v in value):
            for entry in value:
                _table(key, entry, out, array=True)
    text = '\n'.join(out) + '\n'
    if tomllib.loads(text) != record:
        raise RestartRefused('persisted derivation failed: rendered record does not parse back to itself')
    return text


def persisted_record(original, predecessor, restart_members):
    """Mode "persisted": the original's carried fields, no programmes, the original as Predecessor, and every
    role's MainConfig replaced by the restart config derived from that role's original main config."""
    unknown = set(original) - ORIGINAL_KEYS
    if unknown:
        raise RestartRefused('persisted derivation failed: unknown original record fields ' + ', '.join(sorted(unknown)))
    if original.get('Mode') != 'original' or not original.get('Programmes'):
        raise RestartRefused('persisted derivation failed: predecessor is not an original record with programmes')
    missing = [k for k in CARRIED_SCALARS + CARRIED_TABLES + ('Roles',) if k not in original]
    if missing:
        raise RestartRefused('persisted derivation failed: original record lacks ' + ', '.join(missing))
    record = {'Mode': 'persisted'}
    record.update({k: original[k] for k in CARRIED_SCALARS})
    record.update({k: original[k] for k in CARRIED_TABLES})
    record['Predecessor'] = predecessor
    roles = []
    for role in original['Roles']:
        main = role.get('MainConfig', {}).get('Path')
        history = role.get('NativeHistory')
        if (main not in restart_members or
                set(role) != {'WorkingDirectory', 'OriginalDatabasePath', 'MainConfig', 'NativeHistory'} or
                not isinstance(history, dict) or set(history) != {'Bytes', 'Entries'} or
                any(type(history[key]) is not int or history[key] <= 0 for key in ('Bytes', 'Entries'))):
            raise RestartRefused('persisted derivation failed: role main config or admitted NativeHistory missing')
        roles.append({'WorkingDirectory': role['WorkingDirectory'],
                      'OriginalDatabasePath': role['OriginalDatabasePath'],
                      'MainConfig': restart_members[main], 'NativeHistory': history})
    record['Roles'] = roles
    return record


def write_once(path, raw):
    """A derived input is written once; an identical later derivation reuses it, any other content refuses."""
    path = Path(path)
    try:
        with path.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
            raise RestartRefused('persisted derivation failed: a different derived input exists: ' + str(path)) from None
    os.chmod(path, 0o444)


class PersistedStartup:
    """Derived once per procedure, before any role is signalled. Out of the sealed package (its identity is
    unchanged); the node reads each file through its own pinned reader."""

    def __init__(self, original_anchor, out_dir, manifest):
        out_dir = Path(out_dir)
        if not out_dir.is_absolute() or os.path.realpath(out_dir) != str(out_dir) or not out_dir.is_dir():
            raise RestartRefused('persisted derivation failed: output directory is not canonical: ' + str(out_dir))
        sha, size, path = parse_anchor(original_anchor)
        raw = read_pinned(path, sha, size)
        self.sealed = {str(path): sealed_member(manifest, path, raw)}
        try:
            # The start-up record is the package's own file (seal-package.py), not node configuration; it is
            # TOML 1.0 and its rendered persisted successor is checked by parsing it back (render_record).
            original = tomllib.loads(raw.decode())
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            raise RestartRefused('persisted derivation failed: original record is not TOML') from None
        if not isinstance(original.get('Roles'), list):
            raise RestartRefused('persisted derivation failed: original record has no roles')
        for role in original['Roles']:
            history = role.get('NativeHistory') if isinstance(role, dict) else None
            if (not isinstance(history, dict) or set(history) != {'Bytes', 'Entries'} or
                    any(type(history[key]) is not int or history[key] <= 0 for key in ('Bytes', 'Entries'))):
                raise RestartRefused('persisted derivation failed: admitted NativeHistory missing')
        restart_members, self.restart_configs = {}, {}
        for role in original['Roles']:
            main = role.get('MainConfig') if isinstance(role, dict) else None
            if not isinstance(main, dict) or set(main) != {'Path', 'SHA256', 'Bytes'}:
                raise RestartRefused('persisted derivation failed: role main config member malformed')
            if main['Path'] in restart_members:
                continue
            source = read_pinned(main['Path'], main['SHA256'], main['Bytes'])
            self.sealed[main['Path']] = sealed_member(manifest, main['Path'], source)
            target = out_dir / ('restart-' + Path(main['Path']).name)
            try:
                text = restart_config_text(source.decode(), original.get('Programmes') or []).encode()
            except UnicodeDecodeError:
                raise RestartRefused('persisted derivation failed: main config is not UTF-8') from None
            write_once(target, text)
            restart_members[main['Path']] = member(target, text)
            self.restart_configs[main['Path']] = str(target)
        record = persisted_record(original, member(path, raw), restart_members)
        text = render_record(record).encode()
        target = out_dir / 'drwa-startup-record-persisted.toml'
        write_once(target, text)
        self.anchor = '%s:%d:%s' % (sha256(text), len(text), target)
        self.original_anchor = original_anchor
        self.roles = {r['WorkingDirectory']: r for r in original['Roles']}

    def evidence(self):
        return {'persisted_anchor': self.anchor, 'predecessor_anchor': self.original_anchor,
                'restart_configs': dict(sorted(self.restart_configs.items())),
                'sealed_members': dict(sorted(self.sealed.items()))}


def flag_value(argv, flag):
    hits = [i for i, a in enumerate(argv) if a == flag]
    if len(hits) != 1 or hits[0] + 1 >= len(argv):
        raise RestartRefused('role argv must carry exactly one ' + flag)
    return argv[hits[0] + 1]


def persisted_argv(argv, restart_config, anchor):
    out = list(argv)
    for flag, value in (('-config', restart_config), ('--drwa-startup-record', anchor)):
        flag_value(out, flag)
        out[out.index(flag) + 1] = value
    return out


def names_working_directory(argv, working_directory):
    return '-working-directory' in argv and argv.index('-working-directory') + 1 < len(argv) and \
        argv[argv.index('-working-directory') + 1] == working_directory


STAT_FIELDS = 52        # proc_pid_stat(5) since Linux 3.5: pid, (comm), state and 49 numeric fields
# The upstream record of a node stopped by its user's signal (node/nodeRunner.go waitForSignal L1153
# log.Info("terminating at user's signal...") on the "node" logger), as one whole PlainFormatter line
# (mx-chain-logger-go v1.2.0 formatPlainString: level, [time], [logger] padded to 20, correlation padded to 14,
# message padded to 40, no argument); a substring or a line still being written is never the record.
TERMINATED_AT_SIGNAL = re.compile(
    re.escape('INFO ') + r'\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\] ' +
    re.escape('[node]'.ljust(20)) + r' \[[^\]\s/]*/[0-9]+/[0-9]+/[^\]\s]*\] +' +
    re.escape("terminating at user's signal...".ljust(40)) + ' ')


def stat_fields(text, pid):
    """The fields of one complete /proc/<pid>/stat record: '<pid> (<comm>) <state> ' and 49 integers, ending in a
    newline. Anything else (truncated, another pid, a non-numeric field) raises ValueError: never a partial record."""
    close = text.rfind(')')
    head, rest = text[:close], text[close + 2:]
    if close < 0 or not text.endswith('\n') or text[close + 1:close + 2] != ' ' or \
            head.split(' (', 1)[0] != str(pid) or ' (' not in head:
        raise ValueError('stat record of pid %s incomplete' % pid)
    fields = rest.split()
    if len(fields) != STAT_FIELDS - 2 or not re.fullmatch('[A-Za-z]', fields[0]) or \
            not all(re.fullmatch('-?[0-9]+', f) for f in fields[1:]):
        raise ValueError('stat record of pid %s incomplete: %d fields after the name' % (pid, len(fields)))
    return fields


def cmdline_argv(raw):
    """The argv of one complete /proc/<pid>/cmdline record: empty (kernel thread, exited process) or NUL-terminated
    fields. A record whose last field is not NUL-terminated raises ValueError: its last field is never dropped. Used
    for the facts of a process this layer verifies or signals (the sealed node, which never rewrites its argv)."""
    if raw and not raw.endswith(b'\0'):
        raise ValueError('command line record incomplete (not NUL-terminated)')
    return [os.fsdecode(a) for a in raw.split(b'\0')[:-1]]


def proc_exited(entry):
    """True only on a positive observation that the process of a /proc entry has exited: the directory is gone
    (ENOENT), or its complete stat record (stat_fields) shows state Z or X. Anything unreadable or incomplete is
    False."""
    try:
        os.lstat(entry)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        fields = stat_fields((entry / 'stat').read_text(), entry.name)
    except (OSError, ValueError):
        return False
    return fields[0] in ('Z', 'X')


def loopback_port(endpoint):
    match = re.fullmatch(r'127\.0\.0\.1:([0-9]{1,5})', endpoint or '')
    if not match:
        raise RestartRefused('role REST endpoint is not 127.0.0.1: ' + str(endpoint))
    return int(match[1])


def role_entry(manifest, role_id):
    match = ROLE_ID.fullmatch(role_id or '')
    roles = [r for r in manifest.get('roles', []) if r.get('id') == role_id]
    if not match or len(roles) != 1:
        raise RestartRefused('unknown role ' + repr(role_id))
    return match[1], int(match[2]), roles[0]


def native_runtime_seconds(manifest):
    """nativeRuntimeLimit of terminal.sh:18-23, read from the sealed package member local-overrides.sh."""
    path = Path(manifest.get('operator_env', {}).get('LOCAL_OVERRIDES', ''))
    want = manifest.get('members', {}).get('local-overrides.sh', {}).get('sha256')
    if path.name != 'local-overrides.sh' or Path(manifest.get('package_root', '')) / 'local-overrides.sh' != path:
        raise RestartRefused('runtime limit unavailable: LOCAL_OVERRIDES is not the sealed package member')
    try:
        raw = path.read_bytes()
    except OSError:
        raise RestartRefused('runtime limit unavailable: local-overrides.sh unreadable') from None
    if sha256(raw) != want:
        raise RestartRefused('runtime limit unavailable: local-overrides.sh differs from the sealed member')
    values = RUNTIME_LIMIT.findall(raw.decode(errors='replace'))
    enabled=(manifest.get('sp218_feature_mode')=='enabled' and manifest.get('sp218_account_mode')=='unmarked')
    if enabled:
        profile=Path(manifest['package_root'])/'soak/runtime-seconds'
        scope=Path(manifest['package_root'])/'soak/runtime-scope'
        expected=(f'export LOCALNET_MAX_SECONDS=6000\n',
                  'export LOCALNET_RUNTIME_PROFILE=package-u\n',
                  f'export LOCALNET_SOAK_PROFILE_FILE={shlex.quote(str(profile))}\n',
                  'export LOCALNET_SOAK_PROFILE_SHA256=46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5\n',
                  f'export LOCALNET_RUNTIME_SCOPE_FILE={shlex.quote(str(scope))}\n',
                  'export LOCALNET_RUNTIME_SCOPE_SHA256=762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe\n')
        if (values!=['6000'] or any(raw.decode().count(line)!=1 for line in expected) or
                profile.is_symlink() or not profile.is_file() or profile.read_bytes()!=b'6000\n' or
                manifest['members'].get('soak/runtime-seconds')!=
                {'sha256':'46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5','bytes':5} or
                scope.is_symlink() or not scope.is_file() or scope.read_bytes()!=b'package-u\n' or
                manifest['members'].get('soak/runtime-scope')!=
                {'sha256':'762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe','bytes':10}):
            raise RestartRefused('selected U runtime profile differs')
        return 6000
    if (len(values) != 1 or not re.fullmatch('[0-9]{1,4}', values[0]) or int(values[0]) not in (600, 3600) or
            (Path(manifest['package_root'])/'soak/runtime-scope').exists() or
            'soak/runtime-scope' in manifest.get('members', {}) or
            any('LOCALNET_RUNTIME_PROFILE='+name in raw.decode() for name in ('soak','package-u'))):
        raise RestartRefused('runtime limit unavailable: LOCALNET_MAX_SECONDS is not one value in selected 600/3600 s limits')
    if int(values[0]) == 3600:
        launcher = Path(manifest['package_root']).parent / 'pinned/node-source/scripts/testnet/include/terminal.sh'
        if not launcher.is_file() or not (
                '"$seconds" -le 3600' in launcher.read_text() or
                all(part in launcher.read_text() for part in (
                    'local limit=3600', 'case ${LOCALNET_RUNTIME_PROFILE:-legacy} in',
                    'legacy|op01) ;;', '"$seconds" -le "$limit"'))):
            raise RestartRefused('runtime limit unavailable: selected Node launcher does not admit 3600 s')
    return int(values[0])


def wrapped(argv, seconds):
    return TIMEOUT_WRAPPER + ['%ds' % seconds] + list(argv)


def require_wrapper(argv, max_seconds=600):
    if list(argv[:3]) != TIMEOUT_WRAPPER or len(argv) < 5 or not re.fullmatch('[1-9][0-9]{0,4}s', argv[3]) or \
            int(argv[3][:-1]) > max_seconds:
        raise RestartRefused('a node start without the native /usr/bin/timeout runtime limit is refused')


# The SP2-13 bounds the sealed manifest carries (seal-package.py, DRWA_SP2_13_PROCEDURES). Each is a whole number
# of seconds in 1..600; spare is the margin kept before the native runtime limit of the earliest node process.
BOUND_KEYS = ('stop_seconds', 'ready_seconds', 'reload_seconds', 'agreement_seconds', 'spare_seconds')


def restart_bounds(manifest):
    bounds = manifest.get('sp2_13_bounds')
    if not isinstance(bounds, dict) or set(bounds) != set(BOUND_KEYS) or \
            any(type(bounds[k]) is not int or not 1 <= bounds[k] <= 600 for k in BOUND_KEYS):
        raise RestartRefused('sealed SP2-13 bounds unavailable: sp2_13_bounds must hold exactly %s, each 1..600'
                             % ', '.join(BOUND_KEYS))
    return dict(bounds)


# The pinned node's graceful close path after SIGINT (node/nodeRunner.go at 286d0e6590): each line must be present
# exactly once, or the derivation of the stop floor no longer holds.
CLOSE_PATH = (
    re.compile(r'^\tmaxTimeToClose = ([0-9]+) \* time\.Second$', re.M),
    re.compile(r'^\tcloseComponentsDelay := time\.Millisecond \* time\.Duration\(managedCoreComponents\.'
               r'ChainParametersHandler\(\)\.CurrentChainParameters\(\)\.RoundDuration\)$', re.M),
    re.compile(r'^\ttime\.Sleep\(closeComponentsDelay\)$', re.M),
    re.compile(r'^\tcase <-time\.After\(maxTimeToClose \+ closeComponentsDelay\):$', re.M),
)
ROUND_DURATION = re.compile(r'^\s*\{ EnableEpoch = [0-9]+, RoundDuration = ([0-9]+),', re.M)


def node_close_seconds(node_runner, configs):
    """maxTimeToClose + the largest RoundDuration of ChainParametersByEpoch in every given main config: the time
    after which the pinned node's waitForSignal stops waiting for its components and force-closes, read from the
    source and the package, never assumed. It is a floor of the stop, not a bound of the process exit: the path
    after waitForSignal returns (cmd/node/main.go fileLogging close, app.Run) has no bound of its own.
    Only the ChainParametersByEpoch block is read; the node configuration is never parsed as a whole."""
    source = Path(node_runner).read_text()
    found = [pattern.findall(source) for pattern in CLOSE_PATH]
    if any(len(hits) != 1 for hits in found):
        raise ValueError('the pinned node close path differs from the derivation: ' +
                         ', '.join(p.pattern[:40] for p, hits in zip(CLOSE_PATH, found) if len(hits) != 1))
    rounds = {}
    for config in configs:
        text = Path(config).read_text()
        start = text.index('\n    ChainParametersByEpoch = [\n')
        block = text[start:text.index('\n    ]\n', start)]
        values = [int(v) for v in ROUND_DURATION.findall(block)]
        if not values or len(values) != block.count('RoundDuration'):
            raise ValueError('ChainParametersByEpoch RoundDuration unreadable: ' + str(config))
        rounds[Path(config).name] = values
    if not rounds:
        raise ValueError('no main config given')
    largest = max(max(v) for v in rounds.values())
    seconds = int(found[0][0]) + math.ceil(largest / 1000)
    return seconds, {'max_time_to_close_seconds': int(found[0][0]), 'round_duration_ms': rounds,
                     'close_seconds': seconds}


def stop_floor(manifest, node_runner):
    """(sealed stop_seconds >= the pinned node close floor, evidence): the one predicate of the dry preflight (P12)
    and of the live OP-05 session (require_stop_floor). Unreadable bounds, source or configs raise."""
    stop = restart_bounds(manifest)['stop_seconds']
    configs = sorted({flag_value(role['argv'], '-config') for role in manifest['roles']})
    seconds, evidence = node_close_seconds(node_runner, configs)
    return stop >= seconds, {'stop_seconds': stop, **evidence}


def require_stop_floor(manifest, node_runner):
    """The live OP-05 precondition: refused before any role when stop_floor does not hold or cannot be read."""
    try:
        ok, evidence = stop_floor(manifest, node_runner)
    except (OSError, ValueError, TypeError, KeyError, RestartRefused) as error:
        raise RestartRefused('stop floor unavailable: %s: %s' % (type(error).__name__, error)) from None
    if not ok:
        raise RestartRefused('sealed stop_seconds %d is below the pinned node close floor %d s'
                             % (evidence['stop_seconds'], evidence['close_seconds']))
    return evidence


# OP-05 runs one observer and one validator of every shard (restart_procedure.restart_plan); one sealed package
# restarts the part of that set its manifest lists in sp2_13_op05_roles, as [shard, kind] pairs in plan order, the
# shard a number or "metachain" (coordinator decision of 7 Dec: two packages of four roles each).
ROLE_KINDS = ('observer', 'validator')


def op05_roles(manifest):
    """The sealed OP-05 role set: a list of (shard, kind), shard an int or META, no repetition, not empty."""
    listed = manifest.get('sp2_13_op05_roles')
    roles = []
    if isinstance(listed, list) and listed:
        for item in listed:
            if not (isinstance(item, list) and len(item) == 2 and item[1] in ROLE_KINDS and
                    (item[0] == 'metachain' or (type(item[0]) is int and 0 <= item[0] < META))):
                roles = []
                break
            roles.append((META if item[0] == 'metachain' else item[0], item[1]))
    if not roles or len(set(roles)) != len(roles):
        raise RestartRefused('sealed OP-05 role set unavailable: sp2_13_op05_roles must list distinct '
                             '[shard, "observer"|"validator"] pairs')
    return roles


def first_node_start(manifest, processes):
    """Unix time at which the earliest sealed node process started, read from /proc (start ticks after boot).
    Every sealed role must have exactly one running process. One second earlier than measured: btime is whole
    seconds (truncated) and the native timeout wrapper forks the node just after its own countdown began."""
    starts = {}
    for role in manifest.get('roles', []):
        working_directory = flag_value(role['argv'], '-working-directory')
        procs = processes.running(working_directory, str(Path(role['cwd']) / 'node'))
        if len(procs) != 1:
            raise RestartRefused('start time unavailable: %d running processes for %s' % (len(procs), role.get('id')))
        starts[role['id']] = processes.start_unix(procs[0]['start_ticks'])
    if not starts:
        raise RestartRefused('start time unavailable: no sealed role')
    return min(starts.values()) - 1.0, starts


class LinuxProcesses:
    """The real process layer, used only inside the admitted session namespace."""

    def __init__(self, env=None):
        self.env = dict(os.environ if env is None else env)
        self.allowed_runtime_seconds = 600
        self.watches = {}       # (pid, start ticks) -> the pidfd of a process this layer signalled; None once exited

    def identity(self, path):
        info = os.stat(path)
        return info.st_dev, info.st_ino

    def digest(self, path):
        with open(path, 'rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    def canonical(self, path):
        return os.path.realpath(path) == str(path) and os.path.isdir(path)

    def nonempty(self, path):
        return os.path.isdir(path) and bool(os.listdir(path))

    def start_unix(self, start_ticks):
        """/proc/<pid>/stat starttime (clock ticks after boot) as Unix time, with /proc/stat btime."""
        text = Path('/proc/stat').read_text()
        # One complete 'btime <seconds>' line of a complete (newline-terminated) record; anything else refuses.
        boot = [m[1] for m in re.finditer(r'^btime ([0-9]+)$', text, re.M)] if text.endswith('\n') else []
        if len(boot) != 1 or len([l for l in text.splitlines() if l.startswith('btime')]) != 1 or \
                type(start_ticks) is not int or start_ticks < 0:
            raise RestartRefused('start time unavailable: boot time or start ticks unreadable')
        return int(boot[0]) + start_ticks / os.sysconf('SC_CLK_TCK')

    def facts(self, pid):
        """Start ticks, executable device/inode, cwd and argv of one /proc entry; None only when its process has
        positively exited (proc_exited). Any other unreadable or malformed fact refuses: never taken as absence."""
        proc = Path('/proc', str(pid))
        try:
            rest = stat_fields((proc / 'stat').read_text(), pid)
            return {'pid': pid, 'start_ticks': int(rest[19]), 'ppid': int(rest[1]),
                    'exe': self.identity(proc / 'exe'), 'cwd': os.readlink(proc / 'cwd'),
                    'argv': cmdline_argv((proc / 'cmdline').read_bytes())}
        except (OSError, ValueError) as error:
            if proc_exited(proc):
                return None
            raise RestartRefused('process facts of pid %d unreadable: %s: %s' % (pid, type(error).__name__, error)) \
                from None

    def running(self, working_directory, binary):
        """The processes of `binary` started with -working-directory `working_directory`. Candidates are chosen on
        the world-readable command line, then every fact of a candidate must be readable (facts). An entry counts
        as not one of them only on a positive observation: its complete command line (cmdline_argv) does not name
        the working directory, its executable is another image, or its process has exited (proc_exited); an
        unreadable or incomplete command line otherwise refuses, never taken as absence."""
        image, found = self.identity(binary), []
        for entry in os.listdir('/proc'):
            if not entry.isdigit():
                continue
            proc = Path('/proc', entry)
            try:
                argv = cmdline_argv((proc / 'cmdline').read_bytes())
            except (OSError, ValueError) as error:
                try:
                    other = self.identity(proc / 'exe') != image
                except OSError:
                    other = False
                if other or proc_exited(proc):
                    continue
                raise RestartRefused('command line of pid %s unreadable or incomplete: %s: %s'
                                     % (entry, type(error).__name__, error)) from None
            if not names_working_directory(argv, working_directory):
                continue
            facts = self.facts(int(entry))
            if facts is None or facts['exe'] != image or not names_working_directory(facts['argv'], working_directory):
                continue
            found.append(facts)
        return found

    def parent(self, pid):
        facts = self.facts(pid)
        return None if facts is None else facts['ppid']

    def interrupt(self, expected):
        """Upstream signal 2 (terminal.sh sendSignalToProcessByPort $1 2), narrowed to the one verified process:
        `lsof -t -i:<port>` also selects connected peers, so nothing is ever signalled by port. The pidfd is opened
        first and the facts are verified after it, so the signal can only reach the verified process."""
        try:
            fd = os.pidfd_open(expected['pid'])
        except ProcessLookupError:
            raise RestartRefused('role process vanished before its signal') from None
        try:
            now = self.facts(expected['pid'])
            keys = ('start_ticks', 'exe', 'cwd', 'argv')
            if now is None or any(now[k] != expected[k] for k in keys):
                raise RestartRefused('role process differs from the verified one; no signal sent')
            signal.pidfd_send_signal(fd, signal.SIGINT)
        except BaseException:
            os.close(fd)
            raise
        # The pidfd stays open: it refers to exactly this process, and its exit is observed through it (exited).
        self.watches[(expected['pid'], expected['start_ticks'])] = fd
        return {'signal': 'SIGINT', 'basis': 'upstream sendSignalToProcessByPort signal 2, one verified pid',
                'pid': expected['pid']}

    def exited(self, expected):
        """True only on a positive observation that the signalled process has terminated: its pidfd, opened before
        the signal, polls readable (pidfd_open(2): readable when the process it refers to terminates, for a child
        or not). False while it runs. /proc is not read, so unreadable or malformed process facts can never count
        as an exit; a process this layer did not signal, or an unusable pidfd, raises."""
        key = (expected['pid'], expected['start_ticks'])
        if key not in self.watches:
            raise RestartFailed('no exit observation for pid %d: it was not signalled here' % expected['pid'])
        fd = self.watches[key]
        if fd is None:
            return True
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        events = poller.poll(0)
        if any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events):
            raise RestartFailed('exit observation unusable for pid %d' % expected['pid'])
        if events:
            os.close(fd)
            self.watches[key] = None
            return True
        return False

    def start(self, argv, cwd, log_path):
        require_wrapper(argv,self.allowed_runtime_seconds)
        with open(log_path, 'xb') as log:
            return subprocess.Popen(argv, cwd=cwd, env=self.env, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, start_new_session=True)

    def exit_code(self, handle):
        return handle.poll()

    def handle_pid(self, handle):
        return handle.pid

    def log_names(self, directory):
        """The file names of a log directory; one that cannot be listed refuses, never an empty listing."""
        try:
            return sorted(p.name for p in Path(directory).iterdir() if p.is_file())
        except OSError as error:
            raise RestartRefused('log directory unreadable: %s: %s' % (type(error).__name__, error)) from None

    def read_logs(self, directory, names):
        """The logs, decoded strictly: bytes that are not UTF-8 raise (UnicodeDecodeError), never replaced."""
        return ''.join(Path(directory, n).read_bytes().decode('utf-8') for n in names)

    def open_logs(self, expected, directory):
        """Names of the files of `directory` that the verified process holds open (/proc/<pid>/fd): the upstream
        node file logger (mx-chain-logger-go v1.2.0 file/fileLogging.go recreateLogFile) keeps its current log file
        open as its log observer and as its redirected stderr. The process facts are verified before and after the
        read, so the names belong to that process; an unreadable fd table raises."""
        keys = ('start_ticks', 'exe', 'cwd', 'argv')

        def verified():
            now = self.facts(expected['pid'])
            if now is None or any(now[k] != expected[k] for k in keys):
                raise RestartRefused('role process differs from the verified one; its log is not identified')

        verified()
        fds, base, names = Path('/proc', str(expected['pid']), 'fd'), os.path.realpath(directory), set()
        try:
            entries = os.listdir(fds)
        except OSError as error:
            raise RestartRefused('open files of the role process unreadable: %s' % error) from None
        for entry in entries:
            try:
                target = os.readlink(fds / entry)
            except FileNotFoundError:   # closed since the listing: it cannot be the log the process keeps open
                continue
            except OSError as error:
                raise RestartRefused('open files of the role process unreadable: %s' % error) from None
            if os.path.dirname(target) == base:
                names.add(os.path.basename(target))
        verified()
        return sorted(names)


class RoleRestarter:
    """restart_role(role_id): upstream single-node stop, then the same binary, the same working directory, with
    the persisted start-up the node itself derives."""

    def __init__(self, manifest, persisted, processes, read, evidence_dir, emit=lambda row: None,
                 clock=time.time, sleep=time.sleep, stop_seconds=60, ready_seconds=300, exit_deadline=None,
                 replacements_deadline=None):
        # stop_seconds is the derived floor of one stop (stop_floor), kept free in the budget of every role. The
        # wait for a process exit is bounded only by the sealed budget: exit_deadline() (the procedure deadline)
        # for a restarted role, replacements_deadline() (the cap) for the replacements; none given, no role is
        # signalled and no replacement is waited for. The measured SIGINT-to-exit time is recorded.
        self.exit_deadline, self.replacements_deadline = exit_deadline, replacements_deadline
        self.manifest, self.persisted, self.processes, self.read = manifest, persisted, processes, read
        self.evidence_dir, self.emit, self.clock, self.sleep = Path(evidence_dir), emit, clock, sleep
        self.stop_seconds, self.ready_seconds, self.handles = stop_seconds, ready_seconds, {}
        self.replacements = []
        self.timing = {}
        self.runtime_seconds = native_runtime_seconds(manifest)
        if isinstance(processes,LinuxProcesses):
            processes.allowed_runtime_seconds=self.runtime_seconds

    def static(self, role_id):
        kind, index, role = role_entry(self.manifest, role_id)
        argv, cwd = list(role['argv']), role['cwd']
        working_directory = flag_value(argv, '-working-directory')
        sealed = self.persisted.roles.get(working_directory)
        if Path(working_directory).name != role_id or sealed is None or \
                not self.processes.canonical(working_directory):
            raise RestartRefused('working directory differs from the sealed role: ' + working_directory)
        if './node' not in argv:
            raise RestartRefused('role argv does not run the sealed ./node')
        binary = str(Path(cwd) / 'node')
        want = self.manifest['members']['node/node']['sha256']
        if self.processes.digest(binary) != want:
            raise RestartRefused('node binary differs from the sealed package member node/node')
        restart_config = self.persisted.restart_configs.get(sealed['MainConfig']['Path'])
        if flag_value(argv, '-config') != sealed['MainConfig']['Path'] or restart_config is None:
            raise RestartRefused('role main config differs from the sealed start-up record')
        new_argv = persisted_argv(argv, restart_config, self.persisted.anchor)
        return {'kind': kind, 'index': index, 'argv': argv, 'new_argv': new_argv, 'restart_config': restart_config,
                'cwd': cwd, 'binary': binary,
                'binary_sha256': want, 'working_directory': working_directory,
                'database': sealed['OriginalDatabasePath'],
                'rest_port': loopback_port(flag_value(argv, '-rest-api-interface'))}

    def status(self, port):
        metrics = self.read(port, '/node/status')
        return metrics.get('metrics') if isinstance(metrics, dict) else None

    def restart_role(self, role_id, observe=None):
        """observe(moment), when given, is called just before the stop signal ('before_stop') and after the old
        process exited, just before the new start ('at_restart'); its results are kept in the evidence."""
        self.timing = {'role': role_id}
        s = self.static(role_id)
        image = self.processes.identity(s['binary'])
        procs = self.processes.running(s['working_directory'], s['binary'])
        if len(procs) != 1 or procs[0]['cwd'] != s['cwd']:
            raise RestartRefused('expected exactly one running sealed process for %s, found %d' % (role_id, len(procs)))
        old = procs[0]
        # The upstream start (validators.sh / observers.sh assembleCommand_*, config.sh
        # assembleNativeDRWAStartupConfigArgs) runs the sealed command in the sealed order; nice execs ./node.
        # The running command must be exactly the sealed one, element by element, as an original start or as an
        # earlier persisted restart of this role, which differs only in the -config and --drwa-startup-record
        # operands at their sealed positions.
        start = s['argv'].index('./node')
        if old.get('exe') != image or old['argv'] not in (s['argv'][start:], s['new_argv'][start:]):
            raise RestartRefused('running command differs from the sealed role argv: ' + role_id)
        new_argv = wrapped(s['new_argv'], self.runtime_seconds)
        require_wrapper(new_argv,self.runtime_seconds)
        before = self.status(s['rest_port'])
        if not before or type(before.get('erd_highest_final_nonce')) is not int:
            raise RestartRefused('role status unavailable before restart: ' + role_id)
        if not self.processes.nonempty(s['database']):
            raise RestartRefused('role database is empty before restart: ' + role_id)
        logs = str(Path(s['working_directory']) / 'logs')
        logs_before = self.processes.log_names(logs)
        # The original process's own record of its commits (restart_procedure reload_check): the one log of this
        # working directory, held open by the verified running process. Anything else is refused before the signal.
        held = self.processes.open_logs(old, logs)
        if len(logs_before) != 1 or held != logs_before:
            raise RestartRefused('the log of the running process is not the one log of %s: held %s, present %s'
                                 % (role_id, held, logs_before))
        if self.exit_deadline is None or self.exit_deadline() - self.clock() < self.stop_seconds:
            raise RestartRefused('the sealed budget leaves less than the stop floor of %d s: %s'
                                 % (self.stop_seconds, role_id))
        overlap = {}
        if observe is not None:
            overlap['before_stop'] = observe('before_stop')
        stopping = self.clock()
        stop = self.processes.interrupt({'pid': old['pid'], 'start_ticks': old['start_ticks'], 'exe': image,
                                         'cwd': s['cwd'], 'argv': old['argv']})
        self.emit({'kind': 'composed-restart-stop', 'role': role_id, 'pid': old['pid'], 'upstream': stop})
        deadline = self.exit_deadline()
        self.timing['exit_deadline_unix'] = deadline
        # The exit must be observed positively (processes.exited) and that observation must complete no later than
        # the deadline: the clock is read after the observation returns, so an observation that started in time but
        # completed after the deadline fails too, and the replacement never starts.
        while True:
            if self.clock() > deadline:
                raise RestartFailed('role did not stop through the upstream mechanism within the sealed budget: '
                                    + role_id)
            try:
                gone = self.processes.exited({'pid': old['pid'], 'start_ticks': old['start_ticks']})
            except ProcedureStop:           # the cap: never a role-local failure
                raise
            except Exception as error:      # no positive observation: never taken as an exit
                raise RestartFailed('role exit not observable (%s: %s): %s' % (type(error).__name__, error,
                                                                               role_id)) from None
            observed = self.clock()
            if gone:
                if observed > deadline:
                    raise RestartFailed('role exit observed only after the sealed budget deadline: ' + role_id)
                break
            self.sleep(0.5)
        self.timing['stop_measured_seconds'] = observed - stopping
        if self.processes.identity(s['binary']) != image or self.processes.digest(s['binary']) != s['binary_sha256']:
            raise RestartFailed('node binary changed while the role was stopped: ' + role_id)
        if not self.processes.canonical(s['working_directory']) or not self.processes.nonempty(s['database']):
            raise RestartFailed('working directory or database changed while the role was stopped: ' + role_id)
        if observe is not None:
            overlap['at_restart'] = observe('at_restart')
        log_path = self.evidence_dir / ('restart-%s-%d.out' % (role_id, len(self.handles.get(role_id, [])) + 1))
        handle = self.processes.start(new_argv, s['cwd'], log_path)
        self.handles.setdefault(role_id, []).append(handle)
        replacement = {'role': role_id, 'handle': handle, 'argv': list(new_argv), 'node': None, 'node_facts': None,
                       'working_directory': s['working_directory'], 'binary': s['binary'], 'cwd': s['cwd'],
                       'log_directory': logs, 'logs_before': list(logs_before)}
        self.replacements.append(replacement)
        started = self.clock()
        pid = self.processes.handle_pid(handle)
        deadline = started + self.ready_seconds
        while True:
            code = self.processes.exit_code(handle)
            if code is not None:
                raise RestartFailed('persisted start-up refused by the node (exit %d): %s' % (code, role_id))
            after = self.status(s['rest_port'])
            ready_at = self.clock()     # after the status read: a readiness observed after the bound is never taken
            if ready_at > deadline:
                raise RestartFailed('restarted role did not serve its status within the ready bound (read completed '
                                    'after it): ' + role_id)
            if after and after.get('erd_shard_id') == before.get('erd_shard_id') and \
                    type(after.get('erd_highest_final_nonce')) is int and \
                    after['erd_highest_final_nonce'] >= before['erd_highest_final_nonce']:
                break
            if ready_at >= deadline:
                raise RestartFailed('restarted role did not serve its status in time: ' + role_id)
            self.sleep(1)
        self.timing['ready_measured_seconds'] = ready_at - started
        current = self.processes.running(s['working_directory'], s['binary'])
        if len(current) != 1 or current[0]['cwd'] != s['cwd'] or self.processes.parent(current[0]['pid']) != pid or \
                current[0]['argv'] != new_argv[new_argv.index('./node'):]:
            raise RestartFailed('restarted role process is not the wrapped persisted start: ' + role_id)
        replacement['node'] = {'pid': current[0]['pid'], 'start_ticks': current[0]['start_ticks']}
        replacement['node_facts'] = dict(current[0])
        evidence = {'role': role_id, 'kind': s['kind'], 'old_pid': old['pid'], 'new_pid': current[0]['pid'],
                    'wrapper_pid': pid, 'runtime_limit_seconds': self.runtime_seconds,
                    'working_directory': s['working_directory'], 'binary_sha256': s['binary_sha256'],
                    'persisted_anchor': self.persisted.anchor, 'stop': stop, 'started_unix': started,
                    'status_before': before, 'status_after': after, 'log_directory': logs,
                    'logs_before': logs_before, 'original_log': logs_before[0], 'process_output': str(log_path),
                    'argv': new_argv, 'replaced_operands': ['-config', '--drwa-startup-record'],
                    'timing': dict(self.timing), 'bounds': {'stop_seconds': self.stop_seconds,
                                                             'ready_seconds': self.ready_seconds}}
        if observe is not None:
            evidence['overlap'] = overlap
        self.emit({'kind': 'composed-restart-started', 'role': role_id, 'pid': current[0]['pid'], 'status': after})
        return evidence

    def replacement_node(self, item):
        """The verified facts of the replacement's node process: those recorded when it served its status, else the
        one sealed node process in its working directory whose parent is its wrapper; None when not exactly one."""
        if item.get('node_facts') is not None:
            return item['node_facts']
        wrapper = self.processes.handle_pid(item['handle'])
        found = [f for f in self.processes.running(item['working_directory'], item['binary'])
                 if f['cwd'] == item['cwd'] and self.processes.parent(f['pid']) == wrapper]
        return found[0] if len(found) == 1 else None

    def stop_replacements(self, role=None):
        """Shutdown ownership of every replacement this restarter started (they run outside the native panes, so
        the native stop.sh cannot reach them). Signal 2 goes to each replacement's node process itself, as the
        upstream single-node stop does (terminal.sh stopProcessByPort: kill -n 2 to the pid on the node's port),
        never to its wrapper: GNU timeout arms its --kill-after=5s escalation when it receives a signal, which would
        SIGKILL a node still in its close path. The wrapper is left to exit with its node's status. A node that
        cannot be identified is not signalled at all (recorded, not graceful); its wrapper's runtime limit and the
        session's residual check remain. The wait is bounded only by replacements_deadline() (the sealed cap).
        Graceful means: the node was signalled, the wrapper exited 0 (the node's own status; a killed node gives
        137), the node process is gone, and the node's new log shows the upstream "terminating at user's signal..."
        without "force closing the node" (nodeRunner.go waitForSignal). Returns (all graceful, one row per
        replacement); with no replacement there is nothing to stop. With `role`, only that role's replacements not
        yet stopped (stop_role); a replacement stopped that way keeps its row and is never signalled again. A
        procedure stop (the cap) is never a replacement's failure: it propagates, and a replacement whose row was
        begun keeps it (pending) so that a later stop waits for it without signalling it a second time."""
        rows, targets = [], [i for i in self.replacements if (role is None or i['role'] == role) and 'row' not in i]
        for item in targets:
            if 'pending' in item:       # begun by a stop that a procedure stop ended: never signalled again
                rows.append(item['pending'])
                continue
            pid = self.processes.handle_pid(item['handle'])
            row = {'role': item['role'], 'wrapper_pid': pid, 'node': item['node'], 'signal': None,
                   'exit_before_signal': self.processes.exit_code(item['handle'])}
            item['pending'] = row
            if row['exit_before_signal'] is None:
                try:
                    node = self.replacement_node(item)
                    if node is None:
                        raise RestartRefused('replacement node process not identified; no signal sent')
                    row['signalled_node'] = {'pid': node['pid'], 'start_ticks': node['start_ticks']}
                    row['signal'] = self.processes.interrupt({k: node[k] for k in
                                                              ('pid', 'start_ticks', 'exe', 'cwd', 'argv')})
                    row['signalled_unix'] = self.clock()
                except RestartRefused as error:
                    row['signal_refused'] = str(error)
                except ProcedureStop:       # the cap: never a replacement's failure
                    raise
                except Exception as error:    # one replacement's failure never stops the others from being stopped
                    row['signal_refused'] = '%s: %s' % (type(error).__name__, error)
            rows.append(row)
        began = self.clock()
        deadline = self.replacements_deadline() if self.replacements_deadline is not None else began
        # Each wrapper's exit status (waitpid, through its handle) counts only when its observation completed no
        # later than the cap: the clock is read after the status read returns, so a read that started before the
        # cap but returned after it is late. A late status is recorded, never accepted.
        exited, late = {}, {}
        while self.clock() <= deadline:
            for index, item in enumerate(targets):
                if index not in exited and index not in late:
                    code = self.processes.exit_code(item['handle'])
                    observed = self.clock()
                    if code is not None:
                        (exited if observed <= deadline else late)[index] = (observed, code)
            if len(exited) + len(late) == len(targets):
                break
            self.sleep(0.25)
        for index, (item, row) in enumerate(zip(targets, rows)):
            row['exit'] = exited[index][1] if index in exited else None
            if index in late:
                row['exit_after_deadline'], row['exit_observed_unix'] = late[index][1], late[index][0]
            elif index not in exited:
                row['exit_after_deadline'] = self.processes.exit_code(item['handle'])
            row['waited_seconds'] = self.clock() - began
            row['deadline_unix'] = deadline
            if 'signalled_unix' in row and index in exited:
                row['exit_measured_seconds'] = exited[index][0] - row['signalled_unix']
            try:
                # The node is gone only on a positive observation through the pidfd of the signal; unsignalled,
                # its state is unknown (None), never "gone".
                row['node_alive'] = (not self.processes.exited(row['signalled_node']) if 'signalled_node' in row
                                     else None)
                names = [n for n in self.processes.log_names(item['log_directory']) if n not in item['logs_before']]
                text = self.processes.read_logs(item['log_directory'], names) if names else ''
            except ProcedureStop:           # the cap: never an unverifiable stop
                raise
            except Exception as error:      # unverifiable: recorded and not graceful
                row['verification_error'] = '%s: %s' % (type(error).__name__, error)
                row['node_alive'], text = None, ''
            # The termination record counts only as a whole, newline-terminated line; a force close counts anywhere,
            # even in a line still being written.
            row['terminated_at_signal'] = any(TERMINATED_AT_SIGNAL.fullmatch(line) for line in text.split('\n')[:-1])
            row['force_closed'] = 'force closing the node' in text
            row['graceful'] = (row['exit_before_signal'] is None and row['signal'] is not None and row['exit'] == 0
                               and row['node_alive'] is False and row['terminated_at_signal']
                               and not row['force_closed'])
            item['row'] = row
            item.pop('pending', None)
        if role is not None:
            return all(r['graceful'] for r in rows), rows
        rows = [i['row'] for i in self.replacements]
        return all(r['graceful'] for r in rows), rows

    def stop_role(self, role_id):
        """After a failed restart of `role_id`: its replacements are stopped (stop_replacements) and the role is down
        only on positive observations, every wrapper's exit and no running process of the role (running, which
        refuses whenever a process's facts cannot be read). Every replacement of the role counts, including those a
        previous stop recorded: a wrapper whose exit that stop did not observe is observed again now (its status,
        never a second signal), and the role is down only when each one's exit is observed. Returns (down, record)."""
        self.stop_replacements(role=role_id)
        items = [i for i in self.replacements if i['role'] == role_id]
        rows, later = [i['row'] for i in items], []
        for item, row in zip(items, rows):
            if row['exit'] is None and row['exit_before_signal'] is None:
                later.append({'wrapper_pid': row['wrapper_pid'], 'exit': self.processes.exit_code(item['handle'])})
        s = self.static(role_id)
        remaining = self.processes.running(s['working_directory'], s['binary'])
        down = all(x['exit'] is not None for x in later) and not remaining
        return down, {'replacements': rows, 'graceful': all(r['graceful'] for r in rows),
                      'remaining_pids': [p['pid'] for p in remaining], 'exits_observed_after_stop': later}

    def original_log(self, evidence):
        """The original process's log, identified before its signal; read after its exit was observed."""
        return self.processes.read_logs(evidence['log_directory'], [evidence['original_log']])

    def restart_log(self, evidence):
        names = [n for n in self.processes.log_names(evidence['log_directory']) if n not in evidence['logs_before']]
        return self.processes.read_logs(evidence['log_directory'], names)
