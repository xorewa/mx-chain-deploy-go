"""SP2-13 OP-05 dry preflight: every precondition of the op05 step, evaluated before the window against the
assembled package, with the assembly's sealed restart_procedure.py / role_restart.py and its frozen launcher, the
same code the live step runs. No node is started, signalled or read; nothing is written into the assembly.

A precondition that can only be evaluated against running nodes is reported LIVE and counted as failed: the dry
preflight passes only when every precondition is evaluated and passes.

Usage: python3 -I -B op05_dry_preflight.py ASSEMBLY OUTPUT_FILE   (exit 0 only when every precondition passes)
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

PASS, FAIL, LIVE = 'PASS', 'FAIL', 'LIVE'


def sha256(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def selected_preflight_manifest(manifest_path):
    public = json.loads(manifest_path.read_bytes())
    resolver = manifest_path.parent / 'public_manifest_paths.py'
    expected = public.get('public_path_resolver_sha256')
    if expected is not None:
        if not isinstance(expected, str) or resolver.is_symlink() or not resolver.is_file() or sha256(resolver) != expected:
            raise ValueError('selected public path resolver differs')
        paths = load('op05_selected_public_paths', resolver)
        return paths.selected_runtime_manifest(manifest_path)
    if not Path(public.get('package_root', '')).is_absolute():
        raise ValueError('legacy package root is not absolute')
    return public


def walk_strict(top):
    """Every entry under `top` (not following links): os.walk raising on any directory it cannot list, where
    pathlib's rglob passes over it silently. Yields (path, lstat), each entry's own lstat, which raises when the
    entry cannot be read; nothing unreadable is ever absent."""
    def refuse(error):
        raise error
    for parent, dirs, files in os.walk(top, onerror=refuse):
        for name in sorted(dirs + files):
            path = Path(parent, name)
            yield path, os.lstat(path)


def tree(assembly):
    """The assembly's entries before and after the dry preflight: every file (size, modification time), link
    (target) and directory, by its own lstat; an added, removed or changed entry of any kind is a change."""
    out = []
    for path, info in walk_strict(assembly):
        kind = stat.S_IFMT(info.st_mode)
        detail = ((info.st_size, info.st_mtime_ns) if stat.S_ISREG(info.st_mode) else
                  os.readlink(path) if stat.S_ISLNK(info.st_mode) else None)
        out.append((str(path.relative_to(assembly)), kind, detail))
    return sorted(out, key=repr)


class Preconditions:
    def __init__(self):
        self.rows = []

    def run(self, pid, name, fn):
        """fn returns (ok, evidence); an exception is a failure with its reason."""
        try:
            ok, evidence = fn()
            status = PASS if ok else FAIL
        except Exception as error:      # recorded, never an escape
            status, evidence = FAIL, '%s: %s' % (type(error).__name__, error)
        self.rows.append({'id': pid, 'name': name, 'status': status, 'evidence': evidence})
        return status == PASS

    def live(self, pid, name, reason):
        self.rows.append({'id': pid, 'name': name, 'status': LIVE, 'evidence': reason})


def evaluate(assembly, code=None):
    """The op05 preconditions in the order the step meets them (restart_procedure.main, run_op05,
    procedure_context, session, _op05). code: the directory of restart_procedure.py and role_restart.py, by default
    the assembly's sealed copies (tests pass the source tree to evaluate a real package with the current code)."""
    assembly = Path(assembly).resolve(strict=True)
    code = assembly if code is None else Path(code).resolve(strict=True)
    manifest_path = assembly / 'manifest.json'
    manifest_sha = sha256(manifest_path)
    man = selected_preflight_manifest(manifest_path)
    package = Path(man['package_root'])
    before, members = tree(assembly), {n: (m['sha256'], m['bytes']) for n, m in man['members'].items()}
    out = Preconditions()
    out.run('P01', 'launcher lists op05 and runs it as the sealed entry (launch_startup_view session_phases, '
            'sp213_step)', lambda: launcher_step(assembly, man, manifest_path, manifest_sha))
    out.run('P02', 'ordinary runtime inventory equals the manifest and every listed file its digest '
            '(restart_procedure.main)', lambda: inventory(assembly, man))
    # restart_procedure.py imports role_restart by name: bind that name to the copy evaluated here.
    rr = load('role_restart', code / 'role_restart.py')
    previous = sys.modules.get('role_restart')
    sys.modules['role_restart'] = rr
    try:
        rp = load('restart_procedure', code / 'restart_procedure.py')
    finally:
        if previous is None:
            del sys.modules['role_restart']
        else:
            sys.modules['role_restart'] = previous
    launcher = load('frozen_launcher', assembly / 'operator/launch_startup_view.py')
    with tempfile.TemporaryDirectory(prefix='op05-dry-') as tmp:
        derived = Path(os.path.realpath(tmp)) / 'sp2-13-persisted-startup'
        derived.mkdir(mode=0o700)
        held = {}

        def derivation():
            held['persisted'] = rr.PersistedStartup(man['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], derived, man)
            evidence = held['persisted'].evidence()
            return True, {'sealed_members': sorted(v['member'] for v in evidence['sealed_members'].values()),
                          'restart_configs': sorted(Path(v).name for v in evidence['restart_configs'].values())}
        out.run('P03', 'persisted start-up derivation: record and main configs are the sealed members, only the '
                'programme input tables removed (role_restart.PersistedStartup)', derivation)
        bounds = {}
        out.run('P04', 'sealed SP2-13 bounds (role_restart.restart_bounds)',
                lambda: (True, bounds.update(rr.restart_bounds(man)) or dict(bounds)))
        out.run('P05', 'native runtime limit from the sealed local-overrides.sh (role_restart.native_runtime_seconds)',
                lambda: (True, rr.native_runtime_seconds(man)))

        out.run('P12', 'sealed stop floor: stop_seconds >= maxTimeToClose + the largest RoundDuration of '
                'ChainParametersByEpoch (node/nodeRunner.go:81, :725, :1221); the same role_restart.stop_floor the live '
                'session requires (require_stop_floor)',
                lambda: rr.stop_floor(man, assembly / 'pinned/node-source/node/nodeRunner.go'))
        out.run('P13', 'sealed OP-05 role set of this package (role_restart.op05_roles)',
                lambda: (True, [[s if s != rr.META else 'metachain', k] for s, k in rr.op05_roles(man)]))
        out.live('P06', 'start time of every sealed node process, and from it the OP-05 cap and budget '
                 '(role_restart.first_node_start, restart_procedure.Budget)',
                 'reads the running node processes; none runs before the start. Live: restart_procedure.session '
                 '(first_node_start) refuses the session before any role')
        out.live('P07', 'validator shards (restart_procedure.topology: each validator\'s erd_shard_id from its '
                 'status)', 'read from each running validator; genesis assignment can change by epoch shuffling. '
                 'Live: restart_procedure.session (topology) refuses the session, _op05 (restart_plan) fails '
                 '"topology", before any role')
        shards = {}

        def observer_shards():
            observers = dict(man, roles=[r for r in man['roles'] if r['id'].startswith('observer')])
            shards.update(rp.topology(observers, rp.Chain(lambda port, path: None)))
            return True, {str(k): [o['id'] for o in v['observers']] for k, v in sorted(shards.items(), key=str)}
        out.run('P08', 'observer shards from the sealed argv, the metachain included (restart_procedure.topology)',
                observer_shards)

        def probes():
            found = rp.genesis_probes(package, launcher.p9_shard_of)
            failed = rp.probe_precondition(shards, found)
            return failed is None, failed['observed'] if failed else {str(k): v for k, v in found.items()}
        out.run('P09', 'one genesis probe account per execution shard, none for the metachain, from the real '
                'genesis (restart_procedure.genesis_probes, probe_precondition)', probes)

        def statics():
            if 'persisted' not in held or not bounds:
                return False, 'needs P03 and P04'
            restarter = rr.RoleRestarter(man, held['persisted'], rr.LinuxProcesses(), None, Path(tmp),
                                         stop_seconds=bounds['stop_seconds'], ready_seconds=bounds['ready_seconds'])
            absent, result = [], {}
            for role in man['roles']:
                directory = rr.flag_value(role['argv'], '-working-directory')
                if not os.path.isdir(directory):
                    absent.append(role['id'])
                    continue
                static = restarter.static(role['id'])
                result[role['id']] = [Path(a).name for a, b in zip(static['argv'], static['new_argv']) if a != b]
            if absent:
                raise RuntimeError('working directories not yet created (the native start creates them): '
                                   + ' '.join(absent))
            return True, result
        if all(os.path.isdir(rr.flag_value(r['argv'], '-working-directory')) for r in man['roles']):
            out.run('P10', 'every sealed role: working directory, sealed ./node, main config and the two persisted '
                    'operands (role_restart.RoleRestarter.static)', statics)
        else:
            out.live('P10', 'every sealed role: working directory, sealed ./node, main config and the two persisted '
                     'operands (role_restart.RoleRestarter.static)',
                     'the role working directories are created by the native start. Live: _op05 (ctx.check_roles, '
                     'RoleRestarter.static for every planned role) fails "roles" before any role')
    out.run('P11', 'the assembly is unchanged by the dry preflight: no file added, removed or modified, every '
            'manifest member at its digest', lambda: unchanged(assembly, package, before, members, manifest_sha))
    return manifest_sha, out.rows


def launcher_step(assembly, man, manifest_path, manifest_sha):
    launcher = load('frozen_launcher_step', assembly / 'operator/launch_startup_view.py')
    phases = launcher.session_phases(man, 'session')
    steps = [launcher.sp213_step(name, man, manifest_path, manifest_sha, assembly / 'unused', sys.executable)
             for name in ('op05', launcher.SP213_EXIT)]
    ok = phases[-3:] == ['op05', 'shutdown', launcher.SP213_EXIT] and all(
        s['argv'][3] == str(assembly / 'restart_procedure.py') for s in steps)
    return ok, {'phases': phases, 'timeouts': [s['timeout'] for s in steps]}


def inventory(assembly, man):
    ok = sha256(assembly / 'ordinary-runtime.sha256') == man.get('ordinary_runtime_sha256')
    checked = subprocess.run(['sha256sum', '--check', '--status', 'ordinary-runtime.sha256'], cwd=assembly)
    return ok and checked.returncode == 0, {'inventory_digest_equal': ok, 'sha256sum_check_exit': checked.returncode}


def unchanged(assembly, package, before, members, manifest_sha):
    changed = [n for n, (digest, size) in members.items()
               if not (package / n).is_file() or (package / n).stat().st_size != size or sha256(package / n) != digest]
    same = tree(assembly) == before and sha256(assembly / 'manifest.json') == manifest_sha
    return same and not changed, {'members': len(members), 'changed_members': changed[:5], 'tree_unchanged': same}


def render(assembly, manifest_sha, rows):
    lines = ['assembly=%s manifest_sha256=%s' % (Path(assembly).resolve().name, manifest_sha)]
    for row in rows:
        lines.append('[%s] %s %s' % (row['status'], row['id'], row['name']))
        lines.append('    ' + (row['evidence'] if isinstance(row['evidence'], str)
                               else json.dumps(row['evidence'], sort_keys=True)))
    failed = [r['id'] for r in rows if r['status'] != PASS]
    lines.append('RESULT %s (%d preconditions; not passed: %s)' % ('PASS' if not failed else 'FAIL', len(rows),
                                                                   ' '.join(failed) or 'none'))
    return '\n'.join(lines) + '\n', not failed


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    manifest_sha, rows = evaluate(argv[0])
    text, ok = render(argv[0], manifest_sha, rows)
    with open(argv[1], 'x') as stream:
        stream.write(text)
    print(text, end='')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
