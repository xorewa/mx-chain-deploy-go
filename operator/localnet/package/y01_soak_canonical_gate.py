#!/usr/bin/env python3
"""Pinned qualification verifier callback for unsigned post-01D materialization.

The callback may write only a temporary input file. It has no journal, signing,
send or localnet launch capability. A refusal propagates before materialize
returns a body to the runner.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('y01_witness_gate', HERE / 'y01_soak_witness_collect.py')
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
HEX40 = re.compile(r'[0-9a-f]{40}\Z')
CONFIG_NAMES = ('main', 'epochs', 'rounds', 'economics', 'ratings', 'overlay', 'profile')


def need(ok, why):
    if not ok:
        raise ValueError('soak canonical gate refused: ' + why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned_command(manifest, package, command):
    profile = manifest.get('soak_canonical', {})
    need(profile.get('scope') == 'entry329-installed-v1' and
         type(profile.get('chain_id')) is str and profile['chain_id'] and
         type(profile.get('support')) is dict and
         profile['support'] == {'ProcessorV1': False, 'RelayedV3': True,
                                'RegisterMetaESDTPath': False} and
         type(profile.get('byte_limit')) is int and 0 < profile['byte_limit'] <= 1048576 and
         type(profile.get('trie_depth')) is int and 0 < profile['trie_depth'] <= 1024 and
         type(profile.get('config_members')) is dict and
         set(profile['config_members']) == set(CONFIG_NAMES) and
         type(profile.get('command_sha256')) is str and
         HEX64.fullmatch(profile['command_sha256']) and
         type(profile.get('op01_manifest_sha256')) is str and
         HEX64.fullmatch(profile['op01_manifest_sha256']) and
         type(profile.get('tool_source_commit')) is str and
         HEX40.fullmatch(profile['tool_source_commit']),
         'sealed verifier profile absent')
    command = Path(command)
    package = Path(package)
    need(command == package / 'soak/drwasoakcanonicalverify' and
         command.is_file() and not command.is_symlink() and os.access(command, os.X_OK) and
         manifest.get('members', {}).get('soak/drwasoakcanonicalverify') ==
         {'sha256': profile['command_sha256'], 'bytes': command.stat().st_size},
         'tag-only verifier is not a frozen package member')
    need(command.is_file() and not command.is_symlink() and
         sha(command.read_bytes()) == profile['command_sha256'],
         'tag-only Node verifier binary differs')
    configs = {}
    need(package.is_dir() and not package.is_symlink() and
         manifest.get('package_root') == str(package), 'frozen package root differs')
    for name in CONFIG_NAMES:
        member = profile['config_members'][name]
        need(type(member) is str and member.startswith('node/config/') and
             '..' not in Path(member).parts and member in manifest.get('members', {}),
             'sealed config member absent')
        path = package / member
        entry = manifest['members'][member]
        need(path.is_file() and not path.is_symlink() and
             entry == {'sha256': sha(path.read_bytes()), 'bytes': path.stat().st_size},
             'sealed config member differs')
        configs[name] = {'path': str(path), 'sha256': entry['sha256']}
    return profile, configs


def make_verifier(manifest, package, command, prior_final, op01_assembly, op01_run_root,
                  fetch=collector.breg.path, roster_fetch=collector.roster_path):
    """Build the exact callback passed to y01_soak_postframes.materialize."""
    profile, configs = pinned_command(manifest, package, command)
    need(callable(prior_final), 'predecessor finality verifier absent')
    index = collector.bind_op01(op01_assembly, op01_run_root,
                                profile['op01_manifest_sha256'],
                                manifest.get('node', {}).get('commit'),
                                manifest.get('frozen_operator', {}).get('canonical_deploy_commit'))
    need(index.get('chain_id') == profile['chain_id'] and
         index.get('node_commit') == manifest.get('node', {}).get('commit') and
         index.get('deploy_commit') == manifest.get('frozen_operator', {}).get('canonical_deploy_commit') and
         type(index.get('b_reg')) is dict,
         'A2 sealed OP01 handoff differs')

    def verify(observation):
        if type(observation) is not dict:
            return False
        if 'step' in observation or observation.get('kind') == 'activation-certificates':
            return prior_final(observation) is True
        if observation.get('kind') not in ('member', 'marker', 'admin-leg',
                                            'phase-ack', 'phase-state'):
            return False
        spec = observation.get('witness_spec')
        captured = collector.collect(manifest, spec, fetch)
        need(observation.get('shard') == captured['producer_shard'] and
             observation.get('final_block') == captured['h']['final_block'],
             'operation/final block differs')
        rosters = collector.collect_rosters(manifest, captured, roster_fetch)
        collector.assert_stable_final(manifest,
            (captured['s'], captured['h'], captured['b'], captured['parent'], *captured['meta']), fetch)
        request = {'schema': 'y01-soak-canonical-command-v1',
                   'chain_id': profile['chain_id'], 'configs': configs,
                   'support': profile.get('support'), 'rosters': rosters['rosters'],
                   'byte_limit': profile['byte_limit'], 'trie_depth': profile['trie_depth'],
                   'capture': captured}
        raw = (json.dumps(request, sort_keys=True, separators=(',', ':')) + '\n').encode()
        with tempfile.TemporaryDirectory(prefix='y01-soak-verify-') as directory:
            path = Path(directory) / 'input.json'
            path.write_bytes(raw)
            result = subprocess.run([str(command), '-input', str(path), '-sha256', sha(raw)],
                                    text=True, capture_output=True, timeout=30, check=False)
        need(result.returncode == 0 and len(result.stdout) <= 2097152,
             'Node canonical verifier refused: ' + result.stdout[:256])
        try:
            verdict = json.loads(result.stdout)
        except (ValueError, TypeError):
            raise ValueError('soak canonical gate refused: invalid Node verifier verdict') from None
        value = verdict.get('witness_hex')
        need(verdict.get('status') == 'accept' and type(value) is str and
             re.fullmatch(r'(?:[0-9a-f]{2})+', value) is not None,
             'Node canonical verifier verdict differs')
        need(observation.get('witness_hex') in (None, value),
             'supplied witness differs from verified bytes')
        collector.assert_stable_final(manifest,
            (captured['s'], captured['h'], captured['b'], captured['parent'], *captured['meta']), fetch)
        observation['witness_hex'] = value
        return True

    return verify
