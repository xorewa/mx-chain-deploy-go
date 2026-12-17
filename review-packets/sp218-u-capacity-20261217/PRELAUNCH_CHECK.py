#!/usr/bin/env python3
"""Read-only JIT pair identity check; writes a one-use prelaunch receipt.

This tool never starts a service, attaches a probe or submits a transaction.
Only a complete case with admitted mode fields can receive READY status.
"""
import argparse
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tomllib

# This checker imports source from immutable candidate/reference exports.
# Keep the export roster unchanged even when an operator omits Python -B.
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def sha(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError('selected regular file absent')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON field')
        obj[key] = value
    return obj


def load(path):
    sha(path)
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique)


def selected_case(case_id):
    with (HERE / 'CASE_MATRIX.tsv').open(newline='') as stream:
        rows = list(csv.DictReader(stream, delimiter='\t'))
    matches = [row for row in rows if row['case'] == case_id]
    if len(matches) != 1 or len(rows) != 78 or len({r['case'] for r in rows}) != 78 or \
            any(r['account'] != 'unmarked' for r in rows):
        raise ValueError('case matrix identity unavailable')
    return matches[0]


def require_determinism_proof(lock):
    value = lock.get('determinism_table_sha256')
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{64}', value) is None or \
            sha(HERE / 'DETERMINISM.tsv') != value:
        raise ValueError('reviewed final determinism proof absent or changed')


def require_scope_files(lock):
    for name, field, message in (
            ('CASE_MATRIX.tsv', 'case_matrix_sha256', 'U case matrix differs'),
            ('SETUP_PHASE.tsv', 'setup_phase_sha256', 'U setup phase differs'),
            ('DONOR_SWEEP.tsv', 'donor_sweep_sha256', 'U donor sweep differs'),
            ('SETUP_DONOR_SWEEP.tsv', 'setup_donor_sweep_sha256',
             'U maximum setup donor sweep differs')):
        if sha(HERE / name) != lock.get(field):
            raise ValueError(message)


def native_case_mode(candidate, mode):
    """Refuse label-only mode claims until R1 admission and native bytes exist."""
    prestate = load(HERE / 'SYNTHETIC_PRESTATE_R1.json')
    if mode['account'] != 'unmarked':
        raise ValueError('marked native writer output unavailable')
    if prestate['status'] != 'R1_ADMITTED_FOR_SYNTHETIC_ENGINEERING' or \
            not prestate.get('x65_admit_sha256'):
        raise ValueError('native feature selection unadmitted or unmaterialized')
    selected = [row for row in prestate['feature_modes'] if row['id'] == mode['feature']]
    if len(selected) != 1 or selected[0].get('native_configuration_bytes') is None:
        raise ValueError('native feature binding awaits exact reviewed bytes')
    raw = (candidate / 'package/node/config/drwa.toml').read_bytes()
    if hashlib.sha256(raw).hexdigest() != selected[0]['native_configuration_bytes']['sha256']:
        raise ValueError('native feature binding differs')


def native_setup_capacity(candidate, mode):
    """Check epoch-2 per-tx and measured native work, with singleton miniblocks."""
    if mode['feature'] == 'disabled':
        return
    if mode['feature'] != 'enabled':
        raise ValueError('unreviewed feature capacity mode')
    economics = tomllib.loads((candidate / 'package/node/config/economics.toml').read_text())
    rows = economics['FeeSettings']['GasLimitSettings']
    selected = [row for row in rows if row.get('EnableEpoch') == 2]
    if len(selected) != 1:
        raise ValueError('selected native gas epoch unavailable')
    row = selected[0]
    try:
        mini = int(row['MaxGasLimitPerMetaMiniBlock'])
        per_tx = int(row['MaxGasLimitPerTx'])
        shard_block = int(row['MaxGasLimitPerBlock'])
        meta_block = int(row['MaxGasLimitPerMetaBlock'])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('selected native gas capacity unavailable') from exc
    gas_limit = 600_000_000  # sealed sp218-u-setup.py gas_limit for 01A–01D
    if gas_limit > per_tx or gas_limit > min(shard_block, meta_block):
        raise ValueError('native setup exceeds selected epoch-2 per-transaction/block capacity')
    with (HERE / 'R2_GAS/MEASURED.tsv').open(newline='') as stream:
        measures = list(csv.DictReader(stream, delimiter='\t'))
    expected_bytes = {'01A': 4569, '01B': 897, '01C': 7763, '01D': 6218}
    if len(measures) != 8 or {(m['mode'], m['step']) for m in measures} != \
            {(mode, step) for mode in ('normal', 'race') for step in expected_bytes}:
        raise ValueError('selected native gas measurement roster differs')
    for measure in measures:
        try:
            step = measure['step']
            measured = int(measure['original_gas'])
            reference = int(measure['reference_total'])
            reserve = int(measure['r1_reserve'])
            call_bytes = int(measure['call_bytes'])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError('selected native gas measurement unavailable') from exc
        if call_bytes != expected_bytes[step] or reference > reserve or \
                measured > gas_limit or measured <= 0:
            raise ValueError('native setup gas exceeds measured route/margin or selected transaction limit')
    # The selected 250M miniblock ceiling is below a 600M original. Round 52
    # preprocess/transactions.go splits two originals and gasConsumption.go
    # admits a singleton; the live receipt must show a singleton miniblock.
    if mini <= 0:
        raise ValueError('selected native miniblock geometry unavailable')


def require_case_expected_manifests(candidate, reference):
    """Recompute the first/second same-path comparison before either launch."""
    path = Path(str(candidate) + '.expected-manifests.json')
    if not path.is_file() or path.is_symlink():
        raise ValueError('per-case expected manifests unavailable')
    source = HERE / 'PAIR_EXPECTED.py'
    spec = importlib.util.spec_from_file_location('sp218_pair_expected', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    expected = module.verify(candidate, reference)
    if load(path) != expected:
        raise ValueError('per-case expected manifests differ from independent replay')
    return sha(path), expected


def check(candidate, reference, lock, recipe, case_id=None):
    require_determinism_proof(lock)
    require_scope_files(lock)
    if sha(Path(__file__)) != lock['prelaunch_checker_sha256']:
        raise ValueError('reviewed prelaunch checker differs')
    if sha(recipe) != lock['recipe_sha256']:
        raise ValueError('reviewed JIT recipe differs')
    if sha(HERE / 'RECEIPT_RECIPE.py') != lock['receipt_recipe_sha256']:
        raise ValueError('reviewed receipt derivation differs')
    if sha(HERE / 'PAIR_EXPECTED.py') != lock['pair_expected_sha256']:
        raise ValueError('reviewed per-case expected-manifest checker differs')
    if sha(HERE / 'JIT_PAIR_RECIPE.sh') != lock['jit_pair_recipe_sha256']:
        raise ValueError('reviewed two-build JIT recipe differs')
    if sha(HERE / 'R2_GAS/SHA256SUMS') != lock['r2_gas_packet_sha256']:
        raise ValueError('reviewed exact-shape U gas packet differs')
    for name, field in [('SIGNERS_PUBLIC_R1.json', 'public_signer_identities'),
                        ('DONOR_PUBLIC_R1.json', 'genesis_donor_public_sha256'),
                        ('EFFECTIVE_GAS_R1.json', 'effective_gas_and_funding'),
                        ('SYNTHETIC_PRESTATE_R1.json', 'synthetic_prestate_sha256')]:
        if sha(HERE / name) != lock[field]:
            raise ValueError('reviewed input differs: ' + name)
    cpath, rpath = candidate / 'manifest.json', reference / 'manifest.json'
    csha, rsha = sha(cpath), sha(rpath)
    c, r = load(cpath), load(rpath)
    if c['node'] != lock['node_candidate'] or r['node'] != lock['untouched_upstream_node']:
        raise ValueError('selected candidate or reference source differs')
    if c['frozen_operator']['canonical_deploy_commit'] != lock['deploy_runner_candidate']['commit']:
        raise ValueError('selected Deploy source differs')
    if c['sp218_generation_fixture_sha256'] != lock['generation_fixture_sha256']:
        raise ValueError('selected native generation fixture differs')
    if c['sp218_donor_public']['sha256'] != lock['genesis_donor_public_sha256']:
        raise ValueError('selected native donor differs')
    if r['candidate_manifest_sha256'] != csha or r['sp218_observation_segment'] != c['sp218_observation_segment']:
        raise ValueError('matched pair manifest differs')
    source = reference / 'upstream-reference.py'
    if sha(source) != lock['deploy_runner_member_sha256']['operator/localnet/package/upstream-reference.py']:
        raise ValueError('independent frozen reference verifier differs')
    for name in ('sp218-u-setup.py', 'p7-op01-runner.py'):
        if sha(candidate / name) != lock['deploy_runner_member_sha256']['operator/localnet/package/' + name] or \
                sha(reference / name) != sha(candidate / name):
            raise ValueError('reviewed U receipt collector differs: ' + name)
    spec = importlib.util.spec_from_file_location('sp218_upstream_reference', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.verify_candidate(candidate, c)
    module.verify_native(reference, r, ROOT / 'build/x56-sp218-upstream-clean',
                         ROOT / 'build/base-publication-proxy-77e21eb5-20261206')
    if module.input_identity(r, c, reference / 'package', candidate / 'package') != r['matched_input_sha256']:
        raise ValueError('matched native input differs')
    receipt_spec_path = Path(str(candidate) + '.loader-expected.json')
    receipt_spec = load(receipt_spec_path)
    build_attempt_path = Path(str(candidate) + '.build-attempt.json')
    build_attempt = load(build_attempt_path)
    if build_attempt != {
            'schema': 'sp218-jit-build-attempt-v1',
            'segment': c['sp218_observation_segment'],
            'genesis_start': c['clock']['genesis_start'],
            'build_started_unix': receipt_spec['build_started_unix'],
            'label': 'SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)'}:
        raise ValueError('first JIT build attempt differs')
    receipt_module_path = HERE / 'RECEIPT_RECIPE.py'
    receipt_module_spec = importlib.util.spec_from_file_location('sp218_receipt_recipe', receipt_module_path)
    receipt_module = importlib.util.module_from_spec(receipt_module_spec)
    receipt_module_spec.loader.exec_module(receipt_module)
    derived = receipt_module.derive(candidate, receipt_spec['build_started_unix'],
                                   receipt_spec['build_finished_unix'])
    if receipt_spec != derived:
        raise ValueError('per-build receipt expectation differs from reviewed recipe')
    expected_sha, expected_pair = require_case_expected_manifests(candidate, reference)
    if (expected_pair['candidate_manifest_sha256'] != csha or
            expected_pair['reference_manifest_sha256'] != rsha or
            expected_pair['launch_loader_receipt_sha256'] !=
            sha(candidate / 'public-loader-receipt.json')):
        raise ValueError('per-case expected manifests differ from launch pair')
    for arm, root, man in [('candidate', candidate, c), ('reference', reference, r)]:
        if Path(man['package_root']) != root / 'package':
            raise ValueError('noncanonical package root: ' + arm)
        selected = root / 'package/node/node'
        if sha(selected) != lock[arm + '_node_elf_sha256'] or man['members']['node/node']['sha256'] != sha(selected):
            raise ValueError('selected executable differs: ' + arm)
    if case_id is None:
        status = 'OFFLINE_SAMPLE_ONLY_NO_ADMISSION_OR_LAUNCH'
        mode = None
    else:
        mode = selected_case(case_id)
        if mode['segment'] != c['sp218_observation_segment']:
            raise ValueError('case segment differs')
        for man in (c, r):
            if man.get('sp218_feature_mode') != mode['feature'] or man.get('sp218_account_mode') != mode['account']:
                raise ValueError('case feature or marked prestate not materialized')
        native_case_mode(candidate, mode)
        native_setup_capacity(candidate, mode)
        status = 'IDENTITY_ONLY_ADMISSIONS_AND_OWNER_GRANT_STILL_REQUIRED'
    return {'schema': 'sp218-jit-pair-identity-v1', 'status': status,
            'case': case_id, 'mode': mode,
            'candidate_manifest_sha256': csha, 'reference_manifest_sha256': rsha,
            'recipe_sha256': lock['recipe_sha256'],
            'receipt_recipe_sha256': lock['receipt_recipe_sha256'],
            'receipt_expectation_sha256': sha(receipt_spec_path),
            'build_attempt_sha256': sha(build_attempt_path),
            'expected_manifests_sha256': expected_sha,
            'candidate_loader_receipt_sha256': sha(candidate / 'public-loader-receipt.json'),
            'label': 'SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)'}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('candidate', type=Path)
    p.add_argument('reference', type=Path)
    p.add_argument('receipt', type=Path)
    p.add_argument('--case')
    p.add_argument('--source-lock-sha256', required=True)
    args = p.parse_args()
    lock_path = HERE / 'SOURCE_LOCK.json'
    if sha(lock_path) != args.source_lock_sha256:
        raise ValueError('reviewed source lock differs')
    lock = load(lock_path)
    result = check(args.candidate.resolve(strict=True), args.reference.resolve(strict=True),
                   lock, HERE / 'RECIPE_BUILD_PAIR.sh', args.case)
    if not args.receipt.parent.is_dir() or args.receipt.is_symlink():
        raise ValueError('receipt custody directory unavailable')
    result['source_lock_sha256'] = args.source_lock_sha256
    with args.receipt.open('x') as output:
        json.dump(result, output, sort_keys=True, indent=2)
        output.write('\n')


if __name__ == '__main__':
    main()
