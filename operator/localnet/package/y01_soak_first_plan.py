"""Candidate-bound OP01 executor plan, separate from the sealed OP01 member."""
import copy
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


frames = load('y01_first_frames', 'y01_soak_frames.py')
op01 = frames.op01


def need(ok, why):
    if not ok:
        raise ValueError(why)


def build(base_plan, materials, roster, g6, tuple_raw, selected, funded, first_steps):
    """Rebind only candidate-dependent fields; preserve OP01 oracle predicates."""
    original = copy.deepcopy(base_plan)
    op01.validate_plan(original)
    need(type(first_steps) is list and len(first_steps) == 4 and
         [x['id'] for x in first_steps] == ['01A', '01B', '01C', '01D'] and
         type(funded) is dict and type(funded.get('issuer_topup')) is int and
         funded['issuer_topup'] > 0 and
         selected.get('node_commit') and selected.get('domain_hex'),
         'funded candidate OP01 rebinding input absent')
    args = frames.public_arguments(materials, roster, g6, selected)
    plan = copy.deepcopy(original)
    plan['node_commit'] = selected['node_commit']
    plan['node_tuple_sha256'] = frames.sha(tuple_raw)
    plan['proof_inputs_sha256'] = frames.sha(frames.canonical(materials))
    choice = plan['breg_selection']
    choice['genesis_meta_hash'] = selected['genesis_meta_hash']
    choice['genesis_shard_hash'] = selected['genesis_shard_hash']
    choice['domain_hex'] = selected['domain_hex']
    for row, chosen in zip(plan['steps'], first_steps):
        need(chosen['operation'] == row['call'] and
             chosen['signer_index'] == row['signer_index'] and
             chosen['value'] == row['value'] and
             type(chosen['gas_limit']) is int and chosen['gas_limit'] > 0 and
             type(chosen['gas_price']) is int and chosen['gas_price'] > 0,
             'candidate OP01 signer/value/budget differs')
        ident = row['id']
        row['gas_limit'], row['gas_price'] = chosen['gas_limit'], chosen['gas_price']
        rebinding = list(args[ident])
        if ident in ('01B', '01D'):
            at = 2 if ident == '01B' else 0
            need(type(row['arguments'][at]) is dict and
                 row['arguments'][at].get('from_step') == ('01A' if ident == '01B' else '01C'),
                 'selected OP01 final predecessor pointer absent')
            rebinding[at] = row['arguments'][at]
        row['arguments'] = rebinding
        if row['signer_index'] == 1:
            seen = set()
            for item in row['oracle']:
                if item.get('id') in ('pre-balance', 'payer-balance'):
                    need(item.get('kind') == 'integer-eq' and
                         type(item.get('expected')) is int,
                         'selected OP01 payer oracle differs')
                    item['expected'] += funded['issuer_topup']
                    seen.add(item['id'])
            need(seen == {'pre-balance', 'payer-balance'},
                 'selected OP01 balance oracle incomplete')
    parsed = op01.proof_windows_unix(plan)
    genesis_start = selected.get('genesis_start')
    need(type(genesis_start) is int and all(
         parsed[ident] == (genesis_start + before, genesis_start + after)
         for ident, before, after in frames.WINDOWS),
         'candidate OP01 entry-340 signed windows differ')
    op01.validate_plan(plan)
    return plan


if __name__ == '__main__':
    raise SystemExit('Offline candidate plan builder only')
