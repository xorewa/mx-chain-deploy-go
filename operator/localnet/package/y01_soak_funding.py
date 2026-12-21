#!/usr/bin/env python3
"""Separate Y01 bound-funding overlay; A1 selection and source remain immutable."""
import hashlib
import json
from pathlib import Path
import re
import tomllib

A1_SHA = 'c358cd067f999b755788c67d5d014f42df19bdef3da74b726bd963f0016bf599'
POST_CALLS = 15
TOTAL_CALLS = 19
ISSUER_CALLS = 18


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bound(economics, selection):
    parsed = tomllib.loads(economics.decode())
    settings = parsed['FeeSettings']
    rows = [row for row in settings['GasLimitSettings'] if row['EnableEpoch'] <= 2]
    need(rows and rows[-1]['EnableEpoch'] == 2, 'epoch-2 economics missing')
    gas, price = int(rows[-1]['MaxGasLimitPerTx']), int(settings['MinGasPrice'])
    need(gas == 600000000 and price == 1000000000, 'sourced soak gas bound differs')
    one = gas * price
    value = int(selection['registration_value'])
    before = int(selection['credits'][1]['balance'])
    required = ISSUER_CALLS * one + value
    need(int(selection['credits'][0]['balance']) >= one and required > before,
         'soak payer bound or source credit differs')
    return {'gas_limit': gas, 'gas_price': price, 'per_call_reserve': one,
            'all_gas_reserve': TOTAL_CALLS * one, 'post_gas_reserve': POST_CALLS * one,
            'registration_value': value, 'issuer_required': required,
            'issuer_before': before, 'issuer_topup': required-before}


def derive(genesis_raw, economics_raw, selection_raw):
    need(sha(selection_raw) == A1_SHA, 'sealed A1 selection differs')
    selection = json.loads(selection_raw)
    original = json.loads(genesis_raw)
    need(type(original) is list and len(original) == selection['existing_entries'] + 2,
         'A1 funded genesis census differs')
    need(original[-2:] == [{k:v for k,v in row.items() if k != 'account_index'}
                           for row in selection['credits']], 'A1 credit bytes differ')
    old_total = int(selection['new_total_supply'])
    economics = tomllib.loads(economics_raw.decode())
    need(int(economics['GlobalSettings']['GenesisTotalSupply']) == old_total and
         sum(int(row['supply']) for row in original) == old_total,
         'A1 total supply differs')
    budget = bound(economics_raw, selection)
    extra = budget['issuer_topup']
    changed = json.loads(genesis_raw)
    changed[-1]['balance'] = str(budget['issuer_required'])
    changed[-1]['supply'] = str(budget['issuer_required'])
    need(changed[-1]['balance'] == str(budget['issuer_required']) and
         changed[-1]['supply'] == str(budget['issuer_required']),
         'funded account-1 balance or supply differs')
    new_genesis = (json.dumps(changed, indent=2) + '\n').encode()
    old_line = 'GenesisTotalSupply = "' + str(old_total) + '"'
    new_line = 'GenesisTotalSupply = "' + str(old_total + extra) + '"'
    updated, count = re.subn(re.escape(old_line), new_line, economics_raw.decode())
    need(count == 1 and sum(int(row['supply']) for row in changed) == old_total + extra,
         'soak supply replacement differs')
    new_economics = updated.encode()
    need(int(tomllib.loads(new_economics.decode())['GlobalSettings']['GenesisTotalSupply']) ==
         old_total + extra, 'soak economics supply differs')
    record = {'schema':'y01-soak-bound-funding-v1', 'a1_selection_sha256':A1_SHA,
              'base_genesis_sha256':sha(genesis_raw),
              'base_economics_sha256':sha(economics_raw),
              'genesis_sha256':sha(new_genesis),
              'economics_sha256':sha(new_economics),
              'base_total_supply':str(old_total),
              'soak_total_supply':str(old_total + extra), **budget}
    return new_genesis, new_economics, record


def apply(package):
    package = Path(package)
    cfg = package/'node/config'
    genesis, mirror, economics = cfg/'genesis.json', package/'filegen/output/genesis.json', cfg/'economics.toml'
    selection = package/'p7/a1-genesis-credits.json'
    member = package/'soak/funding.json'
    need(all(p.is_file() and not p.is_symlink() for p in (genesis,mirror,economics,selection)) and
         genesis.read_bytes() == mirror.read_bytes() and member.parent.is_dir() and not member.exists(),
         'unsealed A1 input or soak funding member differs')
    new_genesis, new_economics, record = derive(genesis.read_bytes(), economics.read_bytes(), selection.read_bytes())
    genesis.write_bytes(new_genesis)
    mirror.write_bytes(new_genesis)
    economics.write_bytes(new_economics)
    member.write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    return record


def verify(package, members):
    package = Path(package)
    member = package/'soak/funding.json'
    genesis = package/'node/config/genesis.json'
    mirror = package/'filegen/output/genesis.json'
    economics = package/'node/config/economics.toml'
    selection = package/'p7/a1-genesis-credits.json'
    tup = package/'p7/op01-node-tuple.json'
    need(all(p.is_file() and not p.is_symlink() for p in (member,genesis,mirror,economics,selection,tup)),
         'soak funding seal member missing')
    raw = member.read_bytes()
    need(members.get('soak/funding.json') == {'sha256':sha(raw),'bytes':len(raw)} and
         sha(selection.read_bytes()) == A1_SHA and genesis.read_bytes() == mirror.read_bytes(),
         'soak funding member or A1 source differs')
    record = json.loads(raw)
    need(record.get('schema') == 'y01-soak-bound-funding-v1', 'soak funding schema differs')
    old = json.loads(genesis.read_bytes())
    old[-1]['balance'] = str(record['issuer_before'])
    old[-1]['supply'] = str(record['issuer_before'])
    old_genesis = (json.dumps(old,indent=2)+'\n').encode()
    old_total = record['base_total_supply']
    old_economics = economics.read_bytes().replace(
        ('GenesisTotalSupply = "'+record['soak_total_supply']+'"').encode(),
        ('GenesisTotalSupply = "'+old_total+'"').encode())
    expected_genesis, expected_economics, expected = derive(old_genesis, old_economics, selection.read_bytes())
    need(record == expected and genesis.read_bytes() == expected_genesis and
         economics.read_bytes() == expected_economics and
         json.loads(tup.read_bytes()).get('config_sha256',{}).get('genesis.json') == sha(expected_genesis) and
         all(members.get(name,{}).get('sha256') == digest for name,digest in
             (('node/config/genesis.json',sha(expected_genesis)),
              ('node/config/economics.toml',sha(expected_economics)),
              ('p7/op01-node-tuple.json',sha(tup.read_bytes())))),
         'soak genesis/economics/native tuple binding differs')
    return {'funding_sha256':sha(raw), 'genesis_sha256':sha(expected_genesis),
            'economics_sha256':sha(expected_economics), 'native_tuple_sha256':sha(tup.read_bytes()),
            'issuer_balance':record['issuer_required']}


if __name__ == '__main__':
    import sys
    need(len(sys.argv) == 2, 'usage: y01_soak_funding.py PACKAGE')
    apply(sys.argv[1])
