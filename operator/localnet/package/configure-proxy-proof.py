#!/usr/bin/env python3
"""Apply the explicitly authorized localnet proof route to generated proxy config only."""
import copy
import re
import sys
import tomllib
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent / 'templates/proxy-proof-route.toml'

def configure(cfg):
    route = tomllib.loads(TEMPLATE.read_text())['Route']
    expected = {'Name': '/root-hash/:roothash/address/:address/key/:key',
                'Secured': False, 'Open': True, 'RateLimit': 0}
    if route != expected:
        raise ValueError('selected localnet proof route differs')
    prior = dict(route, Open=False)
    staged = []
    for version in ('v1_0', 'v_next'):
        path = cfg / 'apiConfig' / (version + '.toml')
        raw = path.read_bytes()
        old = tomllib.loads(raw.decode())
        matches = [r for r in old['APIPackages']['proof']['Routes'] if r['Name'] == route['Name']]
        if matches != [prior]:
            raise ValueError(f'{version}: expected one closed, unmodified data-trie proof route')
        # Preserve every other byte; refuse if the pinned native formatting changes.
        pattern = (rb'(?m)^(    \{ Name = "' + re.escape(route['Name'].encode()) +
                   rb'", Secured = false, Open = )false(, RateLimit = 0 \},)$')
        updated, count = re.subn(pattern, rb'\g<1>true\g<2>', raw)
        if count != 1:
            raise ValueError(f'{version}: native route line differs')
        expected_doc = copy.deepcopy(old)
        expected_routes = expected_doc['APIPackages']['proof']['Routes']
        expected_routes[expected_routes.index(prior)] = route
        if tomllib.loads(updated.decode()) != expected_doc:
            raise ValueError(f'{version}: unrelated proxy config changed')
        staged.append((path, updated))
    for path, updated in staged:
        path.write_bytes(updated)

if __name__ == '__main__':
    configure(Path(sys.argv[1]))
