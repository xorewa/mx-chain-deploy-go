#!/usr/bin/env python3
"""Read-only S/result/root/H/M/B collection from existing observer routes.

The output is untrusted until the qualification-tag Node verifier accepts it.
Neither this collector nor the OP01/A2 collectors signs or sends anything.
"""
import importlib.util
from pathlib import Path
import re
import hashlib
import json
import struct
import urllib.request
import urllib.error


HERE = Path(__file__).resolve().parent


def load(label, file):
    spec = importlib.util.spec_from_file_location(label, HERE / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


breg = load('y01_breg', 'op01-breg.py')
a2 = load('y01_a2', 'a2-op02-collector.py')
HEX = re.compile(r'(?:[0-9a-f]{2})+\Z')
ROSTER_ROUTE = re.compile(r'/internal/json/startofepoch/validators/by-epoch/[0-9]+\Z')


def need(ok, why):
    if not ok:
        raise ValueError('soak witness refused: ' + why)


def bind_op01(assembly, run_root, manifest_sha256, node_commit, deploy_commit):
    """Use A2's sealed OP01 handoff before collecting any dependent witness."""
    return a2.binding(assembly, run_root, manifest_sha256, node_commit, deploy_commit)


def roster_path(manifest, role, route):
    """Same selected loopback listener and response limits as op01-breg.path."""
    need(ROSTER_ROUTE.fullmatch(route) is not None and role in
         {'observer0', 'observer1', 'observer2', 'observer3'}, 'roster route differs')
    rows = [x for x in manifest.get('roles', []) if x.get('id') == role]
    need(len(rows) == 1, 'roster observer identity differs')
    argv = rows[0]['argv']
    listener = '127.0.0.1:' + str(10000 + int(role[-1]))
    need(argv.count('-rest-api-interface') == 1 and
         argv[argv.index('-rest-api-interface') + 1] == listener,
         'roster listener differs')
    url = 'http://' + listener + route

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, 'redirect refused', headers, fp)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(urllib.request.Request(url, method='GET'), timeout=5) as response:
        need(response.url == url, 'roster redirected')
        raw = response.read(2097153)
    need(len(raw) <= 2097152, 'roster response byte limit')
    answer = json.loads(raw)
    need(answer.get('code') == 'successful' and not answer.get('error'),
         'roster native read refused')
    return answer['data']


def collect_rosters(manifest, captured, fetch=roster_path):
    """Require all four native observers to agree on each proof-era roster."""
    need(type(captured) is dict and captured.get('schema') == 'y01-soak-canonical-witness-v1',
         'canonical capture absent')
    epochs = {part['header_proof'].get('headerEpoch')
              for part in (captured['s'], captured['h'], captured['b'], captured['parent'],
                           *captured['meta'])}
    need(epochs and all(type(epoch) is int and epoch >= 0 for epoch in epochs),
         'proof epoch missing')
    result, response_hashes = {}, {}
    for epoch in sorted(epochs):
        replies = []
        for role in ('observer0', 'observer1', 'observer2', 'observer3'):
            data = fetch(manifest, role,
                         f'/internal/json/startofepoch/validators/by-epoch/{epoch}')
            validators = data.get('validators') if type(data) is dict else None
            need(type(validators) is list and validators, 'native roster absent')
            replies.append(validators)
            response_hashes[f'{epoch}:{role}'] = hashlib.sha256(
                json.dumps(validators, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        need(all(reply == replies[0] for reply in replies[1:]),
             'four-chain roster disagreement')
        by_shard = {}
        for entry in replies[0]:
            need(type(entry) is dict and entry.get('list') == 'eligible' and
                 type(entry.get('shardId')) is int and
                 entry['shardId'] in (0, 1, 2, 4294967295) and
                 type(entry.get('index')) is int and entry['index'] >= 0 and
                 type(entry.get('publicKey')) is str,
                 'native eligible roster entry differs')
            key = breg.b64(entry['publicKey'])
            need(len(key) > 0, 'native roster key absent')
            by_shard.setdefault(str(entry['shardId']), []).append((entry['index'], key.hex()))
        result[str(epoch)] = {}
        for shard, entries in by_shard.items():
            ordered = sorted(entries)
            need([i for i, _ in ordered] == list(range(len(ordered))) and
                 len({key for _, key in ordered}) == len(ordered),
                 'native roster index/key differs')
            result[str(epoch)][shard] = [key for _, key in ordered]
        need(str(captured['producer_shard']) in result[str(epoch)] and
             '4294967295' in result[str(epoch)], 'required chain roster missing')
    return {'rosters': result, 'response_sha256': response_hashes}


def assert_stable_final(manifest, parts, fetch=breg.path):
    """Reject a moved or regressed final coordinate across a collection step."""
    for part in parts:
        chain = part['chain']
        role = 'observer3' if chain == 4294967295 else 'observer' + str(chain)
        block = part['final_block']
        high = fetch(manifest, role, '/network/status').get('status', {}).get('erd_highest_final_nonce')
        latest = fetch(manifest, role,
                       f"/block/by-nonce/{block['nonce']}?withTxs=true&withLogs=true").get('block', {})
        need(type(high) is int and high >= block['nonce'] and
             latest.get('hash') == block['hash'] and
             latest.get('stateRootHash') == block['root_hash'] and
             latest.get('status') == 'on-chain' and latest.get('shard') == chain,
             'final block moved during witness collection')


def capture_block(manifest, shard, claim, fetch):
    need(type(shard) is int and shard in (0, 1, 2, 4294967295), 'chain differs')
    need(type(claim) is dict and type(claim.get('nonce')) is int and claim['nonce'] > 0 and
         type(claim.get('hash')) is str and breg.HASH.fullmatch(claim['hash']),
         'header identity missing')
    role = 'observer3' if shard == 4294967295 else 'observer' + str(shard)
    high = fetch(manifest, role, '/network/status').get('status', {}).get('erd_highest_final_nonce')
    need(type(high) is int and high >= claim['nonce'], 'non-final header')
    block = fetch(manifest, role,
                  f"/block/by-nonce/{claim['nonce']}?withTxs=true&withLogs=true").get('block', {})
    need(block.get('hash') == claim['hash'] and block.get('nonce') == claim['nonce'] and
         block.get('shard') == shard and block.get('status') == 'on-chain' and
         breg.HASH.fullmatch(block.get('stateRootHash', '')) and
         breg.HASH.fullmatch(block.get('prevBlockHash', '')),
         'final header identity/root differs')
    native = breg.native_header(manifest, 'metablock' if shard == 4294967295 else 'shardblock',
                                claim['hash'], role, fetch,
                                **({'expected_parent': block['prevBlockHash']} if shard == 4294967295
                                   else {}))
    need(native['nonce'] == claim['nonce'] and native['stateRootHash'] == block['stateRootHash'] and
         native['prevHash'].hex() == block['prevBlockHash'] and
         (shard == 4294967295 or native['shardID'] == shard), 'raw native header differs')
    raw = breg.b64(fetch(manifest, role, '/internal/raw/' +
                        ('metablock' if shard == 4294967295 else 'shardblock') +
                        '/by-hash/' + claim['hash']).get('block'))
    need(breg.h(raw) == claim['hash'], 'raw header rehash differs')
    proof = block.get('proof')
    need(type(proof) is dict and proof.get('headerHash') == claim['hash'] and
         proof.get('headerNonce') == claim['nonce'] and
         proof.get('headerShardId') == shard and
         proof.get('isStartOfEpoch', False) is False and
         all(type(proof.get(k)) is str and HEX.fullmatch(proof[k])
             for k in ('pubKeysBitmap', 'aggregatedSignature')),
         'native header proof missing or differs')
    return {'chain': shard, 'final_block': {'nonce': claim['nonce'], 'hash': claim['hash'],
                                          'root_hash': block['stateRootHash']},
            'raw_header_hex': raw.hex(), 'header_proof': proof,
            'prev_hash': block['prevBlockHash'], 'meta_refs':
            [x.hex() for x in native.get('metaBlockHashes', [])]}


def collect(manifest, spec, fetch=breg.path):
    """Capture one shard origin against finalized metachain B and M ancestry."""
    need(type(spec) is dict and spec.get('producer_shard') in (0, 1, 2) and
         type(spec.get('item_key_hex')) is str and HEX.fullmatch(spec['item_key_hex']) and
         type(spec.get('meta')) is list and len(spec['meta']) >= 3 and
         type(spec.get('meta_link_entries')) is int and 0 < spec['meta_link_entries'] <= 1000000,
         'witness specification absent')
    shard = spec['producer_shard']
    s = capture_block(manifest, shard, spec.get('s'), fetch)
    h = capture_block(manifest, shard, spec.get('h'), fetch)
    b = capture_block(manifest, 4294967295, spec.get('b'), fetch)
    parent = capture_block(manifest, 4294967295, spec.get('parent'), fetch)
    need(s['final_block']['nonce'] <= h['final_block']['nonce'], 'S/H order differs')
    need(b['prev_hash'] == parent['final_block']['hash'] and
         b['final_block']['nonce'] == parent['final_block']['nonce'] + 1,
         'rooted metachain predecessor differs')
    metas = [capture_block(manifest, 4294967295, row, fetch) for row in spec['meta']]
    anchor = parent['prev_hash']
    for meta in metas:
        need(meta['final_block']['hash'] == anchor, 'selected M/B ancestry differs')
        anchor = meta['prev_hash']
    item = breg.proof(manifest, shard, h['final_block']['root_hash'], spec['item_key_hex'], fetch)
    need(type(item.get('value')) is str and HEX.fullmatch(item['value']),
         'result account item absent')
    slots = []
    for meta in metas:
        nonce = meta['final_block']['nonce']
        key = (b'ELRONDDRWA@metaLinkR1@' +
               struct.pack('>Q', nonce % spec['meta_link_entries'])).hex()
        slot = breg.proof(manifest, 4294967295, parent['final_block']['root_hash'], key, fetch)
        need(slot.get('value') == (struct.pack('>Q', nonce).hex() +
                                   meta['final_block']['hash']) and
             type(slot.get('proofs', {}).get('mainProof')) is list and
             type(slot.get('proofs', {}).get('dataTrieProof')) is list,
             'rooted R1 metachain link differs')
        slots.append({'nonce': nonce, 'account_proof': slot['proofs']['mainProof'],
                      'data_proof': slot['proofs']['dataTrieProof']})
    # Re-read every finalized coordinate after the trie and roster inputs.
    # A changed or regressed observer view cannot be materialized as one B.
    assert_stable_final(manifest, (s, h, b, parent, *metas), fetch)
    return {'schema': 'y01-soak-canonical-witness-v1', 'producer_shard': shard,
            'consumer_shard': 4294967295, 'item_key_hex': spec['item_key_hex'],
            'value_hex': item['value'], 's': s, 'h': h, 'b': b, 'parent': parent,
            'meta': metas, 'meta_link_entries': spec['meta_link_entries'],
            'meta_link_slots': slots,
            'account_proof': item['proofs']['mainProof'],
            'data_proof': item['proofs']['dataTrieProof'],
            'data_trie_root': item['dataTrieRootHash']}
