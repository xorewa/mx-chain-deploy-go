// Exercise each sealed JS consumer's actual package-root operand without running a session.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {dirname,resolve,isAbsolute} from 'node:path';
import {runInNewContext} from 'node:vm';

const manifestFile='/tmp/sp210-selected/manifest.json';
const pkg=resolve(dirname(manifestFile),'package');
for (const name of ['ordinary-esdt.mjs','ordinary-composed.mjs','sp218-runner.mjs','sp218-u-sign.mjs']) {
  const source=readFileSync(new URL(name,import.meta.url),'utf8');
  const line=source.split('\n').find(row=>row.includes('manifest.package_root') && /pkg\s*===/.test(row));
  assert(line,`${name}: selected root check absent`);
  const operand=line.match(/pkg\s*===\s*(.+?)(?:&&|,\s*true)/)?.[1];
  assert(operand,`${name}: selected root operand absent`);
  for (const value of ['package',pkg]) {
    assert.equal(runInNewContext(operand,{manifest:{package_root:value},manifestFile,resolve,dirname,isAbsolute}),
                 pkg,`${name}: selected ${value==='package'?'relative':'legacy'} root differs`);
  }
  assert.notEqual(runInNewContext(operand,{manifest:{package_root:'../elsewhere'},manifestFile,resolve,dirname,isAbsolute}),
                  pkg,`${name}: escaping root accepted`);
}
process.stdout.write('four JS package-root consumers PASS\n');
