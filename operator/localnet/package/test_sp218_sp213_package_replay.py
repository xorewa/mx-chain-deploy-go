"""Offline exact-input replay of the SP2-13 runner build and package seal."""
import hashlib,json,os,subprocess,sys,tempfile,shutil
from pathlib import Path
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def cmd(argv,**kw):
    subprocess.run(argv,check=True,**kw)
def collect(root):
    return {str(p.relative_to(root)): ('link',os.readlink(p)) if p.is_symlink() else ('file',sha(p),p.stat().st_size) if p.is_file() else ('dir',)
            for p in root.rglob('*')}


def compare_replay(source_arg, material_arg):
    cwd=Path(__file__).resolve().parents[3]
    source=Path(source_arg).resolve(strict=True)
    material=Path(material_arg).resolve(strict=True)
    old=json.loads((source/'manifest.json').read_text())
    assert old['sp2_13_procedures']==['op05'] and old['sp2_13_op05_roles'][0]==[2,'observer']
    assert all(sha(source/'package'/rel)==r['sha256'] for rel,r in old['members'].items())
    print('retained OP05 part 2: verified',len(old['members']),'sealed package inputs',flush=True)
    with tempfile.TemporaryDirectory(prefix='r38-split-') as t:
        t=Path(t); base=t/'base';base.mkdir(); a=t/'assembly';a.mkdir()
        archive=subprocess.check_output(['git','-C',str(cwd),'archive','310a006c9e3e71ca41fd6721553623ee035b3be4','operator/localnet'])
        cmd(['tar','-x','-C',str(base)],input=archive)
        env=dict(os.environ,DRWA_SP2_13_PROCEDURES='op05',DRWA_SP2_13_OP05_PART='2',DRWA_ORDINARY_TRANSACTIONS='1',PYTHONDONTWRITEBYTECODE='1')
        env.pop('DRWA_SP218_SEGMENT',None)
        # pnpm records the wall clock in .modules.yaml/prunedAt and in
        # .pnpm-workspace-state.json/lastValidatedTimestamp. The two builds
        # must receive the same clock input as well as the same material.
        # Only this offline test fixes JS wall-clock input; no file is
        # normalized after construction and the real builders are unchanged.
        fixed = t/'fixed-clock.cjs'
        millis = old['clock']['genesis_start'] * 1000
        fixed.write_text(f"""
const NativeDate = Date;
const millis = {millis};
global.Date = new Proxy(NativeDate, {{
  construct(target, args, newTarget) {{
    return Reflect.construct(target, args.length ? args : [millis], newTarget);
  }},
  apply() {{ return new NativeDate(millis).toString(); }},
  get(target, key, receiver) {{
    if (key === 'now') return () => millis;
    return Reflect.get(target, key, receiver);
  }}
}});
""")
        env['NODE_OPTIONS'] = '--require=' + str(fixed)
        print('fixed JS wall clock in both offline builds:', millis, flush=True)
        records=[]
        for label,tree in [('310a006c9e',base),('split',cwd)]:
            root=tree/'operator/localnet/package'
            # Replay identical selected material, genesis, package members and
            # canonical deploy identity. No fresh randomness, launch or admission.
            (a/'package').mkdir()
            for rel in old['members']:
                dest=a/'package'/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(source/'package'/rel,dest)
            cfg=a/'package/node/config'
            for role in ('validator','observer'):
                p=cfg/f'config_{role}.toml'
                txt=p.read_bytes(); suffix=b'\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n'; assert txt.count(suffix)==1
                p.write_bytes(txt.split(suffix)[0])
            (cfg/'drwa-startup-record.json').unlink()
            for n in ('monitor.sh','monitor.py'):
                shutil.copy2(root/'templates'/n,a/n)
            print(label,'build-ordinary-runner.sh (pinned material 9a30824361d7f7099c3ad27d97b5c998c726a977, OP05 part 2)',flush=True)
            cmd(['bash',str(root/'lifecycle/build-ordinary-runner.sh'),str(a),str(material),'9a30824361d7f7099c3ad27d97b5c998c726a977'],env=env,stdout=subprocess.DEVNULL)
            print(label,'seal-package.py (same retained real package input, same assembly pathname)',flush=True)
            cmd([sys.executable,'-B',str(root/'seal-package.py'),str(a),str(source/'pinned/node-source')],env=env)
            cmd(['sha256sum','--check','--status','ordinary-runtime.sha256'],cwd=a)
            cmd([sys.executable,'-I','-B',str(a/'ordinary-runtime-inventory.py'),'verify',str(a)])
            man=json.loads((a/'manifest.json').read_text()); assert man['sp2_13_op05_roles']==old['sp2_13_op05_roles']
            assert not any(k.startswith('sp218') for k in man)
            assert not (a/'operator/sp218_launch.py').exists()
            records.append(collect(a))
            print(label,'manifest',sha(a/'manifest.json'),'ordinary runtime',sha(a/'ordinary-runtime.sha256'),'entries',len(records[-1]),flush=True)
            a.rename(t/(label+'-output'));a.mkdir()
        changed=sorted(k for k in records[0].keys()|records[1].keys() if records[0].get(k)!=records[1].get(k))
        print('byte-identical files, directory roster and symlink targets:',len(records[0]),'entries; changed:',changed,flush=True)
        assert not changed


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: test_sp218_sp213_package_replay.py RETAINED_OP05_PART2_ASSEMBLY PINNED_MATERIAL_REPO")
    compare_replay(*sys.argv[1:])
