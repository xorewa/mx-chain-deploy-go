"""Record exact Git commits and trees, without repository paths or credentials."""
import json
from pathlib import Path
import re
import subprocess
import sys

def identities(pairs):
    result={}
    for name,(repo,commit) in pairs.items():
        if not re.fullmatch('[0-9a-f]{40}',commit):
            raise ValueError('full Git commit required')
        def git(ref):
            return subprocess.check_output(['git','-C',str(repo),'rev-parse','--verify',ref],text=True).strip()
        if git(commit+'^{commit}')!=commit:
            raise ValueError('Git commit differs')
        result[name]={'commit':commit,'tree':git(commit+'^{tree}')}
    return result

if __name__=='__main__':
    output,*args=sys.argv[1:]
    if len(args)!=8:
        raise ValueError('node, deploy, proxy, material source pairs required')
    pairs=dict(zip(('node','deploy','proxy','material'),zip(args[::2],args[1::2])))
    Path(output).write_text(json.dumps(identities(pairs),sort_keys=True,indent=2)+'\n')
