"""Generate native overrides without any machine-local path in the source."""
import pathlib
import sys
import shlex
from package_layout import package_tmux_socket

def generate(assembly, qualification=False):
    pkg=assembly/'package'
    values={'TESTNETDIR':pkg,'TMUX_SOCKET':package_tmux_socket(assembly),
            'CONFIGGENERATORDIR':assembly/'deploy-source/cmd/filegen',
            'PROXYDIR':assembly/'proxy-source/cmd/proxy'}
    text=(pathlib.Path(__file__).resolve().parent/'templates/local-overrides.sh').read_text()
    if qualification:
        text+='export GENESIS_DELAY=3600\n'
    text+=''.join(f'export {k}={shlex.quote(str(v))}\n' for k,v in values.items())
    (pkg/'local-overrides.sh').write_text(text)

if __name__=='__main__':
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != '--d16-qualification'):
        raise SystemExit('usage: write-overrides.py ASSEMBLY [--d16-qualification]')
    generate(pathlib.Path(sys.argv[1]).resolve(strict=True), len(sys.argv) == 3)
