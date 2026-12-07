"""Generate native overrides without any machine-local path in the source."""
import pathlib
import sys
import shlex
from package_layout import package_tmux_socket

def generate(assembly):
    pkg=assembly/'package'
    values={'TESTNETDIR':pkg,'TMUX_SOCKET':package_tmux_socket(assembly),
            'CONFIGGENERATORDIR':assembly/'deploy-source/cmd/filegen',
            'PROXYDIR':assembly/'proxy-source/cmd/proxy'}
    text=(pathlib.Path(__file__).resolve().parent/'templates/local-overrides.sh').read_text()
    text+=''.join(f'export {k}={shlex.quote(str(v))}\n' for k,v in values.items())
    (pkg/'local-overrides.sh').write_text(text)

if __name__=='__main__':
    generate(pathlib.Path(sys.argv[1]).resolve(strict=True))
