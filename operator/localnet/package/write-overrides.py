"""Generate native overrides without any machine-local path in the source."""
import pathlib
import hashlib
import sys
import shlex
from package_layout import package_tmux_socket

U_SECONDS = '6000\n'
U_SHA256 = '46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5'
U_SCOPE = 'package-u\n'
U_SCOPE_SHA256 = '762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe'

def generate(assembly, qualification=False, op01_timing=False, u_enabled=False, y01_soak=False):
    if sum((bool(qualification), bool(op01_timing), bool(u_enabled), bool(y01_soak))) > 1:
        raise ValueError('runtime selections are mutually exclusive')
    pkg=assembly/'package'
    values={'TESTNETDIR':pkg,'TMUX_SOCKET':package_tmux_socket(assembly),
            'CONFIGGENERATORDIR':assembly/'deploy-source/cmd/filegen',
            'PROXYDIR':assembly/'proxy-source/cmd/proxy'}
    template = 'op01-local-overrides.sh' if op01_timing else 'local-overrides.sh'
    text=(pathlib.Path(__file__).resolve().parent/'templates'/template).read_text()
    if op01_timing:
        assert not qualification and text.count('export LOCALNET_MAX_SECONDS=3600\n') == 1
    if qualification:
        text+='export GENESIS_DELAY=3600\n'
    if u_enabled:
        if (text.count('export LOCALNET_MAX_SECONDS=600\n')!=1 or
                hashlib.sha256(U_SECONDS.encode()).hexdigest()!=U_SHA256 or
                hashlib.sha256(U_SCOPE.encode()).hexdigest()!=U_SCOPE_SHA256):
            raise ValueError('selected U base override or lifetime member differs')
        profile=pkg/'soak/runtime-seconds'
        profile.parent.mkdir()
        profile.write_text(U_SECONDS)
        scope=pkg/'soak/runtime-scope'
        scope.write_text(U_SCOPE)
        text=text.replace('export LOCALNET_MAX_SECONDS=600\n', 'export LOCALNET_MAX_SECONDS=6000\n')
        text+=f'export LOCALNET_RUNTIME_PROFILE=package-u\nexport LOCALNET_SOAK_PROFILE_FILE={shlex.quote(str(profile))}\nexport LOCALNET_SOAK_PROFILE_SHA256={U_SHA256}\nexport LOCALNET_RUNTIME_SCOPE_FILE={shlex.quote(str(scope))}\nexport LOCALNET_RUNTIME_SCOPE_SHA256={U_SCOPE_SHA256}\n'
    if y01_soak:
        from y01_soak_runtime import prepare_package_overrides
        text=prepare_package_overrides(pkg,text)
    text+=''.join(f'export {k}={shlex.quote(str(v))}\n' for k,v in values.items())
    (pkg/'local-overrides.sh').write_text(text)

if __name__=='__main__':
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in
                                       ('--d16-qualification', '--op01-timing', '--sp218-u-enabled', '--y01-soak')):
        raise SystemExit('usage: write-overrides.py ASSEMBLY '
                         '[--d16-qualification|--op01-timing|--sp218-u-enabled|--y01-soak]')
    selected = sys.argv[2] if len(sys.argv) == 3 else ''
    generate(pathlib.Path(sys.argv[1]).resolve(strict=True),
             qualification=selected == '--d16-qualification',
             op01_timing=selected == '--op01-timing', u_enabled=selected == '--sp218-u-enabled',
             y01_soak=selected == '--y01-soak')
