#!/usr/bin/env python3
"""Refuse if any specified service port is busy or another programme localnet is active."""
import pathlib, subprocess, os, sys
ports={7950,9999,*range(9500,9508),*range(10000,10004),*range(21100,21104),*range(21500,21508)}
def occupied_ports(output):
    result=set()
    for line in output.splitlines():
        end=line.split()[4].rsplit(':',1)[-1]
        if end.isdecimal() and int(end) in ports:
            result.add(int(end))
    return result

def main():
    if occupied_ports(subprocess.check_output(['ss','-H','-lntu'],text=True)):
        sys.exit('Requested localnet port is occupied')
    if len(sys.argv)!=3:
        sys.exit('assembly and programme process-scope paths required')
    roots=[os.fsencode(pathlib.Path(x).resolve(strict=True)) for x in sys.argv[1:]]
    names={'node','seednode','proxy','termui','tmux: server'}
    for p in pathlib.Path('/proc').iterdir():
        if not p.name.isdigit():continue
        try:
            if (p/'comm').read_text().strip() not in names:continue
            cwd=os.fsencode(os.readlink(p/'cwd'))
            argv=(p/'cmdline').read_bytes()
            if any(root in cwd or root in argv for root in roots):
                sys.exit('Another programme native localnet process is active')
        except OSError:
            continue
    print('Target ports and programme native sessions clear')

if __name__ == '__main__':
    main()
