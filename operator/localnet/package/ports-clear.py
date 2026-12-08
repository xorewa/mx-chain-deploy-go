#!/usr/bin/env python3
"""Refuse if any specified service port is busy or another programme localnet is active."""
import pathlib, subprocess, os, sys
ports={7950,9999,*range(9500,9508),*range(10000,10004),*range(21100,21104),*range(21500,21508)}
def occupied_ports(output):
    # Every row of `ss -H -lntu` complete (newline-terminated, Netid State Recv-Q Send-Q Local:Port Peer:Port and
    # an optional process column) and its local port decimal; anything else raises, never a shorter listing.
    if output and not output.endswith('\n'):
        raise ValueError('listener listing incomplete')
    result=set()
    for line in output.split('\n')[:-1]:
        fields=line.split()
        if len(fields) not in (6,7) or fields[0] not in ('tcp','udp') or ':' not in fields[4]:
            raise ValueError('listener row incomplete: %r' % line)
        end=fields[4].rsplit(':',1)[1]
        if not end.isdecimal() and end!='*':
            raise ValueError('listener row incomplete: %r' % line)
        if end.isdecimal() and int(end) in ports:
            result.add(int(end))
    return result

def main():
    try:
        busy=occupied_ports(subprocess.check_output(['ss','-H','-lntu'],text=True))
    except (OSError,subprocess.CalledProcessError,ValueError) as error:
        sys.exit('Listener listing unreadable (%s: %s): refused' % (type(error).__name__,error))
    if busy:
        sys.exit('Requested localnet port is occupied')
    if len(sys.argv)!=3:
        sys.exit('assembly and programme process-scope paths required')
    roots=[os.fsencode(pathlib.Path(x).resolve(strict=True)) for x in sys.argv[1:]]
    refused=programme_session(roots)
    if refused:
        sys.exit(refused)
    print('Target ports and programme native sessions clear')

NAMES={'node','seednode','proxy','termui','tmux: server'}

def programme_session(roots, proc_root=pathlib.Path('/proc')):
    # None, or why the programme is not clear of native localnet processes. comm is read as a complete record (one
    # newline-terminated line) and the command line as a complete one (NUL-terminated), matched as its raw bytes. A
    # process whose facts cannot be read, or whose comm or command line is incomplete, is never taken as absent: it
    # refuses unless the
    # process has positively exited (its /proc entry gone, or its complete stat record in state Z or X:
    # role_restart.proc_exited).
    sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent/'lifecycle'))
    from role_restart import proc_exited
    for p in proc_root.iterdir():
        if not p.name.isdigit():continue
        try:
            comm=(p/'comm').read_text()
            if not comm.endswith('\n') or '\n' in comm[:-1]:
                raise ValueError('comm record incomplete')
            if comm[:-1] not in NAMES:continue
            cwd=os.fsencode(os.readlink(p/'cwd'))
            argv=(p/'cmdline').read_bytes()
            if argv and not argv.endswith(b'\0'):
                raise ValueError('command line record incomplete')
        except (OSError,ValueError) as error:
            if proc_exited(p):continue
            return 'Process facts of pid %s unreadable (%s: %s): refused' % (p.name,type(error).__name__,error)
        if any(root in cwd or root in argv for root in roots):
            return 'Another programme native localnet process is active'
    return None

if __name__ == '__main__':
    main()
