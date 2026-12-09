import json,os,pathlib,pty,select,signal,sys,time
root=pathlib.Path(sys.argv[1]);command=sys.argv[2:]
root.mkdir(exist_ok=True)
def publish(name,text=''):
    next_file=root/(name+'.next');next_file.write_text(text);next_file.replace(root/name)
pid,master=pty.fork()
if not pid:
    launcher=os.fork()
    if not launcher:
        os.environ['WARDEN_TEST_LAUNCH_TTY']=os.ttyname(0)
        os.setpgid(0,0)
        signal.signal(signal.SIGTTOU,signal.SIG_IGN)
        os.tcsetpgrp(0,os.getpid())
        signal.signal(signal.SIGTTOU,signal.SIG_DFL)
        os.execv(command[0],command)
    os.waitpid(launcher,0)
    while not (root/'parent-may-exit').exists():time.sleep(.01)
    os._exit(0)
output=bytearray();start=time.monotonic();killed=False;owner=None;status=None
try:
    while time.monotonic()-start<10:
        readers,_,_=select.select([master],[],[],.01)
        if readers:
            try:
                chunk=os.read(master,65536)
                if not chunk:break
                output.extend(chunk)
            except OSError:break
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if not killed and 'READY' in events and (root/'descendant.pid').exists():
            os.kill(int((root/'jvm.pid').read_text()),signal.SIGKILL);killed=True
        if killed and owner is None and (root/'restore-proof').exists():
            owner=os.tcgetpgrp(master);publish('parent-may-exit')
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
    while status is None and owner is not None and time.monotonic()-start<10:
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code
        else:time.sleep(.01)
    print(json.dumps(dict(killed=killed,owner=owner,status=status,events=(root/'events').read_text() if (root/'events').exists() else '',
                          output=output.decode(errors='replace'))))
    if status is None:raise RuntimeError('Unshelled launch timed out')
finally:
    for name in ('payload.pid','descendant.pid','jvm.pid'):
        if (root/name).exists():
            try:os.kill(int((root/name).read_text()),signal.SIGKILL)
            except ProcessLookupError:pass
    if status is None:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
    os.close(master)
