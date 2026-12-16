import errno, json, os, pathlib, signal, socket, subprocess, sys, termios, time, tty
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2]
(root/'session-directory').write_text(os.environ['WARDEN_SOCKET_DIR'])
def record(event, **fields):
    with (root/'events').open('a') as f:
        f.write(json.dumps(dict(event=event,pid=os.getpid(),**fields))+'\n')
if mode == 'headless':
    assert not any(os.isatty(i) for i in (0,1,2))
    try:os.open('/dev/tty',os.O_RDWR)
    except OSError as failure:assert failure.errno in (errno.EPERM,errno.ENXIO,errno.ENOTTY)
    else:raise AssertionError('Headless payload retained the embedder terminal')
    record('READY',isatty=[os.isatty(i) for i in (0,1,2)])
    os.kill(os.getpid(), signal.SIGSTOP)
    while True: time.sleep(.05)
try:
    fd=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY)
except OSError as e:
    record('NO_TERMINAL',errno=e.errno)
    sys.exit(0 if mode=='none' else 2)
record('OPEN',pgid=os.getpgrp(),sid=os.getsid(0),fg=os.tcgetpgrp(fd),stdin_tty=os.isatty(0),isatty=[os.isatty(i) for i in (0,1,2)],tstp=int(signal.getsignal(signal.SIGTSTP)))
assert all(os.isatty(i) for i in (0,1,2))
if mode == 'kernel':
    embedded=os.getsid(0)==os.getpid()
    until=time.monotonic()+3
    while not (root/'helpers').exists() and time.monotonic()<until:time.sleep(.005)
    helpers=[(label,int(pid)) for label,pid in (line.split() for line in (root/'helpers').read_text().splitlines())]
    assert len(helpers)==(2 if embedded else 1),helpers
    for label,pid in helpers:
        try:os.kill(pid,signal.SIGCONT);result=0;error=0
        except OSError as failure:result=-1;error=failure.errno
        record('HELPER_SIGNAL',target=label,target_pid=pid,result=result,errno=error)
        assert result==-1 and error==errno.EPERM,(label,result,error)
    launcher=int(os.environ['WARDEN_TEST_JVM_PID'])
    shell=int(os.environ['WARDEN_TEST_JVM_PARENT_PID'])
    for label,pid in [('launcher',launcher),('shell',shell)]:
        group=os.getpgid(pid)
        old=signal.pthread_sigmask(signal.SIG_BLOCK,[signal.SIGTTOU])
        try:
            try:os.tcsetpgrp(fd,group);result=0;error=0
            except OSError as failure:result=-1;error=failure.errno
            record('SET_FOREGROUND',target=label,group=group,result=result,errno=error)
            os.tcsetpgrp(fd,os.getpgrp())
        finally:signal.pthread_sigmask(signal.SIG_SETMASK,old)
    group=os.getpgid(launcher)
    child=os.fork()
    if not child:
        os.setpgid(0,group) if not embedded else None
        record('JOIN_LAUNCHER_GROUP',group=os.getpgrp(),target=group)
        if not embedded:os.kill(0,signal.SIGSTOP)
        record('SIGNAL_JOINED_GROUP')
        os._exit(0)
    if not embedded:
        waited,status=os.waitpid(child,os.WUNTRACED)
        assert waited==child and os.WIFSTOPPED(status)
        first=(root/'launcher-heartbeat').read_text()
        time.sleep(.2)
        second=(root/'launcher-heartbeat').read_text()
        record('JVM_PROGRESS_AFTER_GROUP_STOP',progress=first!=second)
        assert first!=second
        try:os.kill(child,signal.SIGCONT);record('PARENT_CONTINUE',result=0)
        except PermissionError:
            record('PARENT_CONTINUE',result=-1)
            pid_file=root/'trusted-continue.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(child));pid_next.replace(pid_file)
    os.waitpid(child,0)
if mode == 'wait-all':
    try:child,status=os.waitpid(-1,os.WNOHANG);record('WAIT_ALL',result='pending',child=child,status=status)
    except ChildProcessError:record('WAIT_ALL',result='ECHILD')
if mode == 'rejoin-kill':
    os.setpgid(0,os.getpgid(int(os.environ['WARDEN_TEST_JVM_PID'])))
    record('READY',joined=os.getpgrp())
    while True:time.sleep(.01)
def suspend(*args):
    before=termios.tcgetattr(fd)
    record('TSTP')
    os.kill(os.getpid(),signal.SIGSTOP)
    after=termios.tcgetattr(fd)
    before[3]&=~termios.PENDIN;after[3]&=~termios.PENDIN
    assert before==after,(before,after)
    record('RESUME_MODES')
signal.signal(signal.SIGTSTP,suspend)
signal.pthread_sigmask(signal.SIG_UNBLOCK,[signal.SIGTSTP])
if mode=='none': sys.exit(3)
if mode=='background':
    record('BACKGROUND')
    sys.exit(0)
if mode=='quit':
    signal.signal(signal.SIGQUIT,lambda *args:(record('QUIT'),sys.exit(131)))
if mode=='interrupt':
    signal.signal(signal.SIGINT,lambda *args:(record('INT'),sys.exit(130)))
signal.signal(signal.SIGWINCH,lambda *args:record('WINCH',size=list(os.get_terminal_size(fd))))
signal.signal(signal.SIGCONT,lambda *args:record('CONT',fg=os.tcgetpgrp(fd)))
if mode=='exit-while-closing':signal.signal(signal.SIGTERM,signal.SIG_IGN)
while True:
    try:
        if mode in ('interrupt','quit','suspend'):tty.setcbreak(fd)
        else:tty.setraw(fd)
        break
    except termios.error as failure:
        if failure.args[0]!=errno.EINTR:raise
record('READY',modes=termios.tcgetattr(fd)[:4])
os.write(fd,b'PAYLOAD_READY\n')
if mode=='fork-limit':
    os.kill(os.getpid(),signal.SIGSTOP)
    while True:time.sleep(.01)
if mode in ('anchor-ended','idle'):
    while True:time.sleep(.01)
if mode=='shell-steer':
    signal.signal(signal.SIGTTOU,signal.SIG_IGN)
    os.tcsetpgrp(fd,os.getpgid(int(os.environ['WARDEN_TEST_JVM_PARENT_PID'])))
    record('STEERED',fg=os.tcgetpgrp(fd))
    while True:time.sleep(.01)
if mode=='third-owner':
    while not (root/'take-foreground').exists():time.sleep(.005)
    child=os.fork()
    if not child:
        os.setpgid(0,0)
        signal.signal(signal.SIGTTOU,signal.SIG_IGN)
        os.tcsetpgrp(fd,os.getpid())
        pid_file=root/'descendant.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(os.getpid()));pid_next.replace(pid_file)
        record('THIRD_OWNER',fg=os.tcgetpgrp(fd))
        while True:time.sleep(.01)
    until=time.monotonic()+2
    while 'THIRD_OWNER' not in (root/'events').read_text() and time.monotonic()<until:time.sleep(.005)
    time.sleep(.2)
    os._exit(0)
if mode=='tostop-limit':
    modes=termios.tcgetattr(fd);modes[3]|=termios.TOSTOP
    termios.tcsetattr(fd,termios.TCSANOW,modes)
    record('TOSTOP_SET')
    while True:time.sleep(.01)
if mode=='output-limit':
    os.kill(os.getpid(),signal.SIGSTOP)
    while True:time.sleep(.01)
if mode=='orphan-hup':
    child=os.fork()
    if not child:
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        pid_file=root/'descendant.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(os.getpid()));pid_next.replace(pid_file)
        while True:time.sleep(.01)
    until=time.monotonic()+2
    while not (root/'descendant.pid').exists() and time.monotonic()<until:time.sleep(.005)
    os._exit(0)
if mode=='guard':
    listener=socket.socket()
    listener.bind(('0.0.0.0',int(os.environ['WARDEN_TEST_BIND_PORT'])))
    listener.listen()
    record('GUARD_BOUND')
    os.kill(os.getpid(),signal.SIGSTOP)
    record('GUARD_UNEXPECTED_CONTINUE')
    while True:time.sleep(.01)
if mode in ('close','escape'):
    terminal_device=None
    if mode=='escape':
        for name in os.listdir('/dev'):
            if not name.startswith('ttys'):continue
            candidate=None
            try:
                candidate=os.open('/dev/'+name,os.O_RDWR|os.O_NOCTTY|os.O_NONBLOCK)
                if os.tcgetpgrp(candidate)==os.getpgrp():
                    terminal_device=candidate
                    break
            except OSError:pass
            if candidate is not None:os.close(candidate)
        assert terminal_device is not None
    child=os.fork()
    if not child:
        if mode=='escape':os.setsid()
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        pid_file=root/'descendant.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(os.getpid()));pid_next.replace(pid_file)
        if mode=='escape':
            while not (root/'launcher-gone').exists():time.sleep(.005)
            os.write(terminal_device,b'ESCAPED_TERMINAL_OUTPUT\n')
            record('ESCAPED_WRITE',pgid=os.getpgrp(),sid=os.getsid(0))
        while True: time.sleep(.05)
    while True: time.sleep(.01)
if mode=='nested':
    child=os.fork()
    if not child:
        os.setpgid(0,0)
        signal.signal(signal.SIGTTOU,signal.SIG_IGN)
        os.tcsetpgrp(fd,os.getpid())
        signal.signal(signal.SIGTTOU,signal.SIG_DFL)
        tty.setraw(fd)
        pid_file=root/'descendant.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(os.getpid()));pid_next.replace(pid_file)
        record('NESTED_READY')
        while True:time.sleep(.01)
    while True:time.sleep(.01)
key=os.read(fd,1)
record('KEY',key=key.hex())
os.write(fd,b'PAYLOAD_KEY='+key+b'\n')
if mode in ('self-tstp','self-stop'):
    record('SELF_SUSPEND',kind=mode)
    os.kill(0,signal.SIGTSTP) if mode=='self-tstp' else os.kill(os.getpid(),signal.SIGSTOP)
    record('SELF_RESUMED')
    key=os.read(fd,1)
    record('RESUMED_KEY',key=key.hex())
if mode=='resize':
    until=time.monotonic()+2
    while time.monotonic()<until and 'WINCH' not in (root/'events').read_text():time.sleep(.01)
record('DONE')
