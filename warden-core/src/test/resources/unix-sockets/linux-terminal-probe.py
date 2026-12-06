import errno,json,os,pathlib,signal,sys,termios,time,tty
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2]
for sig in (signal.SIGTTIN,signal.SIGTTOU):assert signal.getsignal(sig)==signal.SIG_DFL,('bootstrap changed job-control disposition',sig,signal.getsignal(sig))
def record(event,**fields):
    with (root/'events').open('a') as out:out.write(json.dumps(dict(event=event,**fields))+'\n')
record('START',isatty=[os.isatty(fd) for fd in (0,1,2)],pid=os.getpid(),pgid=os.getpgrp(),sid=os.getsid(0))
if mode=='headless':
    assert not any(os.isatty(fd) for fd in (0,1,2))
    try:os.open('/dev/tty',os.O_RDWR)
    except OSError as failure:
        assert failure.errno in (errno.ENXIO,errno.ENOTTY),failure
        record('NO_TTY',errno=failure.errno)
    else:raise AssertionError('NONE retained a controlling terminal')
    launcher=os.environ['WARDEN_TEST_LAUNCH_TTY']
    try:os.open(launcher,os.O_RDWR|os.O_NOCTTY)
    except OSError as failure:
        assert failure.errno in (errno.ENOENT,errno.EACCES,errno.EPERM,errno.ENXIO),failure
        record('LAUNCH_TTY_REFUSED',errno=failure.errno,path=launcher)
    else:raise AssertionError('NONE reached the launch terminal by name')
    record('READY');os.kill(os.getpid(),signal.SIGSTOP)
    while True:time.sleep(.01)
fd=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY)
assert all(os.isatty(fd) for fd in (0,1,2))
def exit_on(event,code):
    def handler(*args):record(event);sys.exit(code)
    return handler
signal.signal(signal.SIGINT,exit_on('INT',130));signal.signal(signal.SIGQUIT,exit_on('QUIT',131))
signal.signal(signal.SIGWINCH,lambda *args:record('WINCH',size=list(os.get_terminal_size(fd))))
def suspend(*args):record('TSTP');os.kill(os.getpid(),signal.SIGSTOP)
signal.signal(signal.SIGTSTP,suspend)
signal.signal(signal.SIGCONT,lambda *args:record('CONT'))
if mode in ('interrupt','quit','suspend'):tty.setcbreak(fd)
else:tty.setraw(fd)
record('READY');os.write(fd,b'PAYLOAD_READY\n')
if mode=='close':
    child=os.fork()
    if not child:
        signal.signal(signal.SIGTERM,signal.SIG_IGN);record('CHILD')
        while True:time.sleep(.01)
    while True:time.sleep(.01)
key=os.read(fd,1);record('KEY',key=key.hex());os.write(fd,b'PAYLOAD_KEY='+key+b'\n')
if mode=='resize':
    end=time.monotonic()+2
    while 'WINCH' not in (root/'events').read_text() and time.monotonic()<end:time.sleep(.01)
record('DONE')
