import json,os,pathlib,signal,sys,termios,time,tty
root=pathlib.Path(sys.argv[1]);kind=sys.argv[2]
def record(event,**fields):
    with (root/'events').open('a') as out:out.write(json.dumps(dict(event=event,pid=os.getpid(),**fields))+'\n')
if kind=='side':
    while True:
        next_file=root/'other-heartbeat.next';next_file.write_text(str(time.monotonic_ns()));next_file.replace(root/'other-heartbeat')
        time.sleep(.01)
fd=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY)
assert all(os.isatty(i) for i in (0,1,2))
original=termios.tcgetattr(fd)
def modes():
    value=termios.tcgetattr(fd);value[3]&=~termios.PENDIN;return value
original[3]&=~termios.PENDIN
child_reaped=False
def terminate(*args):
    global child_reaped
    termios.tcsetattr(fd,termios.TCSANOW,original);record('TERM')
    os.waitpid(child,0);child_reaped=True;sys.exit(0)
saved_modes=None
def continued(*args):
    if saved_modes is not None:termios.tcsetattr(fd,termios.TCSANOW,saved_modes)
    record('CONT')
def suspended(*args):os.kill(os.getpid(),signal.SIGSTOP)
signal.signal(signal.SIGTERM,terminate);signal.signal(signal.SIGCONT,continued);signal.signal(signal.SIGTSTP,suspended)
signal.pthread_sigmask(signal.SIG_UNBLOCK,[signal.SIGTSTP])
read_end,write_end=os.pipe();child=os.fork()
if not child:
    os.close(write_end);signal.signal(signal.SIGTERM,lambda *args:(record('CHILD_TERM'),sys.exit(0)));record('CHILD_READY')
    os.read(read_end,1);os.close(read_end);os._exit(0)
os.close(read_end)
(root/'child.pid').write_text(str(child))
try:
    tty.setraw(fd);record('READY')
    assert os.read(fd,1)==b'\x1a'
    before=modes();saved_modes=before;record('SELF_SUSPEND',kind=kind)
    if kind=='self-tstp':os.kill(0,signal.SIGTSTP)
    else:os.kill(os.getpid(),signal.SIGSTOP)
    assert modes()==before,('Resume changed payload terminal modes',before,modes())
    record('RESUME_MODES')
    assert os.read(fd,1)==b'q';record('RESUMED_KEY')
finally:
    termios.tcsetattr(fd,termios.TCSANOW,original)
    os.close(write_end)
    if not child_reaped:os.waitpid(child,0)
    os.close(fd)
