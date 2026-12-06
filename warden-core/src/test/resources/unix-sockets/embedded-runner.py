import fcntl,json,os,pathlib,pty,select,signal,struct,sys,termios,time
root=pathlib.Path(sys.argv[1]);pipe_input=sys.argv[2].endswith("-pipe");mode=sys.argv[2].removesuffix("-pipe");command=sys.argv[3:]
ready_read,ready_write=os.pipe();release_read,release_write=os.pipe()
pid,master=pty.fork()
if not pid:
    os.close(ready_read);os.close(release_write)
    initial=termios.tcgetattr(0);initial[3]&=~termios.ECHO
    termios.tcsetattr(0,termios.TCSANOW,initial)
    os.write(ready_write,b'R');os.close(ready_write)
    assert os.read(release_read,1)==b'G';os.close(release_read)
    if pipe_input:
        retained=os.dup(0)
        os.set_inheritable(retained,True)
        null=os.open('/dev/null',os.O_RDWR)
        for fd in (0,1,2):os.dup2(null,fd)
        if null>2:os.close(null)
    os.execv(command[0],command)
os.close(ready_write);os.close(release_read)
assert os.read(ready_read,1)==b'R';os.close(ready_read)
pid_file=root/'embedded.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(pid));pid_next.replace(pid_file)
before=termios.tcgetattr(master)
(root/'embedded-before').write_text(json.dumps(before,default=lambda value:value.hex()))
os.write(release_write,b'G');os.close(release_write)
observer=os.fork()
if not observer:
    pid_file=root/'observer.pid';pid_next=pid_file.with_suffix('.next');pid_next.write_text(str(os.getpid()));pid_next.replace(pid_file)
    end=time.monotonic()+10
    while not (root/'closed').exists() and time.monotonic()<end:time.sleep(.01)
    after=termios.tcgetattr(master)
    (root/'embedded-after').write_text(json.dumps(after,default=lambda value:value.hex()))
    os.close(master)
    os._exit(0)
start=time.monotonic();sent=False;continued=False;resized=False;status=None;anchor_killed=False;force_requested=False
try:
    while time.monotonic()-start<8:
        ready,_,_=select.select([master],[],[],.01)
        if ready:
            try:
                data=os.read(master,65536)
                if data:os.write(1,data)
            except OSError:pass
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if mode=='helper-hup' and not anchor_killed and (root/'helpers').exists():
            anchors=[int(line.split()[1]) for line in (root/'helpers').read_text().splitlines() if line.startswith('anchor ')]
            assert len(anchors)==1,anchors
            os.kill(anchors[0],signal.SIGHUP);time.sleep(.15)
            import subprocess
            state=subprocess.check_output(['/bin/ps','-o','stat=','-p',str(anchors[0])],text=True).strip()
            assert state and 'Z' not in state,state
            (root/'helper-hup-ignored').touch();(root/'close').touch();anchor_killed=True
        if mode=='anchor-ended':
            if not anchor_killed and (root/'helpers').exists():
                anchors=[int(line.split()[1]) for line in (root/'helpers').read_text().splitlines() if line.startswith('anchor ')]
                assert len(anchors)==1,anchors
                os.kill(anchors[0],signal.SIGKILL);anchor_killed=True
            if (root/'anchor-ended').exists() and not force_requested:
                (root/'force').touch();force_requested=True
        if mode=='vim' and time.monotonic()-start>.6 and not sent:
            os.write(master,b'\x1b:q!\r');sent=True
        if mode=='less' and time.monotonic()-start>.6 and not sent:
            os.write(master,b'q');sent=True
        if 'READY' in events and not sent:
            if mode in ('anchor-ended','helper-hup'):pass
            elif mode=='interrupt':os.write(master,b'\x03')
            elif mode=='quit':os.write(master,b'\x1c')
            elif mode=='close':
                if not (root/'descendant.pid').exists():continue
                (root/'close').touch()
            else:os.write(master,b'q')
            sent=True
        if mode in ('self-tstp','self-stop') and 'CONT' in events and not continued:
            os.write(master,b'q');continued=True
        if mode=='resize' and 'KEY' in events and not resized:
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',43,117,0,0));resized=True
        if (root/'payload.pid').exists():
            waited,code=os.waitpid(pid,os.WNOHANG)
            if waited:status=code;break
    if status is None:
        os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
        raise RuntimeError('Embedded PTY payload timed out')
finally:os.close(master)
sys.exit(os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 128+os.WTERMSIG(status))
