import fcntl,json,os,pathlib,pty,select,signal,struct,sys,termios,time
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2];role=sys.argv[3];command=sys.argv[4:]
ready_read,ready_write=os.pipe();gate_read,gate_write=os.pipe()
pid,master=pty.fork()
if not pid:
    os.close(ready_read);os.close(gate_write)
    os.write(ready_write,b'R');os.close(ready_write)
    assert os.read(gate_read,1)==b'G';os.close(gate_read)
    os.environ['WARDEN_TEST_LAUNCH_TTY']=os.ttyname(0)
    os.execv(command[0],command)
os.close(ready_write);os.close(gate_read)
assert os.read(ready_read,1)==b'R';os.close(ready_read)
def publish(name,value):
    target=root/name;pending=root/(name+'.next');pending.write_text(value);pending.replace(target)
publish('pty.pid',str(pid))
assert os.getpgid(pid)==os.getsid(pid)==pid
publish('pty-root.json',json.dumps(dict(pid=pid,pgid=os.getpgid(pid),sid=os.getsid(pid))))
original=termios.tcgetattr(master)
if role=='embedded':
    end=time.monotonic()+3
    while not (root/'backend-observed').exists() and time.monotonic()<end:time.sleep(.002)
    assert (root/'backend-observed').exists(),'Backend did not retain its process identity'
os.write(gate_write,b'G');os.close(gate_write)
handles={pid:os.pidfd_open(pid)};output=bytearray();sent=False;resumed=False;resized=False;beat=None;beat_at=None;status=None
start=time.monotonic()
def collect():
    rows={}
    for entry in pathlib.Path('/proc').glob('[0-9]*'):
        try:
            fields=(entry/'stat').read_text().rsplit(')',1)[1].split();rows[int(entry.name)]=int(fields[1])
        except (FileNotFoundError,ProcessLookupError,PermissionError):pass
    changed=True
    while changed:
        changed=False
        for child,parent in rows.items():
            if parent in handles and child not in handles:
                try:handles[child]=os.pidfd_open(child);changed=True
                except ProcessLookupError:pass
try:
    while time.monotonic()-start<9:
        collect()
        readable,_,_=select.select([master],[],[],.01)
        if readable:
            try:output.extend(os.read(master,65536))
            except OSError:pass
        assert len(output)<128*1024,'PTY output cap'
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if role=='launcher' and 'READY' in events and not sent:
            if beat_at is None:beat=(root/'heartbeat').read_text();beat_at=time.monotonic()
            elif time.monotonic()-beat_at>.2:
                assert (root/'heartbeat').read_text()!=beat,'NONE payload stopped its JVM'
                publish('headless-jvm-progress','true');(root/'close').touch();sent=True
        if role=='embedded' and 'READY' in events and not sent and (mode!='suspend' or (root/'public-ready').exists()):
            if mode=='close':
                if 'CHILD' not in events:continue
                (root/'close').touch()
            else:os.write(master,{'interrupt':b'\x03','quit':b'\x1c','suspend':b'\x1a'}.get(mode,b'q'))
            sent=True
        if role=='embedded' and mode in ('vim','less') and not sent and time.monotonic()-start>.5:
            if b'document' in output or (mode=='less' and b'terminal row' in output):
                os.write(master,b'\x1b:q!\r' if mode=='vim' else b'q');sent=True
        if mode=='suspend' and 'TSTP' in events and not resumed:
            if beat_at is None:beat=(root/'heartbeat').read_text();beat_at=time.monotonic()
            elif time.monotonic()-beat_at>.2:
                assert (root/'heartbeat').read_text()!=beat,'PTY stop reached the embedder JVM'
                assert (root/'terminal-state').read_text()=='STOPPED','Public terminal state missed the stop'
                publish('embedded-jvm-progress','true');(root/'resume').touch();resumed=True
        if mode=='suspend' and resumed and 'CONT' in events and not (root/'resume-key').exists():
            os.write(master,b'q\n');(root/'resume-key').touch()
        if mode=='resize' and 'KEY' in events and not resized:
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',43,117,0,0));resized=True
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
    assert status is not None,'PTY process timed out'
    after=termios.tcgetattr(master)
    original[3]&=~termios.PENDIN;after[3]&=~termios.PENDIN
    publish('modes-equal',str(original==after))
    publish('terminal-modes.json',json.dumps(dict(before=original[:4],after=after[:4])))
    publish('pty-output',output.decode(errors='replace'))
    publish('retained-pids',','.join(str(pid) for pid in handles))
finally:
    if status is None:
        for handle in handles.values():
            try:signal.pidfd_send_signal(handle,signal.SIGKILL)
            except ProcessLookupError:pass
        os.waitpid(pid,0)
    for handle in handles.values():os.close(handle)
    os.close(master)
sys.exit(os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 128+os.WTERMSIG(status))
