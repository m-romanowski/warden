"""Owns both sides of a decoy PTY; never opens a user's terminal."""
import fcntl,json,os,pathlib,pty,select,signal,subprocess,sys,termios,threading,time
root=pathlib.Path(sys.argv[1]);kind=sys.argv[2];command=sys.argv[3:]
master=slave=reader=process=None;status=None
stop=threading.Event();captured=bytearray();thread=None
path_file=root/'late-terminal-path'
def create_peer():
    global master,slave,reader
    master,slave=pty.openpty();name=os.ttyname(slave)
    ready_read,ready_write=os.pipe()
    reader=os.fork()
    if not reader:
        os.close(ready_read);os.close(master)
        os.setsid();fcntl.ioctl(slave,termios.TIOCSCTTY,0)
        os.write(ready_write,b'R');os.close(ready_write)
        deadline=time.monotonic()+8;data=bytearray()
        while not (root/'release-other-reader').exists() and time.monotonic()<deadline:time.sleep(.01)
        while time.monotonic()<deadline:
            ready,_,_=select.select([slave],[],[],.1)
            if ready:
                try:data.extend(os.read(slave,4096))
                except OSError:break
            elif (root/'reader-finish').exists():break
        (root/'other-reader-output').write_bytes(data)
        os.close(slave);os._exit(0)
    os.close(ready_write);assert os.read(ready_read,1)==b'R';os.close(ready_read)
    initial=b'FAKE-OTHER-TERMINAL\n'
    assert os.write(master,initial)==len(initial),'control input was not queued'
    (root/'other-terminal.json').write_text(json.dumps(dict(path=name,owner_reader=reader,mode=oct(os.fstat(slave).st_mode&0o777),kind=kind)))
    return name

def feed():
    while not stop.wait(.05):
        try:
            os.write(master,b'FAKE-OTHER-TERMINAL\n')
            while select.select([master],[],[],0)[0]:captured.extend(os.read(master,4096))
        except OSError:return
try:
    if kind=='existing':name=create_peer()
    else:name=str(path_file)
    command=[name if item=='__OTHER_TERMINAL__' else item for item in command]
    process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if kind=='future':
        deadline=time.monotonic()+5
        gate=pathlib.Path(str(path_file)+'.ready')
        while (not gate.exists() or gate.read_text()!='READY') and process.poll() is None and time.monotonic()<deadline:time.sleep(.01)
        if not gate.exists() or gate.read_text()!='READY':
            if process.poll() is not None:sys.stdout.buffer.write(process.communicate()[0])
            raise AssertionError('payload did not reach the post-exec gate')
        name=create_peer()
        next_path=path_file.with_suffix('.next')
        next_path.write_text(name);os.replace(next_path,path_file)
    thread=threading.Thread(target=feed,daemon=True);thread.start()
    output,_=process.communicate(timeout=8)
    sys.stdout.buffer.write(output)
    stop.set();thread.join(1)
    while select.select([master],[],[],0)[0]:captured.extend(os.read(master,4096))
    (root/'other-terminal-output').write_bytes(captured)
    (root/'release-other-reader').touch();(root/'reader-finish').touch()
    deadline=time.monotonic()+1
    while time.monotonic()<deadline:
        waited,code=os.waitpid(reader,os.WNOHANG)
        if waited:status=code;break
        time.sleep(.01)
    sys.exit(process.returncode)
finally:
    stop.set()
    if thread is not None:thread.join(1)
    if process is not None and process.poll() is None:
        process.kill();process.wait()
    if reader is not None and status is None:
        os.kill(reader,signal.SIGKILL);os.waitpid(reader,0)
    for descriptor in (slave,master):
        if descriptor is not None:os.close(descriptor)
