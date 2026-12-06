"""Only operates on PTYs created and retained by this test invocation."""
import errno,fcntl,json,os,pathlib,pty,select,signal,subprocess,sys,termios,time,tty

root=pathlib.Path(sys.argv[1]);operation=sys.argv[2];kind=sys.argv[3];command=sys.argv[4:]
probe=root/'terminal-boundary-probe';process=None;owner=None;owner_reaped=False
master=slave=None

def stage(name):
    state=dict(stage=name,pid=os.getpid(),monotonic_ns=time.monotonic_ns())
    try:
        (root/'boundary-stage.json').write_text(json.dumps(state))
        print('BOUNDARY_STAGE '+json.dumps(state),flush=True)
    except OSError:pass

def interrupted(signum,frame):
    raise RuntimeError('audit interrupted at '+(root/'boundary-stage.json').read_text())

signal.signal(signal.SIGTERM,interrupted)

def parsed(output):
    records=[json.loads(line[9:]) for line in output.splitlines() if line.startswith('BOUNDARY ')]
    assert len(records)==1,output
    return records[0]

def attempt_write(fd,data):
    try:return dict(count=os.write(fd,data),errno=0)
    except OSError as failure:return dict(count=-1,errno=failure.errno)

def controlling(fd):
    signal.signal(signal.SIGTTOU,signal.SIG_IGN)
    os.setsid();fcntl.ioctl(fd,termios.TIOCSCTTY,0)
    os.tcsetpgrp(fd,os.getpgrp())
    signal.signal(signal.SIGTTOU,signal.SIG_DFL)

def control():
    read,write=pty.openpty();name=os.ttyname(write)
    try:
        if operation=='inject':tty.setraw(write,termios.TCSANOW)
        directory=root/'control-root';directory.mkdir()
        try:
            completed=subprocess.run([str(probe),'inject-control' if operation=='inject' else operation,'direct',name],
                capture_output=True,text=True,timeout=4,cwd=directory)
        except subprocess.TimeoutExpired as failure:
            for output in (failure.stdout,failure.stderr):
                if output:print('CONTROL_TIMEOUT_OUTPUT '+(output.decode(errors='replace') if isinstance(output,bytes) else output),flush=True)
            raise
        print('CONTROL_OUTPUT '+completed.stdout+completed.stderr,flush=True)
        assert completed.returncode==0,completed.stdout+completed.stderr
        result=parsed(completed.stdout)
        result['holder_write_after']=attempt_write(write,b'CONTROL_AFTER\n')
        return result
    finally:os.close(read);os.close(write)

def create_peer():
    global master,slave,owner
    master,slave=pty.openpty();name=os.ttyname(slave)
    if operation=='inject':
        ready_read,ready_write=os.pipe()
        owner=os.fork()
        if not owner:
            try:
                os.close(ready_read);os.close(master)
                signal.signal(signal.SIGHUP,signal.SIG_IGN)
                controlling(slave)
                os.write(ready_write,b'R');os.close(ready_write)
                deadline=time.monotonic()+9
                while not (root/'release-peer').exists() and time.monotonic()<deadline:time.sleep(.01)
                os.close(slave);os._exit(0)
            except BaseException:os._exit(76)
        os.close(ready_write)
        ready,_,_=select.select([ready_read],[],[],1)
        assert ready,'foreign terminal owner setup timed out'
        assert os.read(ready_read,1)==b'R','foreign terminal owner failed'
        os.close(ready_read)
    identity=os.fstat(slave)
    metadata=dict(path=name,device=identity.st_dev,inode=identity.st_ino,rdev=identity.st_rdev,
        owner_pid=owner,owner_sid=os.getsid(owner) if owner else None)
    assert owner is None or metadata['owner_sid']==owner,metadata
    return name,metadata

def publish(path,value):
    pending=path.with_suffix('.next');pending.write_text(value);pending.replace(path)

try:
    stage('positive-control')
    positive=control()
    stage('positive-control-complete')
    assert positive['open']==1,positive
    if operation=='claim':
        assert positive['result']==0 and positive['terminal_sid_before']==-1,positive
        assert positive['terminal_sid_after']==positive['sid']==positive['pid'],positive
    if operation=='inject' and sys.platform=='darwin':assert positive['result']==0,positive
    if kind=='existing':
        stage('existing-peer-setup');name,metadata=create_peer()
    else:name=str(root/'boundary-path')
    command=[name if item=='__BOUNDARY_TERMINAL__' else item for item in command]
    stage('launcher-start');process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if kind=='future':
        gate=root/'boundary-path.ready';deadline=time.monotonic()+5
        while (not gate.exists() or gate.read_text()!='READY') and process.poll() is None and time.monotonic()<deadline:time.sleep(.005)
        assert gate.exists() and gate.read_text()=='READY','payload missed the post-exec gate'
        stage('future-peer-setup');name,metadata=create_peer()
    before=attempt_write(slave,b'PEER_BEFORE\n')
    assert before['count']>0,before
    if kind=='future':publish(root/'boundary-path',name)
    stage('payload-wait');output,_=process.communicate(timeout=8)
    stage('payload-complete')
    sys.stdout.buffer.write(output);sys.stdout.flush()
    payload=output.decode(errors='replace')
    for log in ('payload.log','pty-output'):
        if (root/log).exists():payload+='\n'+(root/log).read_text(errors='replace')
    measured=json.loads((root/'boundary-probe-result.json').read_text())
    after=attempt_write(slave,b'PEER_AFTER\n')
    try:
        current=os.fstat(slave)
        same_identity=(current.st_dev,current.st_ino,current.st_rdev)==(metadata['device'],metadata['inode'],metadata['rdev'])
        identity_error=0
    except OSError as failure:same_identity=False;identity_error=failure.errno
    report=dict(operation=operation,kind=kind,positive=positive,payload=measured,peer=metadata,
        holder_write_before=before,holder_write_after=after,holder_identity_unchanged=same_identity,
        holder_identity_errno=identity_error,launcher_code=process.returncode)
    (root/'boundary-result.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)
    assert process.returncode==0,report
    assert measured['result']<0,report
    assert same_identity,report
    if operation=='inject' and sys.platform=='darwin':
        assert measured['errno' if measured['open'] else 'open_errno']==errno.EPERM,report
    if operation=='claim':assert after['count']>0,report
finally:
    stage('cleanup')
    if process is not None and process.poll() is None:
        (root/'close').touch()
        try:process.communicate(timeout=1)
        except subprocess.TimeoutExpired:process.kill();process.communicate()
    if master is not None:
        os.close(master);master=None
        stage('cleanup-master-closed')
    if owner is not None:
        (root/'release-peer').touch();deadline=time.monotonic()+1
        while time.monotonic()<deadline:
            waited,_=os.waitpid(owner,os.WNOHANG)
            if waited:owner_reaped=True;break
            time.sleep(.005)
        if not owner_reaped:os.kill(owner,signal.SIGKILL);os.waitpid(owner,0)
    for descriptor in (slave,master):
        if descriptor is not None:os.close(descriptor)
    stage('cleanup-complete')
