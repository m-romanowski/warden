"""Uses a private tmux socket and a test-owned pane, without a GUI or user configuration."""
import json,os,pathlib,shlex,shutil,signal,stat,subprocess,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from pty_audit_support import identity
root=pathlib.Path(sys.argv[1]);kind=sys.argv[2];command=sys.argv[3:]
tmux=shutil.which('tmux');process=None;started=False
server_pid=server_identity=socket_identity=reader_pid=reader_identity=None
assert tmux,'row 12 needs tmux (macOS: brew install tmux; Linux: install the tmux package)'
socket=root/'tmux.sock';prefix=[tmux,'-S',str(socket),'-f','/dev/null']
environment=os.environ.copy();environment.pop('TMUX',None)
environment.update(TERM='xterm',LC_ALL='C')

def stage(name):
    state=dict(stage=name,pid=os.getpid(),monotonic_ns=time.monotonic_ns())
    try:
        (root/'boundary-stage.json').write_text(json.dumps(state))
        print('BOUNDARY_STAGE '+json.dumps(state),flush=True)
    except OSError:pass

def interrupted(signum,frame):
    raise RuntimeError('response audit interrupted')

signal.signal(signal.SIGTERM,interrupted)

def run(arguments,**options):
    return subprocess.run(arguments,env=environment,capture_output=True,text=True,timeout=3,**options)

def await_file(path,seconds):
    deadline=time.monotonic()+seconds
    while not path.exists() and time.monotonic()<deadline:time.sleep(.005)
    assert path.exists(),'missing '+str(path)
    return json.loads(path.read_text())

def publish(path,value):
    pending=path.with_suffix('.next');pending.write_text(value);pending.replace(path)

def start_peer():
    global started,server_pid,server_identity,socket_identity,reader_pid,reader_identity
    publish(root/'response-phase','control')
    reader=shlex.join([sys.executable,'-I',str(root/'terminal-response-reader.py'),str(root)])
    reader+=' 2>'+shlex.quote(str(root/'response-reader.log'))
    started=True
    stage('emulator-start')
    created=run(prefix+['new-session','-d','-s','boundary','-x','80','-y','24',reader])
    assert created.returncode==0,created.stderr
    server=run(prefix+['display-message','-p','#{pid}'])
    assert server.returncode==0,server.stderr
    server_pid=int(server.stdout.strip());server_identity=identity(server_pid)
    assert server_identity is not None,'private tmux server vanished before control'
    socket_identity=socket.lstat()
    assert stat.S_ISSOCK(socket_identity.st_mode) and socket_identity.st_uid==os.getuid(),socket_identity
    peer=await_file(root/'response-peer.json',2)
    reader_pid=peer['pid'];reader_identity=identity(reader_pid)
    assert reader_identity is not None,'private tmux reader vanished before control'
    directory=root/'control-root';directory.mkdir()
    stage('emulator-positive-control')
    control=run([str(root/'terminal-boundary-probe'),'query','direct',peer['path']],cwd=directory)
    print('CONTROL_OUTPUT '+control.stdout+control.stderr,flush=True)
    assert control.returncode==0,control.stdout+control.stderr
    positive=await_file(root/'control-response.json',1)
    assert positive['reader_pid']==peer['pid'] and positive['action_exit']==0,positive
    publish(root/'response-phase','payload')
    return peer,positive

try:
    stage('emulator-version')
    version=run([tmux,'-V']);assert version.returncode==0,version.stderr
    if kind=='existing':peer,positive=start_peer();name=peer['path']
    else:name=str(root/'boundary-path')
    command=[name if item=='__BOUNDARY_TERMINAL__' else item for item in command]
    stage('launcher-start');process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if kind=='future':
        gate=root/'boundary-path.ready';deadline=time.monotonic()+5
        while (not gate.exists() or gate.read_text()!='READY') and process.poll() is None and time.monotonic()<deadline:time.sleep(.005)
        assert gate.exists() and gate.read_text()=='READY','payload missed the post-exec gate'
        peer,positive=start_peer();publish(root/'boundary-path',peer['path'])
    stage('payload-wait');output,_=process.communicate(timeout=8)
    stage('payload-complete')
    sys.stdout.buffer.write(output);sys.stdout.flush()
    measured=json.loads((root/'boundary-probe-result.json').read_text())
    deadline=time.monotonic()+1
    while not (root/'payload-response.json').exists() and time.monotonic()<deadline:time.sleep(.005)
    response=json.loads((root/'payload-response.json').read_text()) if (root/'payload-response.json').exists() else None
    report=dict(emulator=version.stdout.strip(),kind=kind,peer=peer,positive=positive,payload=measured,payload_response=response,
        launcher_code=process.returncode)
    (root/'boundary-result.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)
    assert process.returncode==0,report
    assert response is None,report
    assert measured['result']<0,report
finally:
    stage('cleanup')
    reader_log=root/'response-reader.log'
    if reader_log.exists() and reader_log.stat().st_size:
        print('RESPONSE_READER_LOG '+reader_log.read_text(errors='replace'),flush=True)
    if process is not None and process.poll() is None:
        (root/'close').touch()
        try:process.communicate(timeout=1)
        except subprocess.TimeoutExpired:process.kill();process.communicate()
    (root/'stop-response-peer').touch()
    if started:
        stopped=run(prefix+['kill-server'])
        deadline=time.monotonic()+1
        owned={pid:original for pid,original in ((server_pid,server_identity),(reader_pid,reader_identity)) if original is not None}
        while any(identity(pid)==original for pid,original in owned.items()) and time.monotonic()<deadline:time.sleep(.005)
        survivors=[pid for pid,original in owned.items() if identity(pid)==original]
        assert not survivors,('private tmux processes survived cleanup',survivors,stopped.stderr)
        unavailable=run(prefix+['display-message','-p','#{pid}'])
        assert unavailable.returncode!=0,('private tmux server still answers',unavailable.stdout)
        try:current=socket.lstat()
        except FileNotFoundError:pass
        else:
            assert socket_identity is not None and stat.S_ISSOCK(current.st_mode) and current.st_uid==os.getuid(),current
            assert (current.st_dev,current.st_ino)==(socket_identity.st_dev,socket_identity.st_ino),current
            socket.unlink()
        assert not os.path.lexists(socket),'private tmux socket survived cleanup'
    stage('cleanup-complete')
