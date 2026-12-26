import fcntl,http.client,json,os,pathlib,pty,select,shlex,signal,socket,sys,termios,time
class UnixSocketConnection(http.client.HTTPConnection):
    def __init__(self,path):
        super().__init__('localhost',timeout=1);self.socket_path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(1);self.sock.connect(self.socket_path)
def proxy_connection():
    if (root/'proxy-socket').exists():return UnixSocketConnection((root/'proxy-socket').read_text())
    return http.client.HTTPConnection('127.0.0.1',int((root/'proxy-port').read_text()),timeout=1)
root=pathlib.Path(sys.argv[1]);action=sys.argv[2];role=sys.argv[3];command=sys.argv[4:]
def publish(name,value):
    target=root/name;pending=root/(name+'.next');pending.write_text(value);pending.replace(target)
ready_read,ready_write=os.pipe();go_read,go_write=os.pipe()
pid,master=pty.fork()
if not pid:
    os.close(ready_read);os.close(go_write)
    os.write(ready_write,b'R');os.close(ready_write)
    assert os.read(go_read,1)==b'G';os.close(go_read)
    environment=os.environ.copy();environment.update(PS1='WARDEN_INNER_PROMPT> ',HISTFILE='/dev/null',TERM='xterm')
    os.execve(command[0],command,environment)
os.close(ready_write);os.close(go_read)
assert os.read(ready_read,1)==b'R';os.close(ready_read)
publish('pty.pid',str(pid));before=termios.tcgetattr(master)
if role=='embedded':
    until=time.monotonic()+3
    while not (root/'backend-observed').exists() and time.monotonic()<until:time.sleep(.002)
    assert (root/'backend-observed').exists(),'PTY identity not retained'
os.write(go_write,b'G');os.close(go_write)
output=bytearray();status=None;after=None;finish_sent=False;sent=False;requested=False;continued=False;started=False;stop_at=None;heartbeat=None;other=None;heartbeat_samples=[]
report=dict(action=action,role=role,driver_cont_signals=0)
try:
    until=time.monotonic()+10
    while time.monotonic()<until:
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
        ready,_,_=select.select([master],[],[],.01)
        if ready:
            try:output.extend(os.read(master,65536))
            except OSError:pass
        assert len(output)<256*1024,'PTY output cap'
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if action=='shell' and not started and b'WARDEN_INNER_PROMPT> ' in output and (role=='control' or (root/'public-ready').exists()):
            args=(root/'shell-command').read_bytes().decode().split('\0')
            os.write(master,(shlex.join(args)+'\r').encode());started=True
        if '"event": "READY"' in events and 'CHILD_READY' in events and not sent and (role=='control' or (root/'public-ready').exists()):
            if role=='embedded' and not ((root/'other-heartbeat').exists() and (root/'identities-retained').exists()):continue
            os.write(master,b'\x1a');sent=True;output.clear()
        if action=='shell' and sent and not requested and b'WARDEN_INNER_PROMPT> ' in output:
            os.write(master,b'fg; warden_status=$?; printf "\\nWARDEN_INNER_DONE=%s\\n" "$warden_status"; read -r warden_finish; exit "$warden_status"\r');requested=True;report['continue_source']='inner shell fg'
        if role=='embedded' and action!='shell' and sent and 'SELF_SUSPEND' in events and (root/'terminal-state').exists() and (root/'terminal-state').read_text()=='STOPPED':
            if stop_at is None:
                stop_at=time.monotonic();heartbeat=(root/'heartbeat').read_text();other=(root/'other-heartbeat').read_text();heartbeat_samples.append(heartbeat)
            elif not requested:
                current=(root/'heartbeat').read_text()
                if current!=heartbeat_samples[-1]:heartbeat_samples.append(current)
                if time.monotonic()-stop_at<=.2:continue
                assert len(heartbeat_samples)>=3,'JVM did not keep producing heartbeats while stopped'
                assert (root/'heartbeat').read_text()!=heartbeat,'JVM heartbeat froze'
                assert (root/'other-heartbeat').read_text()!=other,'Other public session froze'
                connection=proxy_connection()
                connection.request('GET','http://warden-control.invalid/health')
                response=connection.getresponse();response.read();connection.close()
                assert response.status==403,('Proxy response while stopped',response.status)
                report.update(jvm_progress=True,heartbeat_samples=len(heartbeat_samples),other_session_progress=True,proxy_status=response.status)
                (root/('close' if action=='close' else 'resume')).touch();requested=True
                report['continue_source']='public EmbeddedTerminalControl.resume' if action=='resume' else 'public close'
        if requested and action!='close' and 'RESUME_MODES' in events and not continued:
            if len({json.loads(line)['pid'] for line in events.splitlines() if json.loads(line)['event']=='CONT'})<2:continue
            if action!='shell' and not (root/'resume-issued').exists():continue
            os.write(master,b'q');continued=True
        if action=='shell' and not finish_sent and b'WARDEN_INNER_DONE=0' in output:
            after=termios.tcgetattr(master)
            report['mode_observation']='inner shell after fg before exit'
            os.write(master,b'finish\r');finish_sent=True
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
    if requested and action=='resume':assert (root/'resume-issued').exists(),'No public resume call before backend deadline'
    assert status is not None,'Embedded control backend timed out'
    events=(root/'events').read_text()
    if after is None:after=termios.tcgetattr(master)
    before[3]&=~termios.PENDIN;after[3]&=~termios.PENDIN
    report.update(before=before,after=after,status=status,events=events,requested=requested)
    assert requested,'No stop was handled'
    assert before==after,('Terminal modes not restored',before,after)
    if action!='close':assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,('PTY root status',status)
    else:assert '"event": "TERM"' in events and 'CHILD_TERM' in events,'Stopped payload group never handled TERM after public close'
    if action!='close':assert continued and 'RESUMED_KEY' in events,'Payload never consumed the resumed key'
    report['passed']=True
except BaseException as failure:
    report['failure']=repr(failure)+' '+str(getattr(failure,'filename','') or '')
    raise
finally:
    report['events']=(root/'events').read_text() if (root/'events').exists() else ''
    report['output']=output.decode(errors='replace')
    print(json.dumps(report,default=lambda value:value.hex()),flush=True)
    if status is None:
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code
        else:
            try:os.killpg(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            except PermissionError:
                waited,code=os.waitpid(pid,os.WNOHANG)
                if not waited:raise
                status=code
            if status is None:os.waitpid(pid,0)
    publish('backend-output',output.decode(errors='replace'))
    publish('backend-result.json',json.dumps(report,default=lambda value:value.hex()))
    os.close(master)
