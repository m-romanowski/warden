import json,os,pathlib,pty,select,shlex,signal,subprocess,sys,termios,time
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2];command=sys.argv[3:]
ignores_hangup=mode=='hangup-ignored'
launcher=root/'lifetime-launch.sh';launcher.write_text(('trap "" HUP; ' if ignores_hangup else '')+'exec '+shlex.join(command)+'\n')
pid,master=pty.fork()
if not pid:
    if mode=='no-shell':os.execv(command[0],command)
    os.execve('/bin/bash',['/bin/bash','--noprofile','--norc','-i'],dict(os.environ,PS1='LIFETIME_PROMPT> ',PS2='MORE> ',HISTFILE='/dev/null'))
original=termios.tcgetattr(master);output=bytearray();launched=mode=='no-shell';stopped=False;triggered=False;status=None
start=time.monotonic();stop_at=None
try:
    while time.monotonic()-start<6:
        if master is not None:
            ready,_,_=select.select([master],[],[],.01)
            if ready:
                try:output.extend(os.read(master,65536))
                except OSError:pass
        else:time.sleep(.01)
        if not launched and b'LIFETIME_PROMPT> ' in output:
            os.write(master,(shlex.join(['/bin/bash',str(launcher)])+'\r').encode());launched=True
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if 'READY' in events and not stopped and mode not in ('hangup-running','hangup-ignored'):
            os.kill(int((root/'payload.pid').read_text()),signal.SIGSTOP);stopped=True;stop_at=time.monotonic()
        if mode=='no-shell' and stopped and time.monotonic()-stop_at>.8 and not triggered:
            beat=(root/'launcher-heartbeat').read_text();time.sleep(.1)
            assert (root/'launcher-heartbeat').read_text()!=beat,'No-shell stop froze JVM'
            payload_state=subprocess.check_output(['/bin/ps','-o','stat=','-p',(root/'payload.pid').read_text()],text=True).strip()
            assert 'T' in payload_state,payload_state
            (root/'close').touch();triggered=True
        if mode.startswith('hangup') and 'READY' in events and (mode in ('hangup-running','hangup-ignored') or (stopped and time.monotonic()-stop_at>.2)) and not triggered:
            os.close(master);master=None;triggered=True
        if mode=='shell-exit' and stopped and os.tcgetpgrp(master)==pid and not triggered:
            os.write(master,b'exit\rexit\r');triggered=True
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
    assert triggered and status is not None,(mode,triggered,status,output)
    until=time.monotonic()+1.5
    living={}
    while True:
        for name in ('jvm.pid','payload.pid','descendant.pid'):
            if (root/name).exists():
                state=subprocess.run(['/bin/ps','-o','stat=','-p',(root/name).read_text()],capture_output=True,text=True).stdout.strip()
                living[name]=bool(state and not state.startswith('Z'))
        if not any(living.values()) or time.monotonic()>until:break
        time.sleep(.01)
    failure=(root/'launch-failure').read_text() if (root/'launch-failure').exists() else ''
    assert not any(living.values()),(living,failure)
    if ignores_hangup:
        assert (root/'closed').exists() and not failure,failure
        notices=[line for line in ((root/'diagnostics').read_text() if (root/'diagnostics').exists() else '').splitlines()
                 if line.startswith('macOS session monitor: ')]
        assert any(line.startswith('macOS session monitor: Terminal hung up ')
                   and line.endswith(', before the launcher closed the session, so the session ended') for line in notices),notices
    if mode=='no-shell':
        after=termios.tcgetattr(master);original[3]&=~termios.PENDIN;after[3]&=~termios.PENDIN
        assert original==after,(original,after)
    print(json.dumps(dict(mode=mode,living=living,status=status,output=output.decode(errors='replace'))))
finally:
    for name in ('jvm.pid','payload.pid','descendant.pid'):
        if (root/name).exists():
            try:os.kill(int((root/name).read_text()),signal.SIGKILL)
            except ProcessLookupError:pass
    if status is None:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
    if master is not None:os.close(master)
