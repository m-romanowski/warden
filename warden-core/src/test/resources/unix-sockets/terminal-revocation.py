import json,os,pathlib,pty,select,shlex,signal,subprocess,sys,time
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2];command=sys.argv[3:]
suspended=mode=='revoked-suspended';running=mode=='revoked-running'
notice={'revoked-ended':'after the payload ended','revoked-suspended':'while the payload was stopped and handed to the shell',
        'revoked-running':'while the payload ran'}[mode]
launcher=root/'lifetime-launch.sh';launcher.write_text(('' if mode=='revoked-ended' else 'trap "" HUP TERM; ')+'exec '+shlex.join(command)+'\n')
pid,master=pty.fork()
if not pid:
    os.execve('/bin/bash',['/bin/bash','--noprofile','--norc','-i'],dict(os.environ,PS1='REVOKE_PROMPT> ',HISTFILE='/dev/null'))
def state(pid):
    return subprocess.run(['/bin/ps','-o','stat=','-p',str(pid)],capture_output=True,text=True).stdout.strip()
def alive(pid):
    value=state(pid)
    return bool(value and not value.startswith('Z'))
def living(name):
    path=root/name
    return alive(path.read_text().strip()) if path.exists() else None
def type_in(data):
    try:os.write(master,data)
    except OSError:pass
def diagnostics():
    return (root/'diagnostics').read_text() if (root/'diagnostics').exists() else ''
output=bytearray();stage=0;start=time.monotonic();status=None;at=None
try:
    while time.monotonic()-start<8 and status is None:
        if master is not None:
            ready,_,_=select.select([master],[],[],.01)
            if ready:
                try:output.extend(os.read(master,65536))
                except OSError:os.close(master);master=None
        else:time.sleep(.01)
        now=time.monotonic()
        if stage==0 and b'REVOKE_PROMPT> ' in output:
            type_in((shlex.join(['/bin/bash',str(launcher)])+(' &' if running else '')+'\r').encode());stage=1
        elif running:
            if stage==1 and (root/'monitor.pid').exists() and living('payload.pid'):
                type_in(b'jobs\rexit\r');stage=2
        elif suspended:
            if stage==1 and b'PAYLOAD_READY' in output and living('payload.pid'):
                type_in(b'\x1a');stage=2
            elif stage==2 and output.count(b'REVOKE_PROMPT> ')>=2:
                type_in(b'bg\r');stage=3;at=now
            elif stage==3 and now-at>.5:
                type_in(b'jobs\rexit\r');stage=4;at=now
            elif stage==4 and now-at>.5:
                type_in(b'exit\r');stage=5
        elif stage==1 and (root/'jvm.pid').exists() and living('payload.pid') is False:
            jvm=int((root/'jvm.pid').read_text())
            if os.tcgetpgrp(master)==os.getpgid(jvm):
                os.kill(jvm,signal.SIGSTOP);stage=2
        elif stage==2 and os.tcgetpgrp(master)==pid and output.count(b'REVOKE_PROMPT> ')>=2:
            type_in(b'bg\r');stage=3;at=now
        elif stage==3 and now-at>.3 and 'T' not in (state((root/'jvm.pid').read_text().strip()) or 'T'):
            type_in(b'jobs\rexit\r');stage=4
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code
    assert status is not None and b'Running' in output,(mode,stage,status,output.decode(errors='replace'))
    until=time.monotonic()+2
    while time.monotonic()<until and 'Terminal revoked' not in diagnostics():time.sleep(.01)
    assert (root/'monitor.pid').exists(),mode
    until=time.monotonic()+3
    while time.monotonic()<until and (living('payload.pid') or living('monitor.pid')):time.sleep(.01)
    before_close=dict(payload=living('payload.pid'),monitor=living('monitor.pid'))
    (root/'close').touch()
    session=[int(line) for line in (root/'session-processes').read_text().split()]
    def survivors():
        return [each for each in session if alive(each)]
    until=time.monotonic()+3
    while time.monotonic()<until and (living('jvm.pid') or survivors()):time.sleep(.01)
    record=dict(mode=mode,before_close=before_close,jvm=living('jvm.pid'),payload=living('payload.pid'),survivors=survivors(),
                closed=(root/'closed').exists(),
                failure=(root/'launch-failure').read_text() if (root/'launch-failure').exists() else '',
                status=(root/'status').read_text() if (root/'status').exists() else '',
                notices=[line for line in diagnostics().splitlines() if line.startswith('macOS session monitor: ')],
                output=output[-600:].decode(errors='replace'))
    print(json.dumps(record))
    assert not before_close['payload'] and not before_close['monitor'],record
    assert not record['jvm'] and not record['payload'] and not record['survivors'],record
    assert record['closed'] and not record['failure'],record
    assert any('Terminal revoked '+notice+', ' in line for line in record['notices']),record
    if mode=='revoked-ended':assert record['status']=='Optional[0]',record
finally:
    for name in ('jvm.pid','payload.pid'):
        if (root/name).exists():
            try:os.kill(int((root/name).read_text()),signal.SIGKILL)
            except ProcessLookupError:pass
    if status is None:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
    if master is not None:os.close(master)
