import fcntl,json,os,pathlib,pty,re,select,shlex,signal,struct,sys,termios,time

root=pathlib.Path(sys.argv[1]);workflow=sys.argv[2];role=sys.argv[3];command=sys.argv[4:]
application=(root/'application.argv').read_bytes().decode().split('\0')
ready_regex=(root/'ready.regex').read_text()
report=dict(workflow=workflow,role=role,stages=[],continue_source=None,continue_targets=[])
output=bytearray();handles={};status=None;master=None;pid=None;deadline=time.monotonic()+55

def publish(name,value):
    target=root/name;pending=root/(name+'.next');pending.write_text(value);pending.replace(target)

def process_state(target):
    try:
        fields=pathlib.Path('/proc',str(target),'stat').read_text().rsplit(')',1)[1].split()
        return dict(state=fields[0],parent=int(fields[1]),group=int(fields[2]),session=int(fields[3]),foreground=int(fields[5]),birth=int(fields[19]))
    except (FileNotFoundError,ProcessLookupError,PermissionError):return None

def ended(handle):return bool(select.select([handle],[],[],0)[0])

def collect():
    for entry in pathlib.Path('/proc').glob('[0-9]*'):
        target=int(entry.name)
        if target in handles:continue
        state=process_state(target)
        if state is None or state['parent'] not in handles:continue
        parent_fd,parent_birth=handles[state['parent']]
        parent_state=process_state(state['parent'])
        if ended(parent_fd) or parent_state is None or parent_state['birth']!=parent_birth:continue
        try:handle=os.pidfd_open(target)
        except ProcessLookupError:continue
        check=process_state(target);parent_after=process_state(state['parent'])
        if (check is None or check['birth']!=state['birth'] or check['parent']!=state['parent']
                or ended(parent_fd) or parent_after is None or parent_after['birth']!=parent_birth):
            os.close(handle);continue
        handles[target]=(handle,check['birth'])

def states():
    result={}
    for target,(handle,birth) in handles.items():
        state=process_state(target)
        if not ended(handle) and state is not None and state['birth']==birth:result[target]=state
    return result

def application_states():
    result={}
    for target,state in states().items():
        entry=pathlib.Path('/proc',str(target))
        try:
            executable=str((entry/'exe').resolve(strict=True))
            arguments=(entry/'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError,ProcessLookupError,PermissionError):continue
        if executable==application[0] or application[0].encode() in arguments[:2]:result[target]=state
    return result

def application_foreground():
    foreground=os.tcgetpgrp(master)
    return any(value['group']==foreground for value in application_states().values())

def record(stage,**values):
    values.setdefault('output_end',len(output))
    report['stages'].append(dict(stage=stage,at=time.monotonic(),**values))
    publish('real-tui-result.json',json.dumps(report,default=lambda value:value.hex()))

def tick():
    global status
    collect()
    ready,_,_=select.select([master],[],[],.02)
    if ready:
        try:data=os.read(master,65536)
        except OSError:data=b''
        output.extend(data)
        assert len(output)<2*1024*1024,'PTY output limit (2 MiB)'
        if b'\x1b[6n' in data:os.write(master,b'\x1b[1;1R')
        if b'\x1b[c' in data or b'\x1b[0c' in data:os.write(master,b'\x1b[?1;2c')
        if b'\x1b]10;?' in data:os.write(master,b'\x1b]10;rgb:eeee/eeee/eeee\x1b\\')
        if b'\x1b]11;?' in data:os.write(master,b'\x1b]11;rgb:1111/1111/1111\x1b\\')
    if status is None:
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code

def await_condition(condition,label,budget=5):
    until=min(time.monotonic()+budget,deadline)
    while True:
        tick()
        if condition():return
        assert status is None or label=='all retained application processes exit','PTY root ended before '+label+': '+str(status)
        assert time.monotonic()<until,'Timeout waiting for '+label

def has_text(text,start=0):
    # Keep the raw transcript too; this view only removes terminal control sequences.
    clean=re.sub(rb'\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))',b'',bytes(output[start:]))
    return text.encode() in clean

def draft(text):
    await_condition(lambda:raw() and application_foreground(),'real application foreground before draft')
    start=len(output);os.write(master,text.encode())
    await_condition(lambda:has_text(text,start),'rendered draft '+text)

def modes():
    value=termios.tcgetattr(master);value[3]&=~termios.PENDIN;return value

def raw():return not modes()[3]&(termios.ICANON|termios.ECHO)

def terminate(*args):raise InterruptedError('Driver termination requested')
signal.signal(signal.SIGTERM,terminate)

try:
    ready_read,ready_write=os.pipe();gate_read,gate_write=os.pipe()
    pid,master=pty.fork()
    if not pid:
        os.close(ready_read);os.close(gate_write)
        os.write(ready_write,b'R');os.close(ready_write)
        assert os.read(gate_read,1)==b'G';os.close(gate_read)
        environment=os.environ.copy()
        environment.update(HOME=str(root/'home'),XDG_CONFIG_HOME=str(root/'config'),XDG_CACHE_HOME=str(root/'cache'),
                           XDG_DATA_HOME=str(root/'data'),TERM='xterm-256color',PS1='WARDEN_INNER_PROMPT> ',HISTFILE='/dev/null')
        os.chdir(root)
        if role=='control' and workflow!='orphan-control':
            # Match the sandbox's existing bwrap PID1 session parent; app exec stays direct.
            launch_read,launch_write=os.pipe()
            signal.signal(signal.SIGTTOU,signal.SIG_IGN)
            child=os.fork()
            if child:
                os.close(launch_read);os.setpgid(child,child);os.tcsetpgrp(0,child)
                os.write(launch_write,b'G');os.close(launch_write)
                _,code=os.waitpid(child,0)
                os._exit(os.waitstatus_to_exitcode(code) if os.WIFEXITED(code) else 128+os.WTERMSIG(code))
            os.close(launch_write);os.setpgid(0,0)
            assert os.read(launch_read,1)==b'G';os.close(launch_read)
            signal.signal(signal.SIGTTOU,signal.SIG_DFL)
        if workflow=='orphan-control':
            for signo in (signal.SIGTSTP,signal.SIGTTIN,signal.SIGTTOU):
                signal.signal(signo,signal.SIG_DFL)
        os.execve(command[0],command,environment)
    os.close(ready_write);os.close(gate_read)
    assert os.read(ready_read,1)==b'R';os.close(ready_read)
    handle=os.pidfd_open(pid);state=process_state(pid);assert state is not None
    handles[pid]=(handle,state['birth'])
    assert os.getsid(pid)==os.getpgid(pid)==pid
    publish('pty.pid',str(pid));before=modes()
    fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
    if role=='embedded':
        until=time.monotonic()+3
        while not (root/'backend-observed').exists() and time.monotonic()<until:time.sleep(.002)
        assert (root/'backend-observed').exists(),'Public backend did not retain PTY identity'
    os.write(gate_write,b'G');os.close(gate_write)
    record('started',pid=pid,birth=state['birth'],command=command,before=before)
    if role=='embedded':await_condition(lambda:(root/'public-ready').exists(),'public launch handover',20)
    if workflow=='shell':
        await_condition(lambda:has_text('WARDEN_INNER_PROMPT> '),'inner interactive shell prompt')
        application_command=shlex.join(application)
        os.write(master,(application_command+'\r').encode())
    if 'claude' in pathlib.Path(application[0]).name.lower():
        def compact_text():
            clean=re.sub(rb'\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))',b'',bytes(output))
            return re.sub(rb'\s+',b'',clean)
        await_condition(lambda:b'Choosethetextstyle' in compact_text(),'isolated Claude theme onboarding',20)
        settle=time.monotonic()+1
        while time.monotonic()<settle:tick()
        os.write(master,b'\r')
        await_condition(lambda:b'PressEntertocontinue' in compact_text(),'Claude security notes')
        settle=time.monotonic()+1
        while time.monotonic()<settle:tick()
        os.write(master,b'\r')
        await_condition(lambda:b'Yes,Itrustthisfolder' in compact_text(),'Claude isolated fixture trust prompt')
        assert re.sub(rb'\s+',b'',str(root).encode()) in compact_text(),'Trust prompt must name this isolated fixture directory'
        settle=time.monotonic()+1
        while time.monotonic()<settle:tick()
        os.write(master,b'\x1b[B')
        await_condition(lambda:'❯Yes,Itrustthisfolder'.encode() in compact_text(),'Claude fixture trust selection')
        settle=time.monotonic()+1
        while time.monotonic()<settle:tick()
        os.write(master,b'\r')
        await_condition(lambda:b'shift+tabtocycle' in compact_text(),'Claude usable input screen',20)
        record('isolated-onboarding-completed')
    await_condition(lambda:raw() and application_foreground() and re.search(ready_regex,output.decode(errors='replace')) is not None,
                    'application screen in raw mode',20)
    record('raw-screen',terminal=modes(),states=states())
    if 'opencode' in pathlib.Path(application[0]).name.lower():
        await_condition(lambda:has_text('Ask anything'),'OpenCode composer')
        settle=time.monotonic()+2
        while time.monotonic()<settle:tick()
        if has_text("What's new in"):
            start=len(output);os.write(master,b'\x1b')
            await_condition(lambda:has_text('Ask anything',start),'OpenCode composer after release notes')
            record('release-notes-dismissed')
    draft('WARDEN_TUI_DRAFT');record('draft-input')
    start=len(output);os.write(master,b'\x03')
    await_condition(lambda:len(output)>start,'Ctrl-C redraw')
    settle=time.monotonic()+.2
    while time.monotonic()<settle:tick()
    record('interrupt-redraw')
    if 'claude' in pathlib.Path(application[0]).name.lower():
        # Separate draft cancellations from the app's double-Ctrl-C exit gesture.
        settle=time.monotonic()+2
        while time.monotonic()<settle:tick()
    draft('WARDEN_AFTER_INTERRUPT');os.write(master,b'\x03')
    report['interrupt_requires_screen_review']=True
    settle=time.monotonic()+.2
    while time.monotonic()<settle:tick()
    record('interrupt-input',states=states())
    start=len(output)
    fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',43,117,0,0))
    def resized_layout():
        positions=re.findall(rb'\x1b\[(\d+);(\d+)H',output[start:])
        if 'claude' in pathlib.Path(application[0]).name.lower():
            # Claude redraws with relative cursor moves; require a rule wider than the OLD width.
            return '─'*81 in output[start:].decode(errors='replace')
        return any(int(row)>24 or int(column)>80 for row,column in positions)
    await_condition(resized_layout,'application layout beyond the old terminal bounds')
    observed_size=list(struct.unpack('HHHH',fcntl.ioctl(master,termios.TIOCGWINSZ,b'\0'*8))[:2])
    assert observed_size==[43,117],('PTY resize',observed_size)
    report['resize_requires_screen_review']=True
    record('resize-output',size=observed_size,output_start=start,output_end=len(output))
    if workflow=='orphan-control':
        foreground=os.tcgetpgrp(master)
        members={target:state for target,state in states().items() if state['group']==foreground}
        assert members,('Missing orphan group',states())
        for target,state in members.items():
            parent=process_state(state['parent'])
            assert parent is None or parent['session']!=state['session'] or parent['group']==state['group'],(target,state,parent)
        record('orphaned-group',members=members)
        start=len(output);os.write(master,b'\x1a')
        settle=time.monotonic()+1
        while time.monotonic()<settle:
            tick()
            assert not any(value['state'] in ('T','t') for value in states().values()),states()
            assert status is None and pid in states(),('Orphan control root ended after Ctrl-Z',status)
            assert os.tcgetpgrp(master)==foreground,('Orphan group lost the foreground',os.tcgetpgrp(master),foreground)
        record('orphaned-group-stop-discarded',states=states())
        report['after_suspend_key']=dict(raw=raw(),left_alternate_screen=b'\x1b[?1049l' in output[start:],
                                         output_start=start,output_end=len(output))
        collect()
        for handle,_ in handles.values():
            if ended(handle):continue
            try:signal.pidfd_send_signal(handle,signal.SIGKILL)
            except ProcessLookupError:pass
        await_condition(lambda:status is not None,'PTY root exit')
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL,('Orphan control root ended before its kill',status)
    elif workflow!='direct-io':
        assert not any(value['state'] in ('T','t') for value in states().values()),'Already stopped before Ctrl-Z'
        start=len(output);os.write(master,b'\x1a')
        await_condition(lambda:any(value['state'] in ('T','t') for value in application_states().values()),'application Ctrl-Z stop')
        stopped={target:value for target,value in application_states().items() if value['state'] in ('T','t')}
        assert stopped,'Application ended before its stopped state could be retained'
        record('stopped',states=stopped)
        if role=='embedded':
            beat=(root/'heartbeat').read_text();until=time.monotonic()+.2
            while time.monotonic()<until:tick()
            assert (root/'heartbeat').read_text()!=beat,'Application stop froze the JVM'
            record('jvm-progress-while-stopped')
        if workflow=='shell':
            await_condition(lambda:has_text('WARDEN_INNER_PROMPT> ',start),'prompt after application stop')
            os.write(master,b'fg; printf "\\nWARDEN_APP_EXIT=%s\\n" "$?"\r');report['continue_source']='inner shell fg'
        else:
            if role=='embedded':
                await_condition(lambda:(root/'terminal-state').exists() and (root/'terminal-state').read_text()=='STOPPED',
                                'public STOPPED state')
                (root/'resume').touch()
                await_condition(lambda:(root/'resume-issued').exists(),'public resume call')
                report['continue_source']='public EmbeddedTerminalControl.resume'
            else:
                report['continue_source']='unconfined control pidfd SIGCONT'
                for target in stopped:
                    signal.pidfd_send_signal(handles[target][0],signal.SIGCONT);report['continue_targets'].append(target)
        def resumed():
            current=states()
            return all(target in current and current[target]['state'] not in ('T','t') for target in stopped)
        await_condition(resumed,'same application process resumed')
        draft('WARDEN_RESUMED_DRAFT');os.write(master,b'\x03')
        record('resumed-input',states=states())
    else:
        draft('WARDEN_AFTER_RESIZE');os.write(master,b'\x03')
        record('after-resize-input',states=states())
    if workflow!='orphan-control':
        start=len(output);os.write(master,b'\x04');time.sleep(.1);os.write(master,b'\x04')
        if workflow=='shell':
            await_condition(lambda:re.search(rb'(?:\r|\n)WARDEN_APP_EXIT=(\d+)(?:\r|\n)',output[start:]) is not None,
                            'application exit status')
            match=re.search(rb'(?:\r|\n)WARDEN_APP_EXIT=(\d+)(?:\r|\n)',output[start:])
            assert int(match[1])==0,('Application exit',match[1])
            os.write(master,b'exit\r')
        await_condition(lambda:status is not None,'PTY root exit')
        after=modes();assert before==after,('Terminal modes not restored',before,after)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,('PTY exit status',status)
    else:after=modes()
    await_condition(lambda:not states(),'all retained application processes exit',3)
    record('exited',status=status,after=after)
    report['checks_passed']=True
except BaseException as failure:
    report['checks_passed']=False;report['failure']=repr(failure)
    report['failure_states']=states();report['failure_application_states']=application_states()
    raise
finally:
    if pid:
        for handle,_ in handles.values():
            if ended(handle):continue
            try:signal.pidfd_send_signal(handle,signal.SIGKILL)
            except ProcessLookupError:pass
        if status is None:
            try:os.waitpid(pid,0)
            except ChildProcessError:pass
    if pid:
        publish('pty-output',output.decode(errors='replace'))
        publish('real-tui-result.json',json.dumps(report,default=lambda value:value.hex()))
    for handle,_ in handles.values():os.close(handle)
    if master is not None:os.close(master)
