import json,os,pathlib,pty,select,shlex,signal,struct,subprocess,sys,termios,time,fcntl
embedded_outer=sys.argv[2].startswith('embedded-')
root=pathlib.Path(sys.argv[1]);mode=sys.argv[2].removeprefix('embedded-');command=sys.argv[3:]
root.mkdir(exist_ok=True)
launcher=root/'launch.sh';launcher.write_text('exec '+shlex.join(command)+'\n')
launch=shlex.join(['/bin/bash',str(launcher)])
shell_spec=(root/'interactive-shell').read_text().splitlines() if (root/'interactive-shell').exists() else ['bash','/bin/bash']
shell_name,shell_path=shell_spec
before=shlex.quote(str(root/'before'));after=shlex.quote(str(root/'after'));paused=shlex.quote(str(root/'paused'))
pid,master=pty.fork()
if not pid:
    environment=os.environ.copy();environment.update(PS1='WARDEN_PROMPT> ',PS2='WARDEN_MORE> ',HISTFILE='/dev/null',TERM='xterm')
    environment['WARDEN_TEST_LAUNCH_TTY']=os.ttyname(0)
    choices={'bash':[shell_path,'--noprofile','--norc','-i'],'zsh':[shell_path,'-f','-i'],
             'ksh':[shell_path,'-i'],'tcsh':[shell_path,'-f','-i'],'dash':[shell_path,'-i','-m'],
             'fish':[shell_path,'--no-config','--init-command',"function fish_prompt; printf 'WARDEN_PROMPT> '; end",'-i']}
    if shell_name=='fish':environment['fish_features']='no-query-term'
    if shell_name=='fish' and (pathlib.Path(shell_path).parent/'lib').is_dir():
        environment['DYLD_LIBRARY_PATH']=str(pathlib.Path(shell_path).parent/'lib')
    os.execve(shell_path,choices[shell_name],environment)
original=termios.tcgetattr(master)
if shell_name=='tcsh':os.write(master,b"set prompt='WARDEN_''PROMPT> '\r")
trusted_continued=False
limit_beat=None;limit_time=None
bg_at=None;bg_beat=None
scenario_at=None;scenario_beat=None;scenario_checked=False
self_stop_at=None;self_stop_observed=None
proof_modes=('shell-first-kill','external-bg-job','external-bg-read','shell-steer')
stage=0;job_group=None;latch_modes=None;shell_check=None
def publish(name,text=''):
    next_file=root/(name+'.next');next_file.write_text(text);next_file.replace(root/name)
def jvm_gone():
    try:os.kill(int((root/'jvm.pid').read_text()),0)
    except ProcessLookupError:return True
    return False
def settled_modes():
    modes=termios.tcgetattr(master);modes[3]&=~termios.PENDIN
    return modes
def screen_drawn():
    switched=output.find(b'\x1b[?1049h')
    return switched>=0 and output.find(b'\x1b[?25h' if mode.startswith('vim') else b'document',switched)>=0
def shell_at_prompt(count):
    return os.tcgetpgrp(master)==pid and output.count(b'WARDEN_PROMPT> ')>=count and not termios.tcgetattr(master)[3]&termios.ICANON
keeper_modes=('exit-no-close','exit-while-closing','term-no-close');budget=30 if mode=='exit-while-closing' else 8
output=bytearray();start=time.monotonic();sent=False;resized=False;continued=False;killed=False;status=None;launched=False;resume_sent=False;finish_sent=False
try:
    while time.monotonic()-start<budget:
        readers,_,_=select.select([master],[],[],.01)
        if readers:
            try:
                chunk=os.read(master,65536)
                if not chunk:break
                output.extend(chunk)
            except OSError:break
        prompts=output.count(b'WARDEN_PROMPT> ')
        if prompts and not launched:
            body=f'stty -g > {before}; {launch}'
            if mode=='background':body+=' & wait $!'
            if mode=='background-fg':body+=' &'
            if mode=='leaderless':body=f'stty -g > {before}; true | {launch} 0<&1'
            os.write(master,(body+'\r').encode());launched=True
        events=(root/'events').read_text() if (root/'events').exists() else ''
        if mode in ('self-tstp','self-stop') and 'SELF_SUSPEND' in events and self_stop_observed is None:
            if self_stop_at is None:self_stop_at=time.monotonic()
            elif time.monotonic()-self_stop_at>.15:
                states={}
                for name in ('payload.pid','jvm.pid'):
                    target=(root/name).read_text().strip()
                    states[name]=subprocess.run(['/bin/ps','-o','pid=,ppid=,pgid=,stat=','-p',target],capture_output=True,text=True).stdout.strip()
                self_stop_observed=dict(states=states,foreground=os.tcgetpgrp(master),shell=pid,resume_sent=resume_sent)
                (root/'self-stop-observed.json').write_text(json.dumps(self_stop_observed))
        if mode in ('tostop-limit','external-limit','output-limit') and 'READY' in events and not scenario_checked:
            if scenario_at is None:
                if mode=='external-limit':
                    os.kill(int((root/'jvm.pid').read_text()),signal.SIGSTOP);scenario_at=time.monotonic()
                elif (mode=='tostop-limit' and 'TOSTOP_SET' in events) or (mode=='output-limit' and os.tcgetpgrp(master)==pid):
                    (root/'write-jvm').touch();scenario_at=time.monotonic()
            elif time.monotonic()-scenario_at>.4 and scenario_beat is not None:
                current=(root/'launcher-heartbeat').read_text()
                state=subprocess.check_output(['/bin/ps','-o','stat=','-p',(root/'jvm.pid').read_text()],text=True).strip()
                if mode=='output-limit':
                    assert current!=scenario_beat and 'T' not in state,(state,current,scenario_beat)
                    assert b'JVM_TERMINAL_WRITE' in output
                    assert os.tcgetpgrp(master)==pid
                else:
                    assert current==scenario_beat and 'T' in state,(state,current,scenario_beat)
                    os.kill(int((root/'jvm.pid').read_text()),signal.SIGCONT)
                (root/'limit-observed').write_text(json.dumps(dict(state=state,progress=current!=scenario_beat)))
                (root/'close').touch();scenario_checked=True
            elif time.monotonic()-scenario_at>.1 and scenario_beat is None:
                scenario_beat=(root/'launcher-heartbeat').read_text()
        if mode=='fork-limit' and (root/'fork-refused').exists() and not (root/'close').exists():
            if limit_beat is None:
                limit_beat=(root/'launcher-heartbeat').read_text();limit_time=time.monotonic()
            elif time.monotonic()-limit_time>.2:
                assert (root/'launcher-heartbeat').read_text()!=limit_beat,'Fork refusal froze the JVM'
                (root/'fork-jvm-progress').touch();(root/'close').touch()
        if (root/'trusted-continue.pid').exists() and not trusted_continued:
            child=int((root/'trusted-continue.pid').read_text())
            parent=subprocess.check_output(['/bin/ps','-o','ppid=','-p',str(child)],text=True).strip()
            assert parent==(root/'payload.pid').read_text().strip(),(child,parent)
            os.kill(child,signal.SIGCONT);trusted_continued=True
        if mode.startswith('vim') and screen_drawn() and not sent:
            os.write(master,b'\x1a' if mode=='vim-suspend' else b'\x1b:q!\r');sent=True
        if mode=='less' and screen_drawn() and not sent:
            os.write(master,b'q');sent=True
        if mode in keeper_modes and (root/'keeper-nonce').exists() and not (root/'keeper-alive').exists():
            keeper=int((root/'keeper-nonce').read_text().split()[1])
            if keeper<=1:raise SystemExit('keeper pid %d'%keeper)
            try:os.kill(keeper,0);keeper_alive=True
            except ProcessLookupError:keeper_alive=False
            nonce=(root/'keeper-nonce').read_text().split()[0]
            listing=subprocess.check_output(['/bin/ps','-x','-ww','-o','pid=,args='],text=True).splitlines()
            publish('keeper-carriers',json.dumps([int(line.split(None,1)[0]) for line in listing if nonce in line.split()]))
            publish('keeper-alive',json.dumps(keeper_alive))
        if mode in keeper_modes and not (root/'keeper-alive').exists():continue
        if 'READY' in events and not sent:
            if mode in ('close','kill','escape','nested','nested-after-exit') and not (root/'descendant.pid').exists():continue
            if mode in ('guard','fork-limit','tostop-limit','external-limit','output-limit','shell-steer'):pass
            elif mode in ('external-bg-job','external-bg-read','external-stop-fg'):
                os.kill(int((root/'jvm.pid').read_text()),signal.SIGSTOP);stage=1
            elif mode=='headless':(root/'close').touch()
            elif mode=='interrupt':os.write(master,b'\x03')
            elif mode=='quit':os.write(master,b'\x1c')
            elif mode in ('suspend','bg-suspend','kill-stopped','group-kill-stopped','hup-group-stopped'):os.write(master,b'\x1a')
            elif mode in ('close','nested','nested-after-exit'):(root/'close').touch()
            elif mode in ('kill','escape','rejoin-kill','shell-first-kill'):
                os.kill(int((root/'jvm.pid').read_text()),signal.SIGKILL);killed=True
            elif mode in ('exit-no-close','exit-while-closing'):(root/'exit-jvm').touch()
            elif mode=='term-no-close':os.kill(int((root/'jvm.pid').read_text()),signal.SIGTERM)
            elif mode!='background' and not (embedded_outer and mode in ('self-tstp','self-stop')):os.write(master,b'q')
            sent=True
        if mode=='shell-first-kill' and killed and stage==0 and jvm_gone() and shell_at_prompt(2):
            try:os.killpg(int((root/'jvm.pid').read_text()),0);alive=True
            except ProcessLookupError:alive=False
            latch_modes=settled_modes();publish('launcher-group-alive',json.dumps(alive));publish('shell-took-terminal');stage=1
        if mode in ('external-stop-fg','leaderless') and 'READY' in events and not (root/'launcher-group').exists():
            group=os.getpgid(int((root/'jvm.pid').read_text()))
            try:os.kill(group,0);leader=True
            except ProcessLookupError:leader=False
            publish('launcher-group',f'group={group}\nleader={leader}\n')
        if mode=='external-stop-fg':
            if stage==1 and (root/'launcher-left-seen').exists() and shell_at_prompt(2):
                os.write(master,b'fg\r');stage=2
            elif stage==2 and (root/'launcher-back-seen').exists():
                publish('take-foreground');stage=3
        if mode in ('external-bg-job','external-bg-read'):
            if stage==1 and (root/'launcher-left-seen').exists() and shell_at_prompt(2):
                os.write(master,b'bg\r');stage=2
            elif stage==2 and shell_at_prompt(3) and 'T' not in subprocess.run(['/bin/ps','-o','stat=','-p',(root/'jvm.pid').read_text()],capture_output=True,text=True).stdout:
                if mode=='external-bg-job':
                    os.write(master,f'/bin/cat > {shlex.quote(str(root/"job-read"))}\r'.encode());stage=3
                else:
                    latch_modes=settled_modes();publish('close');stage=4
            elif stage==3 and os.tcgetpgrp(master) not in (pid,int((root/'jvm.pid').read_text())):
                job_group=os.tcgetpgrp(master);latch_modes=settled_modes();publish('close');stage=4
        if mode=='shell-steer' and stage==0 and 'STEERED' in events and os.tcgetpgrp(master)==pid:
            publish('close');stage=4
        if mode in proof_modes and shell_check is None and (root/'restore-proof').exists():
            shell_check=dict(owner=os.tcgetpgrp(master),shell=pid,job_group=job_group,
                             modes_equal='unrecorded' if latch_modes is None else settled_modes()==latch_modes)
            publish('shell-check',''.join(f'{key}={value}\n' for key,value in shell_check.items()))
            if mode=='external-bg-job':os.write(master,b'job-line\r\x04')
            elif mode in ('shell-first-kill','external-bg-read'):
                os.write(master,b'read -r warden_line; echo "SHELL_READ=$warden_line"\rshell-reads\r')
        if ((root/'read-before-close').exists() or (root/'read-after-close').exists()) and not continued:
            os.write(master,b'k\n');continued=True
        suspending=mode in ('self-tstp','self-stop','suspend','vim-suspend','bg-suspend','kill-stopped','group-kill-stopped','hup-group-stopped')
        if mode=='background-fg' and (root/'payload.pid').exists() and not resume_sent:
            assert os.tcgetpgrp(master)==pid
            os.write(master,b'fg\r');resume_sent=True
        if suspending and sent and os.tcgetpgrp(master)==pid and not resume_sent and not (root/'closed').exists():
            if mode in ('kill-stopped','group-kill-stopped','hup-group-stopped'):
                jvm=int((root/'jvm.pid').read_text())
                os.kill(-os.getpgid(jvm) if mode!='kill-stopped' else jvm,signal.SIGHUP if mode=='hup-group-stopped' else signal.SIGKILL)
                killed=True
            elif mode=='bg-suspend':
                os.write(master,f'stty -g > {paused}; bg\r'.encode());bg_at=time.monotonic()
                bg_beat=(root/'launcher-heartbeat').read_text()
            else:
                (root/'fg-issued').touch();os.write(master,f'stty -g > {paused}; fg\r'.encode())
            resume_sent=True
        if mode=='bg-suspend' and bg_at is not None and time.monotonic()-bg_at>.3:
            state=subprocess.check_output(['/bin/ps','-o','stat=','-p',(root/'payload.pid').read_text()],text=True).strip()
            assert 'T' in state,state
            assert os.tcgetpgrp(master)==pid
            assert (root/'launcher-heartbeat').read_text()!=bg_beat
            assert 'CONT' not in events,events
            (root/'bg-kept-stopped').touch();os.write(master,b'fg\r');bg_at=None
        if mode in ('self-tstp','self-stop','suspend','bg-suspend') and 'CONT' in events and not continued:
            if not embedded_outer:os.write(master,b'q')
            continued=True
        if mode=='vim-suspend' and resume_sent and (root/'paused').exists() and not continued:
            os.write(master,b'\x1b:q!\r');continued=True
        if mode=='resize' and 'KEY' in events and not resized:
            fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack('HHHH',43,117,0,0));resized=True
        if mode=='escape' and killed and prompts>=2 and not (root/'launcher-gone').exists():
            try:os.kill(int((root/'jvm.pid').read_text()),0)
            except ProcessLookupError:(root/'launcher-gone').touch()
        gone=False
        if (root/'jvm.pid').exists():
            try:os.kill(int((root/'jvm.pid').read_text()),0)
            except ProcessLookupError:gone=True
        done=launched and gone and os.tcgetpgrp(master)==pid
        if mode=='guard' and not (root/'closed').exists():done=False
        if mode=='escape' and 'ESCAPED_WRITE' not in events:done=False
        if mode in proof_modes and shell_check is None:done=False
        if mode in ('shell-first-kill','external-bg-read') and b'SHELL_READ=shell-reads' not in output:done=False
        if mode=='external-bg-job' and not ((root/'job-read').exists() and 'job-line' in (root/'job-read').read_text()):done=False
        if done and not finish_sent:
            os.write(master,f'stty -g > {after}; exit\r'.encode());finish_sent=True
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code;break
    while status is None and time.monotonic()-start<budget:
        waited,code=os.waitpid(pid,os.WNOHANG)
        if waited:status=code
        else:time.sleep(.001)
    living={}
    until=time.monotonic()+.5
    while True:
        for name in ('payload.pid','descendant.pid'):
            if (root/name).exists():
                state=subprocess.run(['/bin/ps','-o','stat=','-p',(root/name).read_text()],capture_output=True,text=True).stdout.strip()
                living[name]=bool(state and not state.startswith('Z'))
        if not any(living.values()) or mode=='escape' or time.monotonic()>=until:break
        time.sleep(.01)
    (root/'survivors').write_text(json.dumps(living))
    print(json.dumps(dict(mode=mode,elapsed=round(time.monotonic()-start,3),self_stop=self_stop_observed,status=status,sent=sent,resized=resized,continued=continued,killed=killed,living=living,payload_log=(root/'terminal.log').read_text() if (root/'terminal.log').exists() else '',events=(root/'events').read_text() if (root/'events').exists() else '',output=output.decode(errors='replace'))))
    if status is None:raise RuntimeError('Terminal harness timed out')
finally:
    for name in ('payload.pid','descendant.pid','jvm.pid'):
        if (root/name).exists():
            try:os.kill(int((root/name).read_text()),signal.SIGKILL)
            except ProcessLookupError:pass
    if status is None:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:pass
        os.waitpid(pid,0)
    try:termios.tcsetattr(master,termios.TCSANOW,original)
    except OSError:pass
    os.close(master)
