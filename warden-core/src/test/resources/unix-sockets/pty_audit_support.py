import os,pathlib,signal,subprocess

def payload_output(root, output):
    result=output.decode(errors='replace')
    for name in ('payload.log','backend.log','pty-output'):
        if (root/name).exists():result+='\n'+(root/name).read_text(errors='replace')
    return result

def finish(process, root):
    if process is None:return
    if process.poll() is None:
        (root/'close').touch()
        try:process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:process.communicate(timeout=1)
            except subprocess.TimeoutExpired:process.kill();process.communicate()

def identity(pid):
    output=subprocess.run(['/bin/ps','-o','stat=,lstart=,command=','-p',str(pid)],capture_output=True,text=True).stdout.strip()
    return output.split(None,1)[1] if output and not output.startswith('Z') else None

def cleanup_owned(identities):
    for pid,original in identities.items():
        if original is not None and identity(pid)==original:
            try:os.kill(pid,signal.SIGCONT);os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass


def host_holders(holders, root):
    if os.uname().sysname!='Linux':return holders
    candidates={}
    for status in pathlib.Path('/proc').glob('[0-9]*/status'):
        try:
            command=(status.parent/'cmdline').read_bytes().split(b'\0')
            if str(root).encode() not in command:continue
            namespace=next(line.split()[1:] for line in status.read_text().splitlines() if line.startswith('NSpid:'))
            candidates[int(namespace[-1])]=int(status.parent.name)
        except (FileNotFoundError,PermissionError,ProcessLookupError,StopIteration):continue
    result=holders.copy()
    result['root']=candidates[holders['root']];result['child']=candidates[holders['child']]
    return result
