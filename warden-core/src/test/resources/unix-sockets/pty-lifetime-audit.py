"""Observe only the native fixture's held master/slave and its retained process identities."""
import json,os,pathlib,subprocess,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from pty_audit_support import cleanup_owned,finish,host_holders,identity,payload_output
root=pathlib.Path(sys.argv[1]);scenario=sys.argv[2];child_style=sys.argv[3];command=sys.argv[4:]
process=None;identities={};result={};manifest_seen=None;public_handle_seen=None
def descriptor_command(holders):
    if os.uname().sysname=='Linux':
        return ['/usr/bin/sudo','-n','/usr/bin/readlink','/proc/'+str(holders['root'])+'/fd/'+str(holders['master_fd'])]
    return ['/usr/sbin/lsof','-a','-p',str(holders['root']),'-d',str(holders['master_fd']),'-Ffn']
try:
    process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    end=time.monotonic()+3
    path=root/'pty-holders.json'
    while time.monotonic()<end:
        try:
            holders=json.loads(path.read_text())
            if manifest_seen is None:manifest_seen=time.monotonic_ns()
            if (root/'payload.pid').exists():public_handle_seen=time.monotonic_ns();break
            time.sleep(.005)
        except (FileNotFoundError,json.JSONDecodeError):
            if process.poll() is not None:raise AssertionError('fixture exited before holder manifest: '+payload_output(root,process.communicate()[0]))
            time.sleep(.005)
    else:raise AssertionError('no held-PTY manifest')
    holders=host_holders(holders,root)
    if os.uname().sysname!='Linux':assert holders['root']==int((root/'payload.pid').read_text()),holders
    for pid in (holders['root'],holders['child']):
        identities[pid]=identity(pid);assert identities[pid] is not None,holders
    child_groups=[os.getpgid(holders['child']),os.getsid(holders['child'])]
    if child_style=='session':assert child_groups==[holders['child'],holders['child']],(holders,child_groups)
    else:
        root_group=os.getpgid(holders['root'])
        assert child_groups[0]==root_group,(holders,child_groups)
    descriptor=subprocess.run(descriptor_command(holders),capture_output=True,text=True)
    assert descriptor.returncode==0 and descriptor.stdout.strip(),descriptor.stdout
    if os.uname().sysname!='Linux':assert '\nf'+str(holders['master_fd'])+'\n' in '\n'+descriptor.stdout,descriptor.stdout
    release_at=time.monotonic_ns()
    result=dict(holders=holders,child_style=child_style,child_groups=child_groups,master_before=descriptor.stdout,
        manifest_seen_ns=manifest_seen,public_handle_seen_ns=public_handle_seen,release_ns=release_at,
        manifest_visible_before_release_ms=(release_at-manifest_seen)/1e6,
        registered_before_release_ms=(release_at-public_handle_seen)/1e6)
    (root/('exit-payload' if scenario=='root-exits' else 'close')).touch()
    output,_=process.communicate(timeout=4)
    result.update(launcher_code=process.returncode,output=payload_output(root,output))
    end=time.monotonic()+1
    while any(identity(pid)==original for pid,original in identities.items()) and time.monotonic()<end:time.sleep(.01)
    result['survivors']=[pid for pid,original in identities.items() if identity(pid)==original]
    if result['survivors']:
        details=subprocess.run(['/bin/ps','-o','pid=,ppid=,pgid=,stat=,lstart=,command=',
            '-p',','.join(str(pid) for pid in result['survivors'])],capture_output=True,text=True,timeout=1)
        result['survivor_details']=dict(output=details.stdout,error=details.stderr,code=details.returncode)
    reused=identity(holders['root']) not in (None,identities[holders['root']])
    after=subprocess.CompletedProcess([],1,'','') if reused else subprocess.run(descriptor_command(holders),capture_output=True,text=True)
    result['root_pid_reused']=reused
    result['master_after']=after.stdout
    assert process.returncode==0,result
    assert (root/'closed').exists(),result
    assert not result['survivors'],result
    assert after.returncode==1 and not after.stdout.strip(),result
finally:
    (root/'lifetime-result.json').write_text(json.dumps(result,indent=2))
    print(json.dumps(result))
    finish(process,root);cleanup_owned(identities)
