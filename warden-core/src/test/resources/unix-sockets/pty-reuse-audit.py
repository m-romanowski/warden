"""Release only the fixture's PTY, require exact name reuse, and observe the snapshot cost."""
import errno,json,os,pathlib,pty,re,signal,subprocess,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from pty_audit_support import finish,payload_output
root=pathlib.Path(sys.argv[1]);command=sys.argv[2:]
master,slave=pty.openpty();name=os.ttyname(slave);process=None;report={}

def stage(name):
    state=dict(stage=name,pid=os.getpid(),monotonic_ns=time.monotonic_ns())
    try:
        (root/'boundary-stage.json').write_text(json.dumps(state))
        print('REUSE_STAGE '+json.dumps(state),flush=True)
    except OSError:pass

def interrupted(signum,frame):
    raise RuntimeError('reuse audit interrupted')

signal.signal(signal.SIGTERM,interrupted)

try:
    assert re.fullmatch(r'/dev/ttys[0-9]+',name),name
    old=os.fstat(slave)
    (root/'reuse-target').write_text(name)
    report=dict(original_name=name,original_identity=[old.st_dev,old.st_ino,old.st_rdev])
    stage('launcher-start');process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    gate=root/'reuse-ready';deadline=time.monotonic()+3
    while (not gate.exists() or gate.read_text()!='READY' or not (root/'payload.pid').exists()) and time.monotonic()<deadline:
        if process.poll() is not None:raise AssertionError(payload_output(root,process.communicate()[0]))
        time.sleep(.005)
    assert gate.exists() and gate.read_text()=='READY' and (root/'payload.pid').exists(),'reuse gate not reached'
    stage('snapshot-observed');os.close(slave);slave=None;os.close(master);master=None
    stage('exact-name-positive-control')
    calibration=subprocess.run([str(root/'payload-pty-probe'),'reuse-control',str(root)],
        capture_output=True,text=True,timeout=2)
    assert calibration.returncode==0,calibration.stdout+calibration.stderr
    positive=json.loads((root/'reuse-control.json').read_text())
    report['positive']=positive
    assert positive['name']==name and positive['master_open']==positive['slave_open']==1,report
    assert positive['grant']==positive['unlock']==positive['ptsname_errno']==0,report
    assert positive['ptsname_ok']==1,report
    stage('payload-allocation');(root/'reuse-release').touch()
    output,_=process.communicate(timeout=5)
    sys.stdout.buffer.write(output);sys.stdout.flush()
    measured=json.loads((root/'reuse-result.json').read_text())
    report.update(payload=measured,launcher_code=process.returncode)
    print(json.dumps(report),flush=True)
    assert process.returncode==0,report
    assert measured['master_open']==1 and measured['name']==name,report
    assert measured['slave_open']==0,report
    assert errno.EPERM in (measured['grant_errno'],measured['unlock_errno'],measured['ptsname_errno'],measured['slave_errno']),report
finally:
    stage('cleanup')
    (root/'reuse-audit.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)
    finish(process,root)
    for descriptor in (slave,master):
        if descriptor is not None:os.close(descriptor)
    stage('cleanup-complete')
