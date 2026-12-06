import argparse,ctypes,errno,json,os,pathlib,select,subprocess,time
assert os.uname().sysname=='Darwin','this probe requires macOS'
assert os.geteuid()!=0,'this probe requires an unprivileged test account'
parser=argparse.ArgumentParser();parser.add_argument('--samples',type=int,default=3)
samples=parser.parse_args().samples
assert 1<=samples<=10,samples
root=pathlib.Path(__file__).resolve().parent
class Identity(ctypes.Structure):
    _fields_=[('executable',ctypes.c_ubyte*16),('unique',ctypes.c_uint64),('parent_unique',ctypes.c_uint64),
        ('version',ctypes.c_int32),('parent_version',ctypes.c_int32),('reserved',ctypes.c_uint64*2)]
assert ctypes.sizeof(Identity)==56
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
lib.proc_pidinfo.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]
lib.proc_pidinfo.restype=ctypes.c_int

def identity(pid):
    value=Identity();ctypes.set_errno(0)
    count=lib.proc_pidinfo(pid,17,0,ctypes.byref(value),ctypes.sizeof(value))
    if count!=56:return dict(pid=pid,bytes=count,errno=ctypes.get_errno())
    return dict(pid=pid,bytes=count,unique=value.unique,parent_unique=value.parent_unique,
        version=value.version,parent_version=value.parent_version)

def perl_identity(pid):
    result=subprocess.run(['/usr/bin/perl',str(root/'identity.pl'),str(pid)],capture_output=True,text=True,timeout=2)
    assert result.returncode==0,(result.stdout,result.stderr)
    count,error,unique,parent,version,parent_version=map(int,result.stdout.split())
    return dict(pid=pid,bytes=count,unique=unique,parent_unique=parent,version=version,parent_version=parent_version)

def c_identity(pid):
    value=json.loads(subprocess.check_output([str(root/'capability'),str(pid)],text=True,timeout=2))
    return dict(pid=pid,bytes=value['identity_bytes'],unique=value['unique'],parent_unique=value['parent_unique'],
        version=value['version'],parent_version=value['parent_version'])

def alive(pid):
    result=subprocess.run(['/bin/ps','-o','stat=','-p',str(pid)],capture_output=True,text=True,timeout=1)
    state=result.stdout.strip()
    return bool(state) and not state.startswith('Z')

def row(depth):
    read,write=os.pipe();gate_read,gate_write=os.pipe();stop_read,stop_write=os.pipe()
    member_pids=[];root_pid=None
    def emit(kind):
        value=dict(kind=kind,ppid=os.getppid(),**identity(os.getpid()))
        os.write(write,(json.dumps(value)+'\n').encode());return value
    def leaf():
        os.setsid();emit('leaf');os.close(write);os.close(gate_read)
        os.read(stop_read,1);os._exit(0)
    try:
        root_pid=os.fork()
        if not root_pid:
            try:
                os.close(read);os.close(gate_write);os.close(stop_write)
                emit('root');assert os.read(gate_read,1)==b'G'
                child=os.fork()
                if not child:
                    if depth==1:leaf()
                    emit('middle');grandchild=os.fork()
                    if not grandchild:leaf()
                    os._exit(0)
                if depth==2:os.waitpid(child,0)
                os._exit(0)
            except BaseException:os._exit(81)
        os.close(write);write=None;os.close(gate_read);gate_read=None;os.close(stop_read);stop_read=None
        ready,_,_=select.select([read],[],[],2);assert ready,'root manifest timeout'
        source=os.fdopen(read);read=None
        first=json.loads(source.readline());member_pids.append(first['pid'])
        root_before=identity(root_pid);assert first['unique']==root_before['unique']
        assert perl_identity(root_pid)==root_before
        assert c_identity(root_pid)==root_before
        os.write(gate_write,b'G');os.close(gate_write);gate_write=None
        records=[first]
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            ready,_,_=select.select([source],[],[],.2)
            if not ready:continue
            line=source.readline()
            if not line:break
            value=json.loads(line);records.append(value);member_pids.append(value['pid'])
        else:raise AssertionError('descendant manifest timeout')
        source.close();waited,status=os.waitpid(root_pid,0);assert status==0,status;root_pid=None
        leaf_before=next(record for record in records if record['kind']=='leaf')
        leaf_after=identity(leaf_before['pid']);assert leaf_after['bytes']==56
        assert perl_identity(leaf_before['pid'])==leaf_after
        assert c_identity(leaf_before['pid'])==leaf_after
        assert leaf_before['unique']==leaf_after['unique'] and leaf_before['parent_unique']==leaf_after['parent_unique']
        actual_parent=subprocess.run(['/bin/ps','-o','ppid=','-p',str(leaf_before['pid'])],capture_output=True,text=True,timeout=1)
        leaf_ppid=int(actual_parent.stdout.strip());assert leaf_ppid==1,leaf_ppid
        middle=next((record for record in records if record['kind']=='middle'),None)
        if middle:assert identity(middle['pid'])['bytes']!=56,'middle was not fully reaped'
        result=dict(depth=depth,root=root_before,records=records,leaf_after=leaf_after,leaf_current_ppid=leaf_ppid,
            matches_known_root=leaf_after['parent_unique']==root_before['unique'],middle_gone=middle is not None)
        print(json.dumps(result),flush=True)
        assert result['matches_known_root']==(depth==1)
        return result
    finally:
        try:os.write(stop_write,b'X')
        except (BrokenPipeError,OSError):pass
        for fd in (read,write,gate_read,gate_write,stop_read,stop_write):
            if fd is not None:
                try:os.close(fd)
                except OSError:pass
        if root_pid is not None:
            try:os.waitpid(root_pid,0)
            except ChildProcessError:pass
        deadline=time.monotonic()+2
        while any(alive(pid) for pid in member_pids) and time.monotonic()<deadline:time.sleep(.02)
        assert not [pid for pid in member_pids if alive(pid)],('surviving own fixture',member_pids)

subprocess.run(['/usr/bin/cc','-Wall','-Wextra','-Werror',str(root/'capability.c'),'-lbsm','-o',str(root/'capability')],check=True)
capability=json.loads(subprocess.check_output([str(root/'capability')],text=True,timeout=4))
print(json.dumps(dict(capability=capability)),flush=True)
assert capability['uid']!=0 and capability['new_audit_session']==-1 and capability['new_audit_session_errno']==errno.EPERM,capability
missing=identity(2147483647);assert missing['bytes']!=56,missing
results=[row(depth) for sample in range(samples) for depth in (1,2)]
(root/'result.json').write_text(json.dumps(dict(capability=capability,rows=results),indent=2))
