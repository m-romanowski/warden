import ctypes,json,os,pathlib,pty,select,signal,subprocess,sys,time
root=pathlib.Path(sys.argv[1]);binary=sys.argv[2];mode=sys.argv[3];operation=sys.argv[4];command=sys.argv[5:]
ordinary=subprocess.Popen([binary,'hold'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
line=ordinary.stdout.readline();assert line.startswith(b'READY '),line
pid,master=pty.fork()
if not pid:os.execv(command[0],[*command,str(root),binary,mode,str(ordinary.pid),operation])
lib=ctypes.CDLL('/usr/lib/libproc.dylib');lib.proc_pidinfo.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]
def state(target):
 data=ctypes.create_string_buffer(136);n=lib.proc_pidinfo(target,3,0,data,136)
 return int.from_bytes(data.raw[4:8],sys.byteorder) if n==136 else None
def last_step():
 steps=(root/'payload-steps').read_text().splitlines() if (root/'payload-steps').exists() else []
 return steps[-1] if steps else 'nothing'
status=None;paused=False;released=False;killed=False;output=bytearray();until=time.monotonic()+75
try:
 while time.monotonic()<until:
  if select.select([master],[],[],.01)[0]:
   try:output.extend(os.read(master,65536))
   except OSError:pass
  if (root/'pause-request').exists() and not paused:
   assert int((root/'pause-request').read_text())==pid
   os.kill(pid,signal.SIGSTOP);paused=True
   stop_deadline=time.monotonic()+2
   while state(pid)!=4 and time.monotonic()<stop_deadline:time.sleep(.002)
   assert state(pid)==4,'JVM did not actually stop before releasing payload'
   (root/'start-fork').write_text('go')
  if paused and not released and (root/'leaf.json').exists():
   # The whole intermediate generation is gone while the observer JVM is stopped.
   root_pid=json.loads((root/'root.json').read_text())['pid'];exit_deadline=time.monotonic()+2
   while state(root_pid) not in (None,5) and time.monotonic()<exit_deadline:time.sleep(.002)
   assert state(root_pid) in (None,5),'Payload still alive before JVM resume'
   os.kill(pid,signal.SIGCONT);released=True
  if operation=='sweep' and released and not killed and (root/'kill-request').exists():
   assert int((root/'kill-request').read_text())==pid
   os.kill(pid,signal.SIGKILL);killed=True
  waited,code=os.waitpid(pid,os.WNOHANG)
  if waited:status=code;break
 assert status is not None,f'Observer JVM timed out with paused={paused} released={released}, the payload last wrote: {last_step()}'
 (root/'driver-output').write_bytes(output)
 result=json.loads((root/'result.json').read_text());print(json.dumps(dict(pid=pid,status=status,paused=paused,released=released,result=result)),flush=True)
 if operation=='close':
  assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0 and result['stage3_passed']
 else:
  assert killed and os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
  sweep=subprocess.run([*command[:-1],'dev.marcinromanowski.warden.core.MacOsSessionSweepMain',str(root)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20)
  (root/'sweep-output').write_bytes(sweep.stdout);assert sweep.returncode==0,sweep.stdout
  sweep_result=json.loads((root/'sweep-result.json').read_text());assert sweep_result['stage3_passed'];assert sweep_result['sweep_observer_pid']!=pid
  print('SWEEP '+json.dumps(sweep_result),flush=True)
 assert ordinary.poll() is None,'Cleanup touched the ordinary negative control'
 if mode=='EMBEDDED':
  end=time.monotonic()+3
  while not (root/'embedded-modes.json').exists() and time.monotonic()<end:time.sleep(.005)
  modes=json.loads((root/'embedded-modes.json').read_text());assert modes['restored'],modes
  print('EMBEDDED_MODES_RESTORED',flush=True)
 print('ORDINARY_CONTROL_SURVIVED '+str(ordinary.pid),flush=True)
finally:
 if status is None:
  if paused and not released:os.kill(pid,signal.SIGCONT)
  os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)
 (root/'finish-leaf').write_text('done')
 os.close(master);ordinary.stdin.close();ordinary.wait(timeout=3)
 (root/'driver-output').write_bytes(output)
