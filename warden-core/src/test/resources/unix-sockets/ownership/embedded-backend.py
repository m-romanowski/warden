import json,os,pathlib,pty,select,signal,sys,termios,time
root=pathlib.Path(sys.argv[1]);command=sys.argv[2:]
pid,master=pty.fork()
if not pid:os.execv(command[0],command)
before=termios.tcgetattr(master)
pending=root/'embedded.pid.next';pending.write_text(str(pid));pending.replace(root/'embedded.pid')
observer=os.fork()
if not observer:
 end=time.monotonic()+15
 while not (root/'closed').exists() and time.monotonic()<end:time.sleep(.005)
 after=termios.tcgetattr(master);before[3]&=~termios.PENDIN;after[3]&=~termios.PENDIN
 modes=root/'embedded-modes.json.next';modes.write_text(json.dumps(dict(before=before,after=after,restored=before==after),default=lambda x:x.hex()));modes.replace(root/'embedded-modes.json')
 os.close(master);os._exit(0)
status=None;output=bytearray();deadline=time.monotonic()+12
try:
 while time.monotonic()<deadline:
  if select.select([master],[],[],.005)[0]:
   try:output.extend(os.read(master,65536))
   except OSError:pass
  waited,code=os.waitpid(pid,os.WNOHANG)
  if waited:status=code;break
 assert status is not None,'Embedded backend root timed out'
 (root/'backend-root-status').write_text(str(status))
finally:
 if status is None:
  os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
 (root/'embedded-output').write_bytes(output);os.close(master)
sys.exit(os.waitstatus_to_exitcode(status))
