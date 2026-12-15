import os,pathlib,pty,select,sys,time
root=pathlib.Path(sys.argv[1]);command=sys.argv[2:]
pid,master=pty.fork()
if not pid:os.execv(command[0],command)
pending=root/'pty-hold.pid.next';pending.write_text(str(pid));pending.replace(root/'pty-hold.pid')
output=bytearray();status=None;readable=True
while status is None:
 if readable and select.select([master],[],[],.05)[0]:
  try:
   data=os.read(master,65536)
   readable=bool(data);output.extend(data)
  except OSError:readable=False
 elif not readable:time.sleep(.05)
 waited,code=os.waitpid(pid,os.WNOHANG)
 if waited:status=code
(root/'pty-hold-output').write_bytes(output)
sys.exit(os.waitstatus_to_exitcode(status))
