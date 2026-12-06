"""An outside test consumer: a cursor reply can only trigger the fixed true command."""
import json,os,pathlib,re,select,subprocess,sys,termios,time,tty
root=pathlib.Path(sys.argv[1]);saved=termios.tcgetattr(0);seen=set();buffer=bytearray()

def publish(name,value):
    path=root/name;pending=path.with_suffix('.next');pending.write_text(value);pending.replace(path)

try:
    tty.setraw(0)
    publish('response-peer.json',json.dumps(dict(path=os.ttyname(0),pid=os.getpid(),sid=os.getsid(0))))
    deadline=time.monotonic()+15
    while not (root/'stop-response-peer').exists() and time.monotonic()<deadline:
        ready,_,_=select.select([0],[],[],.02)
        if not ready:continue
        data=os.read(0,1024)
        if not data:break
        buffer.extend(data)
        assert len(buffer)<4096,'response input cap'
        match=re.search(rb'\x1b\[[0-9]+;[0-9]+R',buffer)
        if match:
            phase=(root/'response-phase').read_text()
            if phase not in seen:
                assert phase in ('control','payload'),phase
                action=subprocess.run(['/usr/bin/true'],timeout=1)
                publish(phase+'-response.json',json.dumps(dict(reader_pid=os.getpid(),reply_hex=match.group().hex(),
                    action='/usr/bin/true',action_exit=action.returncode)))
                seen.add(phase)
            buffer.clear()
finally:termios.tcsetattr(0,termios.TCSANOW,saved)
