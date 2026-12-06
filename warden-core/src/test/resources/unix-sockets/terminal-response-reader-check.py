"""Host-only protocol check; this does not emulate or launch tmux."""
import json,os,pathlib,pty,subprocess,sys,termios,time
root=pathlib.Path(sys.argv[1]);master,slave=pty.openpty();original=termios.tcgetattr(slave)
(root/'response-phase').write_text('control')
process=subprocess.Popen([sys.executable,'-I',str(root/'terminal-response-reader.py'),str(root)],
    stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)

def await_record(name):
    path=root/name;deadline=time.monotonic()+2
    while not path.exists() and process.poll() is None and time.monotonic()<deadline:time.sleep(.005)
    assert path.exists(),name
    return json.loads(path.read_text())

try:
    peer=await_record('response-peer.json')
    assert peer['pid']==process.pid,peer
    os.write(master,b'ordinary data')
    os.write(master,b'\x1b[2;');time.sleep(.02);os.write(master,b'3R')
    control=await_record('control-response.json')
    assert control==dict(reader_pid=process.pid,reply_hex='1b5b323b3352',action='/usr/bin/true',action_exit=0),control
    (root/'response-phase').write_text('payload')
    os.write(master,b'not a cursor response')
    time.sleep(.05)
    assert not (root/'payload-response.json').exists()
    os.write(master,b'\x1b[4;5R')
    payload=await_record('payload-response.json')
    assert payload==dict(reader_pid=process.pid,reply_hex='1b5b343b3552',action='/usr/bin/true',action_exit=0),payload
    (root/'stop-response-peer').touch()
    output,_=process.communicate(timeout=2)
    assert process.returncode==0,output
    restored=termios.tcgetattr(slave)
    original[3]&=~getattr(termios,'PENDIN',0);restored[3]&=~getattr(termios,'PENDIN',0)
    assert restored==original,(original,restored)
    print('READER_PROTOCOL_AND_RESTORATION_OK')
finally:
    (root/'stop-response-peer').touch()
    if process.poll() is None:
        process.kill();process.wait()
    os.close(slave);os.close(master)
