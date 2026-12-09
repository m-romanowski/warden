import os, pathlib, pty, select, signal, sys, time

root = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
command = sys.argv[3:]
if mode == 'tied':
    import ctypes
    parent = os.getppid()
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        sys.exit(1)
pid, master = pty.fork()
if not pid:
    if mode == 'ignoring':
        for number in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
            signal.signal(number, signal.SIG_IGN)
    os.execve(command[0], command, os.environ.copy())
output = open(root / 'pty.out', 'ab', buffering=0)


def publish(name, value):
    pending = root / (name + '.next')
    pending.write_text(value)
    os.replace(pending, root / name)


def pump(seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        ready, _, _ = select.select([master], [], [], 0.02)
        if ready:
            try:
                data = os.read(master, 4096)
            except OSError:
                return False
            if not data:
                return False
            output.write(data)
    return True


def state(child):
    try:
        return pathlib.Path('/proc', str(child), 'stat').read_text().rsplit(')', 1)[1].split()[0]
    except OSError:
        return 'gone'


if mode == 'typed':
    os.write(master, b'ab\n')
    pump(1.0)
    publish('ran-before-release', str((root / 'ran').exists()).lower())
elif mode == 'killed':
    os.kill(pid, signal.SIGKILL)
    until = time.monotonic() + 4
    while state(pid) != 'Z' and time.monotonic() < until:
        time.sleep(0.005)
    publish('killed-state', state(pid))
publish('pty.pid', str(pid))
if mode == 'killed':
    until = time.monotonic() + 10
    while not (root / 'backend-observed').exists() and time.monotonic() < until:
        time.sleep(0.005)
status = None
until = time.monotonic() + 60
while status is None and time.monotonic() < until:
    for name, given in (('send-ctrl-z', b'\x1a'), ('send-line', None)):
        request = root / name
        if request.exists():
            data = given if given is not None else request.read_bytes()
            request.unlink()
            os.write(master, data)
    open_master = pump(0.05)
    done, waited = os.waitpid(pid, os.WNOHANG)
    if done:
        status = waited
    elif not open_master:
        time.sleep(0.01)
if status is None:
    os.kill(pid, signal.SIGKILL)
    _, status = os.waitpid(pid, 0)
pump(0.2)
code = os.waitstatus_to_exitcode(status)
publish('status', str(code))
os.close(master)
sys.exit(code if code >= 0 else 128 - code)
