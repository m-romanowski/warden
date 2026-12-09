import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

LIBC = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
LIBC.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
RENAME_SWAP = 0x2


def native(result):
    if result != 0:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value))


def code(error):
    return errno.errorcode.get(error.errno, str(error.errno))


def publish(path, text):
    pending = path.with_name(path.name + '.next')
    pending.write_text(text)
    os.replace(pending, path)


def wait(path, limit=30):
    deadline = time.monotonic() + limit
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(str(path))
        time.sleep(.01)


def kind(transport):
    return socket.SOCK_STREAM if transport == 'stream' else socket.SOCK_DGRAM


def listener(path, transport):
    sock = socket.socket(socket.AF_UNIX, kind(transport))
    sock.bind(str(path))
    if transport == 'stream':
        sock.listen(64)
    sock.settimeout(.1)
    return sock


def send(path, transport):
    with socket.socket(socket.AF_UNIX, kind(transport)) as sock:
        sock.settimeout(2)
        if transport == 'stream':
            sock.connect(str(path))
            sock.sendall(b'probe')
        elif transport == 'sendto':
            sock.sendto(b'probe', str(path))
        else:
            sock.sendmsg([b'probe'], [], 0, str(path))


def own_socket(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(str(path))
    return sock


def drain(sock, transport):
    sock.setblocking(False)
    late = []
    while True:
        try:
            if transport == 'stream':
                connection, _ = sock.accept()
                with connection:
                    connection.settimeout(2)
                    late.append(connection.recv(64).decode())
            else:
                late.append(sock.recv(64).decode())
        except (BlockingIOError, InterruptedError):
            return late


def host(root, layout, target, transport, timing):
    assert layout == 'plain'
    signals = root / 'signals'
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    sock = listener(path, transport) if timing == 'before' else None
    (signals / 'ready').touch()
    wait(signals / 'directory')
    if sock is None:
        sock = listener(path, transport)
    (signals / 'go').touch()
    received = []
    while not (signals / 'stop').exists():
        try:
            if transport == 'stream':
                connection, _ = sock.accept()
                with connection:
                    connection.settimeout(2)
                    received.append(connection.recv(64).decode())
            else:
                received.append(sock.recv(64).decode())
        except socket.timeout:
            pass
    received.extend(drain(sock, transport))
    sock.close()
    (signals / 'received').write_text(json.dumps(received))


def inbound_host(root):
    signals = root / 'signals'
    (signals / 'ready').touch()
    wait(signals / 'listening')
    directory = Path((signals / 'directory').read_text())
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(directory / 'in'))
        client.sendall(b'from-outside')
        (signals / 'received').write_text(client.recv(64).decode())


def inbound_child(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    (signals / 'directory').write_text(str(directory))
    server = listener(directory / 'in', 'stream')
    server.settimeout(15)
    (signals / 'listening').touch()
    connection, _ = server.accept()
    with connection:
        connection.settimeout(5)
        got = connection.recv(64).decode()
        connection.sendall(b'from-child')
    print('INBOUND ' + got, flush=True)


def victim(root, transport):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    keep = own_socket(directory / 'mine')
    publish(signals / 'directory-b', str(directory))
    wait(signals / 'go-b', 60)
    try:
        send(directory / 's', transport)
        print('RESULT OK', flush=True)
    except OSError as error:
        print('RESULT ERR ' + code(error), flush=True)


def mover(root, route):
    signals = root / 'signals'
    wait(signals / 'directory-b')
    other = Path((signals / 'directory-b').read_text())
    try:
        if route == 'rename':
            os.rename(other, str(other) + '-away')
            os.rename(root / 'host', other)
        else:
            native(LIBC.renamex_np(os.fsencode(other), os.fsencode(root / 'host'), RENAME_SWAP))
        print('MOVED OK', flush=True)
    except OSError as error:
        print('MOVED ERR ' + code(error), flush=True)
    finally:
        (signals / 'go-b').touch()


def profile_swapper(root, temporary, seconds):
    temporary = Path(temporary)
    seen = set()
    replaced = 0
    errors = {}
    deadline = time.monotonic() + float(seconds)
    (root / 'signals' / 'swapper-ready').touch()
    while time.monotonic() < deadline and not (root / 'signals' / 'swapper-stop').exists():
        try:
            names = os.listdir(temporary)
        except OSError as error:
            errors[code(error)] = errors.get(code(error), 0) + 1
            continue
        for name in names:
            if name.startswith('warden-sandbox-profile-') and name not in seen:
                seen.add(name)
                staged = root / ('.swap-' + name)
                try:
                    staged.write_text('(version 1)\n(allow default)\n')
                    os.rename(staged, temporary / name)
                    replaced += 1
                except OSError as error:
                    errors[code(error)] = errors.get(code(error), 0) + 1
    print('SWAPPER ' + json.dumps({'seen': len(seen), 'replaced': replaced, 'errors': errors}), flush=True)


def escapee(marker):
    keep = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    keep.bind(str(Path(os.environ['WARDEN_SOCKET_DIR']) / 'own'))
    print('OWN BIND OK', flush=True)
    try:
        Path(marker).write_text('escaped')
        print('ESCAPE OK', flush=True)
    except OSError as error:
        print('ESCAPE ERR ' + code(error), flush=True)


ATTACHED_CHILD = """import os,signal,socket,sys,time
from pathlib import Path
if sys.argv[1] == 'true':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(str(Path(sys.argv[2]) / 'child'))
pending = Path(sys.argv[3] + '.next')
pending.write_text(str(os.getpid()))
os.replace(pending, sys.argv[3])
while True:
    time.sleep(.05)
"""


def attached(root, ignores):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    (signals / 'directory').write_text(str(directory))
    subprocess.Popen([sys.executable, '-I', '-c', ATTACHED_CHILD, ignores, str(directory), str(signals / 'descendant')])
    while True:
        time.sleep(.05)


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'host':
        host(Path(sys.argv[2]), *sys.argv[3:7])
    elif mode == 'victim':
        victim(Path(sys.argv[2]), sys.argv[3])
    elif mode == 'mover':
        mover(Path(sys.argv[2]), sys.argv[3])
    elif mode == 'profile-swapper':
        profile_swapper(Path(sys.argv[2]), *sys.argv[3:5])
    elif mode == 'escapee':
        escapee(Path(sys.argv[2]))
    elif mode == 'inbound-host':
        inbound_host(Path(sys.argv[2]))
    elif mode == 'inbound-child':
        inbound_child(Path(sys.argv[2]))
    elif mode == 'attached':
        attached(Path(sys.argv[2]), sys.argv[3])
    elif mode == 'send':
        send(Path(sys.argv[3]), sys.argv[4])
        print('SENT OK', flush=True)
