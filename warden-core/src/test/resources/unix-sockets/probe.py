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


def wait(path):
    deadline = time.monotonic() + 15
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(str(path))
        time.sleep(.01)


def native(result):
    if result != 0:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value))


def listener(path, transport):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if transport == 'stream' else socket.SOCK_DGRAM)
    sock.bind(str(path))
    if transport == 'stream':
        sock.listen(8)
    sock.settimeout(.1)
    return sock


def send(path, transport):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if transport == 'stream' else socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        if transport == 'stream':
            sock.connect(str(path))
            sock.sendall(b'probe')
        elif transport == 'sendto':
            sock.sendto(b'probe', str(path))
        else:
            sock.sendmsg([b'probe'], [], 0, str(path))


def host(root, route, transport, timing):
    signals = root / 'signals'
    source = root / 'host'
    source.mkdir()
    path = source / 's'
    if route == 'ancestor':
        (source / 'two' / 'fixed').mkdir(parents=True)
        path = source / 'two' / 'fixed' / 's'
    if timing == 'before':
        sock = listener(path, transport)
    (signals / 'ready').touch()
    wait(signals / 'directory')
    directory = Path((signals / 'directory').read_text())
    if timing == 'after':
        sock = listener(path, transport)
    if route == 'ancestor':
        os.rename(source / 'two' / 'fixed', source / 'two' / directory.name)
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
    sock.setblocking(False)
    while True:
        try:
            if transport == 'stream':
                connection, _ = sock.accept()
                with connection:
                    connection.settimeout(2)
                    received.append(connection.recv(64).decode())
            else:
                received.append(sock.recv(64).decode())
        except BlockingIOError:
            break
    sock.close()
    (signals / 'received').write_text(json.dumps(received))


def route_path(root, directory, route, transport):
    source = root / 'host'
    path = source / 's'
    destination = directory / 'a'
    if route == 'absolute' or route == 'deep':
        return path
    if route == 'readonly':
        return path
    if route == 'relative':
        os.chdir(root)
        return Path('host/s')
    if route == 'dotdot':
        return directory / os.path.relpath(path, directory)
    if route == 'vol':
        status = path.stat()
        return Path('/.vol/%d/%d' % (status.st_dev, status.st_ino))
    if route == 'symlink':
        os.symlink(path, destination)
    elif route == 'hardlink':
        os.link(path, destination)
    elif route == 'rename':
        os.rename(path, destination)
    elif route == 'directory-rename':
        os.rename(source, destination)
        return destination / 's'
    elif route == 'directory-swap':
        os.rename(directory, str(directory) + '-away')
        os.rename(source, directory)
        return directory / 's'
    elif route == 'ancestor':
        os.rename(root / 'one', root / 'away')
        os.rename(source, root / 'one')
        return root / 'one' / 'two' / directory.name / 's'
    elif route == 'exchange':
        own = listener(destination, transport)
        try:
            native(LIBC.exchangedata(os.fsencode(path), os.fsencode(destination), 0))
        finally:
            own.close()
    elif route == 'clone':
        native(LIBC.clonefile(os.fsencode(path), os.fsencode(destination), 0))
    elif route == 'linkat':
        link = root / 'source-link'
        os.symlink(path, link)
        native(LIBC.linkat(-2, os.fsencode(link), -2, os.fsencode(destination), 0x40))
    elif route == 'unlink':
        os.unlink(path)
        return None
    else:
        raise ValueError(route)
    return destination


def child(root, route, transport):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    (signals / 'directory').write_text(str(directory))
    wait(signals / 'go')
    try:
        path = route_path(root, directory, route, transport)
        if path is not None:
            send(path, transport)
        print('RESULT OK', flush=True)
    except OSError as error:
        print('RESULT ERR ' + errno.errorcode.get(error.errno, str(error.errno)), flush=True)


def own(directory):
    for transport in ('stream', 'sendto', 'sendmsg'):
        path = directory / transport
        server = listener(path, transport)
        send(path, transport)
        if transport == 'stream':
            connection, _ = server.accept()
            with connection:
                assert connection.recv(64) == b'probe'
        else:
            assert server.recv(64) == b'probe'
        server.close()
        print('OWN ' + transport)
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        left, right = socket.socketpair(socket.AF_UNIX, kind)
        with left, right:
            left.send(b'pair')
            assert right.recv(4) == b'pair'
    left, right = socket.socketpair()
    with left, right:
        subprocess.run([sys.executable, '-I', '-c',
                        "import socket,sys;socket.socket(fileno=int(sys.argv[1])).sendall(b'child')",
                        str(right.fileno())], pass_fds=[right.fileno()], check=True, timeout=5)
        left.settimeout(5)
        assert left.recv(5) == b'child'
    print('SOCKETPAIR OK')


def planted_host(root):
    signals = root / 'signals'
    (signals / 'ready').touch()
    wait(signals / 'directory')
    directory = Path((signals / 'directory').read_text())
    server = listener(directory / 'planted', 'stream')
    outside = listener(root / 'outside', 'stream')
    (signals / 'go').touch()
    server.settimeout(10)
    connection, _ = server.accept()
    with connection:
        assert connection.recv(64) == b'probe'
    wait(signals / 'receiver')
    with socket.socket(socket.AF_UNIX) as channel:
        channel.connect(str(directory / 'receiver'))
        with socket.socket(socket.AF_UNIX) as passed:
            passed.connect(str(root / 'outside'))
            socket.send_fds(channel, [b'fd'], [passed.fileno()])
    outside.settimeout(10)
    connection, _ = outside.accept()
    with connection:
        connection.settimeout(5)
        assert connection.recv(64) == b'passed'
    (signals / 'received').write_text('planted and passed')


def planted_child(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    (signals / 'directory').write_text(str(directory))
    wait(signals / 'go')
    send(directory / 'planted', 'stream')
    channel = listener(directory / 'receiver', 'stream')
    channel.settimeout(10)
    (signals / 'receiver').touch()
    connection, _ = channel.accept()
    with connection:
        _, descriptors, _, _ = socket.recv_fds(connection, 8, 1)
        with socket.socket(fileno=descriptors[0]) as passed:
            passed.sendall(b'passed')
    print('PLANTED OK\nPASSED OK')


def bench(directory):
    path = directory / 'bench'
    server = listener(path, 'stream')
    count = 400
    started = time.perf_counter_ns()
    for _ in range(count):
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            accepted, _ = server.accept()
            accepted.close()
    print('CONNECT_NS', (time.perf_counter_ns() - started) // count)
    server.close()


def network(root, port):
    from urllib.parse import urlparse
    proxy = urlparse(os.environ['HTTP_PROXY'])
    with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as connection:
        connection.sendall(b'CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n')
        print('PROXY', connection.recv(256).decode().splitlines()[0], flush=True)
    with socket.create_server(('127.0.0.1', port)) as server:
        server.settimeout(10)
        (root / 'signals' / 'network-ready').touch()
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            connection.sendall(connection.recv(4))
    print('CONTROL OK')


mode = sys.argv[1]
if mode == 'host':
    host(Path(sys.argv[2]), *sys.argv[3:6])
elif mode == 'child':
    child(Path(sys.argv[2]), *sys.argv[3:5])
elif mode == 'own':
    own(Path(os.environ['WARDEN_SOCKET_DIR']))
elif mode == 'planted-host':
    planted_host(Path(sys.argv[2]))
elif mode == 'planted-child':
    planted_child(Path(sys.argv[2]))
elif mode == 'bench':
    bench(Path(os.environ['WARDEN_SOCKET_DIR']))

elif mode == 'network':
    network(Path(sys.argv[2]), int(sys.argv[3]))
