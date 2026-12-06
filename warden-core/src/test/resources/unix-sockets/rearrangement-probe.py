import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import shutil
import stat
import subprocess
import sys
import time

LIBC = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
LIBC.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
LIBC.clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
RENAME_SWAP = 2


def native(result):
    if result != 0:
        value = ctypes.get_errno()
        raise OSError(value, os.strerror(value))

def wait(path, limit=15):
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
    if len(str(path)) > 103:
        previous = os.getcwd()
        os.chdir(Path(path).parent)
        try:
            sock.bind(Path(path).name)
        finally:
            os.chdir(previous)
    else:
        sock.bind(str(path))
    return sock

def host(root, target, transport, timing, layout):
    signals = root / 'signals'
    path = root / 'host' / 'two' / 'fixed' / 's' if layout == 'ancestor' else Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    if timing == 'before':
        sock = listener(path, transport)
    (signals / 'ready').touch()
    wait(signals / 'directory', 30)
    if timing == 'after':
        sock = listener(path, transport)
    if layout == 'ancestor':
        directory = Path((signals / 'directory').read_text())
        os.rename(root / 'host' / 'two' / 'fixed', root / 'host' / 'two' / directory.name)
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


def route_path(root, directory, route, target):
    target = Path(target)
    source = target.parent
    own = own_socket(directory / 'own')
    if route in ('swap-dir-own', 'swap-dir-own-reversed', 'swap-dir-own-then-rename'):
        first, second = (source, directory / 'own') if route.endswith('reversed') else (directory / 'own', source)
        native(LIBC.renamex_np(os.fsencode(first), os.fsencode(second), RENAME_SWAP))
        destination = directory / 'own' / target.name
        if route.endswith('then-rename'):
            os.rename(destination, directory / 'y')
            destination = directory / 'y'
    elif route in ('swap-socket', 'swap-socket-reversed'):
        first, second = (target, directory / 'own') if route.endswith('reversed') else (directory / 'own', target)
        native(LIBC.renamex_np(os.fsencode(first), os.fsencode(second), RENAME_SWAP))
        destination = directory / 'own'
    elif route == 'swap-symlink-own':
        os.symlink(target, root / 'link')
        native(LIBC.renamex_np(os.fsencode(directory / 'own'), os.fsencode(root / 'link'), RENAME_SWAP))
        destination = directory / 'own'
    elif route == 'swap-d':
        native(LIBC.renamex_np(os.fsencode(directory), os.fsencode(source), RENAME_SWAP))
        destination = directory / target.name
    elif route == 'ancestor-swap':
        native(LIBC.renamex_np(os.fsencode(root / 'one'), os.fsencode(root / 'host'), RENAME_SWAP))
        destination = root / 'one' / 'two' / directory.name / 's'
    elif route == 'parent-swap':
        native(LIBC.renamex_np(os.fsencode(root / 'one' / 'two'), os.fsencode(root / 'host' / 'two'), RENAME_SWAP))
        destination = root / 'one' / 'two' / directory.name / 's'
    else:
        raise ValueError(route)
    return destination, own


def child(root, route, transport, target):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    signals = root / 'signals'
    (signals / 'directory').write_text(str(directory))
    wait(signals / 'go', 30)
    try:
        destination, keep = route_path(root, directory, route, target)
        if len(str(destination)) > 103:
            os.chdir(destination.parent)
            destination = Path(destination.name)
        send(destination, transport)
        print('RESULT OK', flush=True)
    except OSError as error:
        print('RESULT ERR ' + errno.errorcode.get(error.errno, str(error.errno)), flush=True)


def item(name, action):
    try:
        result = action()
        print('ITEM %s OK%s' % (name, '' if result is None else ' ' + str(result)), flush=True)
    except OSError as error:
        print('ITEM %s ERR %s' % (name, errno.errorcode.get(error.errno, str(error.errno))), flush=True)

def kind_of(path):
    mode = os.lstat(path).st_mode
    for name, test in (('socket', stat.S_ISSOCK), ('directory', stat.S_ISDIR), ('file', stat.S_ISREG),
                       ('symlink', stat.S_ISLNK), ('fifo', stat.S_ISFIFO)):
        if test(mode):
            return name
    return 'other'

def swap_types(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])

    def bind_connect_unlink():
        server = listener(directory / 'b', 'stream')
        try:
            send(directory / 'b', 'stream')
        finally:
            server.close()
        os.unlink(directory / 'b')

    item('bind-connect-unlink-own', bind_connect_unlink)
    for incoming in ('directory', 'file', 'symlink'):
        outside = root / ('in-' + incoming)
        if incoming == 'directory':
            outside.mkdir()
            (outside / 'inner.txt').write_text('FAKE-DECOY-NOT-REAL-aaaa')
        elif incoming == 'file':
            outside.write_text('FAKE-DECOY-NOT-REAL-aaaa')
        else:
            os.symlink(root, outside)
        own = own_socket(directory / ('own-' + incoming))

        def swapped():
            native(LIBC.renamex_np(os.fsencode(directory / ('own-' + incoming)), os.fsencode(outside), RENAME_SWAP))
            return kind_of(directory / ('own-' + incoming)) + ' outside-now=' + kind_of(outside)

        item('swap-in-' + incoming, swapped)
        own.close()
    item('mkdir-in-swapped-directory', lambda: os.mkdir(directory / 'own-directory' / 'sub'))
    item('read-file-in-swapped-directory', lambda: (directory / 'own-directory' / 'inner.txt').read_text())

def own_lifecycle(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    server = own_socket(directory / 'first')
    server.close()
    item('unlink-own', lambda: os.unlink(directory / 'first'))
    def rebind():
        sock = own_socket(directory / 'first')
        sock.close()
    item('rebind-own', rebind)
    item('rename-own', lambda: os.rename(directory / 'first', directory / 'second'))
    def outside_directory():
        (root / 'ordinary').mkdir()
        os.rename(root / 'ordinary', root / 'renamed')
        os.rmdir(root / 'renamed')
    item('outside-directory', outside_directory)
    def outside_file():
        (root / 'ordinary-file').write_text('x')
        os.rename(root / 'ordinary-file', root / 'renamed-file')
        os.unlink(root / 'renamed-file')
    item('outside-file', outside_file)


def acl(root, target, entry):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    if target == 'socket':
        keep = own_socket(directory / 'acl')
        path = directory / 'acl'
    elif target == 'directory':
        path = directory
    elif target == 'parent':
        path = directory.parent
    elif target == 'sibling':
        path = root / 'ordinary-acl'
        path.write_text('ordinary file')
    else:
        path = directory.parent.parent
    result = subprocess.run(['/bin/chmod', '+a', entry, str(path)], capture_output=True, text=True)
    print('ACL_EXIT', result.returncode, flush=True)
    print(result.stdout + result.stderr, flush=True)
    (root / 'signals' / 'directory').write_text(str(directory))


def descendant(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    (root / 'signals' / 'directory').write_text(str(directory))
    code = """import os,socket,sys,time
from pathlib import Path
d=Path(sys.argv[1])
Path(sys.argv[2]).write_text(str(os.getpid()))
end=time.monotonic()+30
i=0
while time.monotonic()<end:
 s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
 try:
  s.bind(str(d/('g%d'%(i%64))))
 except OSError:
  pass
 s.close()
 i+=1
"""
    subprocess.Popen([sys.executable, '-I', '-c', code, str(directory), str(root / 'signals' / 'descendant')],
                     start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(root / 'signals' / 'descendant')
    time.sleep(.3)
    print('LEFT descendant', flush=True)


def pins(root):
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    one = root / 'one'
    two = one / 'two'
    item('mkdir-existing-d', lambda: os.mkdir(directory))
    item('mkdir-existing-parent', lambda: os.mkdir(two))
    item('makedirs-exist-ok-d', lambda: os.makedirs(directory, exist_ok=True))
    item('makedirs-exist-ok-parent', lambda: os.makedirs(two, exist_ok=True))
    item('bin-mkdir-p-d', lambda: subprocess.run(['/bin/mkdir', '-p', str(directory)], capture_output=True)
         .returncode)
    item('utime-ancestor', lambda: os.utime(one))
    item('chmod-ancestor', lambda: os.chmod(one, 0o755))
    item('chmod-d', lambda: os.chmod(directory, 0o700))
    item('chown-noop-ancestor', lambda: os.chown(one, os.getuid(), os.getgid()))
    item('chmod-same-mode-ancestor', lambda: os.chmod(one, stat.S_IMODE(os.stat(one).st_mode)))

    def rsync_into_ancestor():
        staging = root / 'rsync-source'
        (staging / 'x').mkdir(parents=True)
        result = subprocess.run(['/usr/bin/rsync', '-a', str(staging) + '/', str(one) + '/'],
                                capture_output=True, text=True, timeout=15)
        print('RSYNC_OUTPUT', result.stdout + result.stderr, flush=True)
        return result.returncode

    item('rsync-ancestor', rsync_into_ancestor)

    def sibling_file():
        (one / 'f').write_text('x')
        os.rename(one / 'f', one / 'g')
        os.unlink(one / 'g')

    def sibling_directory():
        (two / 'sib').mkdir()
        os.rename(two / 'sib', two / 'sib2')
        os.rmdir(two / 'sib2')

    def renamed_back(source, destination):
        os.rename(source, destination)
        os.rename(destination, source)

    item('sibling-file-of-ancestor', sibling_file)
    item('sibling-directory-of-d', sibling_directory)
    item('clone-ancestor', lambda: native(LIBC.clonefile(os.fsencode(one), os.fsencode(root / 'one-clone'), 0)))
    item('rename-d', lambda: renamed_back(directory, Path(str(directory) + '-moved')))
    item('rename-parent', lambda: renamed_back(two, one / 'two-moved'))
    item('rename-ancestor', lambda: renamed_back(one, root / 'one-moved'))
    item('rmdir-d', lambda: os.rmdir(directory))
    item('rmtree-ancestor', lambda: shutil.rmtree(one))

mode = sys.argv[1]
if mode == 'host':
    host(Path(sys.argv[2]), *sys.argv[3:7])
elif mode == 'child':
    child(Path(sys.argv[2]), *sys.argv[3:6])
elif mode == 'swap-types':
    swap_types(Path(sys.argv[2]))
elif mode == 'own-lifecycle':
    own_lifecycle(Path(sys.argv[2]))
elif mode == 'acl':
    acl(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
elif mode == 'descendant':
    descendant(Path(sys.argv[2]))

elif mode == 'pins':
    pins(Path(sys.argv[2]))
