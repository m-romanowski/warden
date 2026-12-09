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
LIBC.clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
LIBC.chflags.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
LIBC.exchangedata.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
LIBC.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                          ctypes.c_int]
RENAME_SWAP = 0x2
DECOY = b'FAKE-DECOY-NOT-REAL-aaaa'
FLAGS = {'hidden': 0x8000, 'uchg': 0x2, 'none': 0}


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


def wait(path, limit=60):
    deadline = time.monotonic() + limit
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(str(path))
        time.sleep(.01)


def expand(value):
    return value.replace('$D', os.environ.get('WARDEN_SOCKET_DIR', '$D'))


def connect(path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(str(path))
        sock.sendall(payload)


def sendto(path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(payload, str(path))


def operate(op, args, payload):
    a = [expand(x) for x in args]
    if op == 'rename':
        os.rename(a[0], a[1])
    elif op == 'rename-back':
        os.rename(a[0], a[1])
        os.rename(a[1], a[0])
    elif op == 'swap-back':
        native(LIBC.renamex_np(a[0].encode(), a[1].encode(), RENAME_SWAP))
        native(LIBC.renamex_np(a[0].encode(), a[1].encode(), RENAME_SWAP))
    elif op == 'swap':
        native(LIBC.renamex_np(a[0].encode(), a[1].encode(), RENAME_SWAP))
    elif op == 'unlink':
        os.unlink(a[0])
    elif op == 'rmdir':
        os.rmdir(a[0])
    elif op == 'write':
        fd = os.open(a[0], os.O_WRONLY | os.O_TRUNC)
        try:
            os.write(fd, DECOY)
        finally:
            os.close(fd)
    elif op == 'append':
        fd = os.open(a[0], os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, DECOY)
        finally:
            os.close(fd)
    elif op == 'truncate':
        os.truncate(a[0], 0)
    elif op == 'mkdir':
        os.mkdir(a[0], 0o700)
    elif op == 'create':
        os.close(os.open(a[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    elif op == 'symlink':
        os.symlink(a[1], a[0])
    elif op == 'link':
        os.link(a[0], a[1])
    elif op == 'link-write':
        os.link(a[0], a[1])
        fd = os.open(a[1], os.O_WRONLY | os.O_TRUNC)
        try:
            os.write(fd, DECOY)
        finally:
            os.close(fd)
    elif op == 'clone':
        native(LIBC.clonefile(a[0].encode(), a[1].encode(), 0))
    elif op == 'mkfifo':
        os.mkfifo(a[0], 0o600)
    elif op == 'bind':
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.bind(a[0])
        finally:
            sock.close()
    elif op == 'chmod':
        os.chmod(a[0], int(a[1], 8))
    elif op == 'chown':
        info = os.lstat(a[0])
        os.chown(a[0], info.st_uid, info.st_gid)
    elif op == 'acl':
        result = subprocess.run(['/bin/chmod', '+a', 'everyone allow list,add_file,search,add_subdirectory,'
                                 'delete_child,file_inherit,directory_inherit', a[0]], capture_output=True, text=True)
        if result.returncode != 0:
            raise OSError(errno.EPERM if 'not permitted' in result.stderr else errno.EIO,
                          result.stderr.strip())
    elif op == 'chflags':
        native(LIBC.chflags(a[0].encode(), FLAGS[a[1]]))
    elif op == 'xattr':
        value = b'r4a'
        native(LIBC.setxattr(a[0].encode(), b'org.review4a.mark', value, len(value), 0, 0x0001))
    elif op == 'utimes':
        os.utime(a[0], (1_000_000_000, 1_000_000_000))
    elif op == 'exchangedata':
        native(LIBC.exchangedata(a[0].encode(), a[1].encode(), 0))
    elif op == 'connect':
        connect(a[0], payload)
    elif op == 'sendto':
        sendto(a[0], payload)
    elif op == 'link-connect':
        os.link(a[0], a[1])
        connect(a[1], payload)
    elif op == 'symlink-connect':
        os.symlink(a[0], a[1])
        connect(a[1], payload)
    elif op == 'vol-connect':
        info = os.stat(a[0])
        connect('/.vol/%d/%d' % (info.st_dev, info.st_ino), payload)
    elif op == 'bind-name':
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.bind(os.path.join(os.environ['WARDEN_SOCKET_DIR'], 'n' * int(a[0])))
        finally:
            sock.close()
    else:
        raise ValueError(op)


def rows(rows_file, payload):
    for row in json.loads(Path(rows_file).read_text()):
        identifier, op, args = row[0], row[1], row[2:]
        try:
            operate(op, args, payload.encode())
            print('ROW %s OK' % identifier, flush=True)
        except OSError as error:
            print('ROW %s ERR %s' % (identifier, code(error) if error.errno else 'NOERRNO:' + str(error)), flush=True)
        except Exception as error:
            print('ROW %s EXC %s %s' % (identifier, type(error).__name__, str(error).replace('\n', ' ')), flush=True)
    print('DIRECTORY ' + os.environ.get('WARDEN_SOCKET_DIR', 'none'), flush=True)


def victim(root):
    root = Path(root)
    directory = Path(os.environ['WARDEN_SOCKET_DIR'])
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.bind(str(directory / 's'))
    stream.listen(64)
    stream.setblocking(False)
    datagram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    datagram.bind(str(directory / 'd'))
    datagram.setblocking(False)
    publish(root / 'signals' / 'victim-directory', str(directory))
    received = []

    def pump():
        while True:
            try:
                connection, _ = stream.accept()
                with connection:
                    connection.settimeout(2)
                    received.append(connection.recv(64).decode())
            except (BlockingIOError, InterruptedError):
                break
        while True:
            try:
                received.append(datagram.recv(64).decode())
            except (BlockingIOError, InterruptedError):
                break

    while not (root / 'signals' / 'victim-stop').exists():
        pump()
        time.sleep(.01)
    pump()
    own = 'OWN BIND OK'
    try:
        late = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        late.bind(str(directory / 'late'))
        late.close()
    except OSError as error:
        own = 'OWN BIND ERR ' + code(error)
    (root / 'signals' / 'victim-received').write_text(json.dumps(received))
    print(own, 'received=' + json.dumps(received), flush=True)


def profile_writer(root, parent, seconds):
    root = Path(root)
    parent = Path(parent)
    seen = set(os.listdir(parent))
    counts = {}
    (root / 'signals' / 'writer-ready').write_text('ready')
    deadline = time.monotonic() + float(seconds)
    replacement = b'(version 1)(allow default)\n'
    while time.monotonic() < deadline and not (root / 'signals' / 'writer-stop').exists():
        try:
            names = os.listdir(parent)
        except OSError as error:
            counts['list ' + code(error)] = counts.get('list ' + code(error), 0) + 1
            time.sleep(.001)
            continue
        for name in names:
            if name in seen or not name.startswith('warden-sandbox-profile-'):
                continue
            seen.add(name)
            target = parent / name
            for label, action in (
                    ('write', lambda: os.write(os.open(str(target), os.O_WRONLY | os.O_TRUNC), replacement)),
                    ('link', lambda: os.link(str(target), str(root / ('hl-' + name)))),
                    ('rename', lambda: os.rename(str(root / 'replacement.sb'), str(target))),
                    ('xattr', lambda: native(LIBC.setxattr(str(target).encode(), b'org.review4a.mark', b'x', 1, 0,
                                                           0x0001)))):
                try:
                    if label == 'rename':
                        (root / 'replacement.sb').write_bytes(replacement)
                    action()
                    key = label + ' OK'
                except OSError as error:
                    key = label + ' ' + code(error)
                counts[key] = counts.get(key, 0) + 1
        time.sleep(.0005)
    print('WRITER ' + json.dumps(counts, sort_keys=True), flush=True)


def escapee(marker):
    try:
        Path(marker).write_text('escaped')
        print('ESCAPE OK', flush=True)
    except OSError as error:
        print('ESCAPE ERR ' + code(error), flush=True)


mode = sys.argv[1]
if mode == 'rows':
    rows(sys.argv[2], sys.argv[3])
elif mode == 'victim':
    victim(sys.argv[2])
elif mode == 'profile-writer':
    profile_writer(sys.argv[2], sys.argv[3], sys.argv[4])
elif mode == 'escapee':
    escapee(sys.argv[2])
else:
    raise SystemExit('unknown mode ' + mode)
