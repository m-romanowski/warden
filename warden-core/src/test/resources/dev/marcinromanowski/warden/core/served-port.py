import errno, pathlib, socket, subprocess, sys, threading

port = int(sys.argv[1])
if sys.argv[2] == 'child':
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=5) as connection:
            connection.sendall(b'child\n')
            with connection.makefile('rb') as answer:
                print('CHILD LINE', answer.readline().decode().strip(), flush=True)
    except OSError as error:
        print('CHILD ERR', errno.errorcode.get(error.errno, type(error).__name__), flush=True)
    sys.exit(0)

outside = threading.Event()
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(('127.0.0.1', port))
listener.listen(32)

def serve(connection):
    with connection:
        with connection.makefile('rb') as request:
            caller = request.readline()
            if caller:
                connection.sendall(b'served\n')
                if caller == b'outside\n' and request.readline() == b'received\n':
                    outside.set()

def accept():
    while True:
        connection, address = listener.accept()
        threading.Thread(target=serve, args=(connection,), daemon=True).start()

threading.Thread(target=accept, daemon=True).start()
pathlib.Path('ready').write_text('ready')
subprocess.run([sys.executable, '-I', __file__, str(port), 'child'], check=True, timeout=10)
if not outside.wait(20):
    raise TimeoutError('outside caller did not reach the server')
