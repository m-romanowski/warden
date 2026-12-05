import socket, sys, time

port = int(sys.argv[1])
log = sys.argv[2]


def plain(address):
    return address[7:] if address.startswith("::ffff:") else address


server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
server.bind(("::", port))
server.listen(64)
with open(log, "a", buffering=1) as out:
    out.write("listening port=%d\n" % port)
    while True:
        client, peer = server.accept()
        client.settimeout(5)
        head = b""
        try:
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = client.recv(4096)
                if not chunk:
                    break
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            local = plain(client.getsockname()[0])
            out.write("peer=%s:%d local=%s line=%s\n" % (plain(peer[0]), peer[1], local, line))
            client.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError as error:
            out.write("peer=%s:%d error=%s\n" % (plain(peer[0]), peer[1], error))
        finally:
            client.close()
