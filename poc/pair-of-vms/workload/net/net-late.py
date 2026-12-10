# PROTOTYPE (egress broker): send HTTP or a TLS ClientHello late, to probe for a raw relay.
# usage: net-late.py http|tls host port [greeting]
# Connect, then wait 1 s (or read the server's greeting line), then speak. Prints the status line,
# or the error that ended the connection.
import socket, ssl, sys, time

mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
greeting = len(sys.argv) > 4
sock = socket.create_connection((host, port), timeout=15)
if greeting:
    print("greeting:", sock.recv(256).split(b"\r\n")[0].decode(errors="replace"))
else:
    time.sleep(1)
try:
    if mode == "tls":
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    sock.sendall(f"GET /late-{mode} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    reply = sock.recv(256)
    print("reply:", reply.split(b"\r\n")[0].decode(errors="replace") if reply else "connection closed, no reply")
except OSError as error:
    print("refused:", type(error).__name__, error)
    sys.exit(1)
