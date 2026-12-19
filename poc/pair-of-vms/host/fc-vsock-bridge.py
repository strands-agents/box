#!/usr/bin/env python3
"""PROTOTYPE (Firecracker): join a guest's vsock port to another guest's vsock port, on the host.

Firecracker has no VM-to-VM vsock. A guest connecting to CID 2 port P makes Firecracker connect to
the host Unix socket <its uds>_P; a host process reaches a guest's listener by connecting to that
guest's uds and writing "CONNECT P\\n" (Firecracker answers "OK <n>\\n"). This bridge listens on
LISTEN and, for each connection, opens TARGET_UDS + CONNECT PORT and copies bytes both ways.
With libkrun the two VMMs met at one Unix socket and the host copied nothing; here it does.

Usage: fc-vsock-bridge.py LISTEN_PATH TARGET_UDS PORT [LISTEN_PATH TARGET_UDS PORT]...
"""
import os, socket, sys, threading


def pump(a, b):
    try:
        while True:
            d = a.recv(1 << 16)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def connect(uds, port):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(uds)
    s.sendall(b"CONNECT %d\n" % port)
    line = b""
    while not line.endswith(b"\n") and len(line) < 64:
        c = s.recv(1)
        if not c:
            raise OSError("closed during CONNECT")
        line += c
    if not line.startswith(b"OK "):
        raise OSError("CONNECT %d: %r" % (port, line))
    return s


def serve(listen, uds, port):
    try:
        os.unlink(listen)
    except FileNotFoundError:
        pass
    ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ls.bind(listen)
    ls.listen(64)
    while True:
        c, _ = ls.accept()
        try:
            t = connect(uds, port)
        except OSError as e:
            print("bridge %s -> %s:%d: %s" % (listen, uds, port, e), file=sys.stderr, flush=True)
            c.close()
            continue
        threading.Thread(target=pump, args=(c, t), daemon=True).start()
        threading.Thread(target=pump, args=(t, c), daemon=True).start()


a = sys.argv[1:]
if not a or len(a) % 3:
    sys.exit(__doc__)
ts = [threading.Thread(target=serve, args=(a[i], a[i + 1], int(a[i + 2])), daemon=True) for i in range(0, len(a), 3)]
for t in ts:
    t.start()
for t in ts:
    t.join()
