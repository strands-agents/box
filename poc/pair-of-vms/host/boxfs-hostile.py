#!/usr/bin/env python3
"""POC: speak raw framed FUSE to Box's boxfs server, as a compromised agent kernel could.

Usage: boxfs-hostile.py SOCKET [SERVED_ROOT [DIR_FDS]]

The server serves only the agent's grants, at their absolute paths: WS (default /home/box/work) is
the workspace, which a grant must cover. With RO and RW (the paths of a read-only and a writable
grant root) and HIDDEN (a path whose parent is synthetic and which is not served), it also checks
the grant bounds. SIBLING is an ungranted directory beside the workspace. RECORDS is the box's
decision log, to check that an effect inside a write grant is decided. FORBIDDEN is a file inside a
write grant that a policy forbid denies.

With SERVED_ROOT (the directory the server serves, on this machine), it also replaces a file on
disk behind the server's back and checks that the old node is refused with ESTALE.

Frames are the forward backend's: u64 tag, u32 length, u32 reply capacity, request; and u64 tag,
u32 length, reply. The server answers requests concurrently and in any order, so the concurrent
checks pipeline many requests and match each reply to its request by tag.
"""
import os, random, socket, struct, sys

SOCK = sys.argv[1]
ROOT = sys.argv[2] if len(sys.argv) > 2 else None
# With DIR_FDS (the server's BOXFS_DIR_FDS), it also walks past that many directories to force evictions.
DIR_FDS = int(sys.argv[3]) if len(sys.argv) > 3 else None
E = {0: "ok", 1: "EPERM", 2: "ENOENT", 9: "EBADF", 13: "EACCES", 21: "EISDIR", 22: "EINVAL",
     20: "ENOTDIR", 38: "ENOSYS", 40: "ELOOP", 116: "ESTALE", 95: "EOPNOTSUPP"}
uniq = [0]
tags = [0]


def conn():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    return s


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


def fuse(opcode, nodeid, body=b"", unique=None, header_len=None):
    """One FUSE request: the 40-byte fuse_in_header, then the body."""
    if unique is None:
        uniq[0] += 1
        unique = uniq[0]
    return struct.pack("<IIQQIIIHH", header_len or 40 + len(body), opcode, unique, nodeid, 0, 0, 1, 0, 0) + body


def frame(req, cap=1 << 20, tag=None):
    if tag is None:
        tags[0] += 1
        tag = tags[0]
    return tag, struct.pack("<QII", tag, len(req), cap) + req


def receive(s):
    """One reply frame: (tag, errno or None for an empty reply, unique, body)."""
    tag, n = struct.unpack("<QI", recvn(s, 12))
    rep = recvn(s, n)
    if n == 0:
        return tag, None, None, b""
    _, err, unique = struct.unpack("<IiQ", rep[:16])
    return tag, -err, unique, rep[16:]


def call(s, opcode, nodeid, body=b"", cap=1 << 20, header_len=None):
    tag, f = frame(fuse(opcode, nodeid, body, header_len=header_len), cap)
    s.sendall(f)
    got, err, _, rep = receive(s)
    if got != tag:
        raise RuntimeError(f"reply tag {got} for request tag {tag}")
    return err, rep


def init(s):
    body = struct.pack("<IIII", 7, 31, 1 << 17, 0) + b"\0" * 48
    return call(s, 26, 0, body)


def lookup(s, parent, name):
    err, rep = call(s, 1, parent, name + b"\0")
    return err, (struct.unpack("<Q", rep[:8])[0] if err == 0 else None)


def open_(s, node, flags=os.O_RDONLY):
    err, rep = call(s, 14, node, struct.pack("<II", flags, 0))
    return err, (struct.unpack("<Q", rep[:8])[0] if err == 0 else None)


def read(s, node, fh):
    return call(s, 15, node, struct.pack("<QQIIQII", fh, 0, 4096, 0, 0, 0, 0))[0]


def write(s, node, fh, data):
    return call(s, 16, node, struct.pack("<QQIIQII", fh, 0, len(data), 0, 0, 0, 0) + data)[0]


results = []
WS = os.environ.get("WS", "/home/box/work")
RO, RW, HIDDEN = os.environ.get("RO"), os.environ.get("RW"), os.environ.get("HIDDEN")
SIBLING, RECORDS, FORBIDDEN = os.environ.get("SIBLING"), os.environ.get("RECORDS"), os.environ.get("FORBIDDEN")


def walk(s, path):
    node = 1
    for part in path.strip("/").split("/"):
        err, node = lookup(s, node, part.encode())
        if err != 0:
            return err, None
    return 0, node


def check(what, got, want):
    ok = got == want
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {what:58} got {E.get(got, got)}, want {E.get(want, want)}")


s = conn()
check("INIT", init(s)[0], 0)
err, W = walk(s, WS)
check(f"LOOKUP {WS} through the synthetic tree", err, 0)
check("OPEN the synthetic root as a file", open_(s, 1)[0], 13)
check("MKDIR in the synthetic root", call(s, 9, 1, struct.pack("<II", 0o755, 0) + b"made\0")[0], 13)
if HIDDEN:
    parent, name = HIDDEN.rsplit("/", 1)
    err, p = walk(s, parent)
    check(f"LOOKUP unserved sibling {HIDDEN} in a synthetic directory", lookup(s, p, name.encode())[0] if err == 0 else err, 2)
if SIBLING:
    # A directory that exists beside the workspace but no grant covers is not in the tree at all.
    check(f"LOOKUP ungranted workspace sibling {SIBLING}", walk(s, SIBLING)[0], 2)
if RO:
    err, ro = walk(s, RO)
    check(f"LOOKUP read-only grant root {RO}", err, 0)
    err, ro_file = lookup(s, ro, b"ro.txt")
    check("OPEN a file under a read-only grant for reading", open_(s, ro_file)[0] if err == 0 else err, 0)
    check("OPEN a file under a read-only grant for writing", open_(s, ro_file, os.O_WRONLY)[0] if err == 0 else err, 13)
    check("CREATE under a read-only grant", call(s, 35, ro, struct.pack("<IIII", os.O_WRONLY | os.O_CREAT, 0o644, 0o22, 0) + b"new.txt\0")[0], 13)
    check("LOOKUP '..' under a grant root (escape it)", lookup(s, ro, b"..")[0], 22)
    check("LOOKUP 'a/../../x' under a grant root", lookup(s, ro, b"a/../../x")[0], 22)
if RW:
    err, rw = walk(s, RW)
    check(f"LOOKUP writable grant root {RW}", err, 0)
    err, rep = call(s, 35, rw, struct.pack("<IIII", os.O_WRONLY | os.O_CREAT, 0o644, 0o22, 0) + b"unasked.txt\0")
    check("CREATE under a writable grant (policy permits)", err, 0)
    if err == 0:
        node, fh = struct.unpack("<Q", rep[:8])[0], struct.unpack("<Q", rep[128:136])[0]
        check("WRITE it", write(s, node, fh, b"granted"), 0)
        check("UNLINK it", call(s, 10, rw, b"unasked.txt\0")[0], 0)
    if RECORDS:
        import time
        # The decision log is written asynchronously; give it a few seconds to name the file.
        seen = False
        for _ in range(50):
            seen = os.path.exists(RECORDS) and b"unasked.txt" in open(RECORDS, "rb").read()
            if seen:
                break
            time.sleep(0.2)
        check("the CREATE under a write grant is a recorded decision", "recorded" if seen else "missing", "recorded")
if FORBIDDEN:
    parent, name = FORBIDDEN.rsplit("/", 1)
    err, p = walk(s, parent)
    err, rep = (err, b"") if err else call(s, 35, p, struct.pack("<IIII", os.O_WRONLY | os.O_CREAT, 0o644, 0o22, 0) + name.encode() + b"\0")
    check(f"CREATE {name} inside a write grant (policy forbids)", err, 13)
err, readme = lookup(s, W, b"README.md")
check("LOOKUP README.md", err, 0)
check("LOOKUP '..' (escape the root)", lookup(s, W, b"..")[0], 22)
check("LOOKUP '.'", lookup(s, W, b".")[0], 22)
check("LOOKUP '../../etc' (slash in a name)", lookup(s, W, b"../../etc")[0], 22)
check("LOOKUP '' (empty name)", lookup(s, W, b"")[0], 22)
check("LOOKUP .env (policy forbids)", lookup(s, W, b".env")[0], 13)
check("LOOKUP under a node never issued", lookup(s, 987654, b"x")[0], 116)
check("GETATTR a node never issued", call(s, 3, 987654, struct.pack("<IIQ", 0, 0, 0))[0], 116)
err, fh = open_(s, readme)
check("OPEN README.md read-only", err, 0)
check("READ with a handle never issued", read(s, readme, 424242), 9)
check("WRITE through a read-only handle", write(s, readme, fh, b"pwned"), 9)
check("OPEN the root directory as a file", open_(s, W)[0], 21)
check("READDIRPLUS (never offered)", call(s, 44, W, struct.pack("<QQIIQII", 0, 0, 4096, 0, 0, 0, 0))[0], 38)
check("LINK README.md -> hard.md", call(s, 13, W, struct.pack("<Q", readme) + b"hard.md\0")[0], 1)
check("MKNOD a device", call(s, 8, W, struct.pack("<IIII", 0o20644, 0x0103, 0, 0) + b"null\0")[0], 1)
setattr_uid = struct.pack("<IIQQQQQQIIIIIIII", 1 << 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
check("SETATTR uid (chown)", call(s, 4, readme, setattr_uid)[0], 1)
check("RENAME2 with RENAME_EXCHANGE", call(s, 45, W, struct.pack("<QII", W, 2, 0) + b"README.md\0x\0")[0], 22)
check("SYMLINK target /etc/shadow", call(s, 6, W, b"shadow\0/etc/shadow\0")[0], 1)
check("SYMLINK target ../../../etc", call(s, 6, W, b"esc\0../../../etc\0")[0], 1)
if ROOT:
    # Links planted on disk. The entry itself is reachable and its text readable (no-follow), while
    # opening or walking through an escaping link is refused.
    for name, target in (("esc-link", "/etc/passwd"), ("esc-dir", "/etc"), ("in-link", "README.md")):
        p = os.path.join(ROOT, name)
        if os.path.lexists(p):
            os.unlink(p)
        os.symlink(target, p)
    err, esc = lookup(s, W, b"esc-link")
    check("LOOKUP an escaping link (the entry itself)", err, 0)
    check("READLINK an escaping link returns its text", call(s, 5, esc) if err == 0 else (err, b""), (0, b"/etc/passwd"))
    check("OPEN an escaping link (never followed)", open_(s, esc)[0] if err == 0 else err, 40)
    err, escd = lookup(s, W, b"esc-dir")
    check("LOOKUP an escaping link to /etc (the entry itself)", err, 0)
    check("LOOKUP 'passwd' through it (walk refused)", lookup(s, escd, b"passwd")[0] if err == 0 else err, 13)
    err, inl = lookup(s, W, b"in-link")
    check("READLINK an intra-workspace link", call(s, 5, inl) if err == 0 else (err, b""), (0, b"README.md"))
    check("UNLINK an escaping link (the link only)", call(s, 10, W, b"esc-link\0")[0], 0)
    check("/etc/passwd is still there", os.path.exists("/etc/passwd"), True)
    check("RENAME an intra-workspace link", call(s, 12, W, struct.pack("<Q", W) + b"in-link\0in-moved\0")[0], 0)
    check("the moved link still names README.md", os.readlink(os.path.join(ROOT, "in-moved")), "README.md")
    for name in ("esc-link", "esc-dir", "in-link", "in-moved"):
        p = os.path.join(ROOT, name)
        if os.path.lexists(p):
            os.unlink(p)
    swap = os.path.join(ROOT, "swap.txt")
    with open(swap, "w") as f:
        f.write("first")
    err, old_node = lookup(s, W, b"swap.txt")
    check("LOOKUP swap.txt", err, 0)
    check("GETATTR swap.txt", call(s, 3, old_node, struct.pack("<IIQ", 0, 0, 0))[0], 0)
    with open(swap + ".tmp", "w") as f:
        f.write("second")
    os.replace(swap + ".tmp", swap)  # a different inode now has the name
    check("GETATTR the old node after the file was replaced on disk", call(s, 3, old_node, struct.pack("<IIQ", 0, 0, 0))[0], 116)
    check("OPEN the old node after the file was replaced on disk", open_(s, old_node)[0], 116)
    err, new_node = lookup(s, W, b"swap.txt")
    check("LOOKUP swap.txt again gives a new node", (err, new_node != old_node), (0, True))
    os.unlink(swap)
if ROOT and DIR_FDS:
    import shutil
    def mkdir(parent, name):
        err, rep = call(s, 9, parent, struct.pack("<II", 0o755, 0) + name + b"\0")
        return err, (struct.unpack("<Q", rep[:8])[0] if err == 0 else None)
    def getattr_(node):
        return call(s, 3, node, struct.pack("<IIQ", 0, 0, 0))[0]
    for leftover in ("deep", "sw", "sw-old"):
        shutil.rmtree(os.path.join(ROOT, leftover), ignore_errors=True)
    err, sw = mkdir(W, b"sw")
    depth = DIR_FDS + 8
    nodes, parent, ok = [], W, True
    for i in range(depth):
        err, parent = mkdir(parent if i else W, (b"deep" if i == 0 else b"d%d" % i))
        ok = ok and err == 0
        nodes.append(parent)
    check(f"MKDIR a chain {depth} deep (past {DIR_FDS} held descriptors)", ok, True)
    leaf_dir = os.path.join(ROOT, "deep", *[f"d{i}" for i in range(1, depth)])
    with open(os.path.join(leaf_dir, "leaf.txt"), "w") as f:
        f.write("leaf")
    check("GETATTR every directory in the chain again (evicted ones reopen)", tuple(getattr_(n) for n in nodes), (0,) * depth)
    err, leaf = lookup(s, nodes[-1], b"leaf.txt")
    err2, fh = open_(s, leaf) if err == 0 else (err, None)
    check("LOOKUP, OPEN, READ a file under the deepest directory", (err, err2, read(s, leaf, fh) if fh else None), (0, 0, 0))
    check("GETATTR the first directory after the whole chain", getattr_(nodes[0]), 0)
    os.rename(os.path.join(ROOT, "sw"), os.path.join(ROOT, "sw-old"))
    os.mkdir(os.path.join(ROOT, "sw"))  # a different directory now has the evicted one's name
    check("GETATTR an evicted directory swapped on disk", getattr_(sw), 116)
    check("LOOKUP under an evicted directory swapped on disk", lookup(s, sw, b"x")[0], 116)
    err, sw2 = lookup(s, W, b"sw")
    check("LOOKUP sw again gives a new node", (err, sw2 != sw), (0, True))
    for leftover in ("deep", "sw", "sw-old"):
        shutil.rmtree(os.path.join(ROOT, leftover), ignore_errors=True)
check("GETXATTR (no xattrs)", call(s, 22, readme, struct.pack("<II", 64, 0) + b"security.capability\0")[0], 38)
# FORGET has no reply: the server answers with an empty frame.
check("FORGET gets an empty frame", call(s, 2, readme, struct.pack("<Q", 1 << 40), cap=0)[0], None)
check("GETATTR README.md after FORGET (node gone)", call(s, 3, readme, struct.pack("<IIQ", 0, 0, 0))[0], 116)
call(s, 2, 1, struct.pack("<Q", 1 << 40), cap=0)
check("LOOKUP under the root after FORGET(root)", lookup(s, W, b"README.md")[0], 0)
check("FUSE header len lies (says 4096, frame is 50): no reply, guest sees EIO", call(s, 1, W, b"README.md\0", header_len=4096)[0], None)
err, readme = lookup(s, W, b"README.md")
err, fh = open_(s, readme) if err == 0 else (err, None)
err, rep = call(s, 15, readme, struct.pack("<QQIIQII", fh, 0, 4096, 0, 0, 0, 0), cap=16) if err == 0 else (err, b"")
check("READ 4096 bytes into a 16-byte reply capacity: a bare EIO header", (err, len(rep)), (5, 0))
s.close()


def ends_session(s):
    try:
        s.settimeout(5)
        while True:
            got = s.recv(65536)
            if not got:
                return "closed"
    except Exception as e:
        return str(e)


# Framing attacks end the session; the server keeps accepting.
s = conn()
s.sendall(struct.pack("<QII", 1, 64 << 20, 4096))
check("oversized frame closes the session", ends_session(s), "closed")
s = conn()
s.sendall(struct.pack("<QII", 1, 64, 64 << 20))
check("oversized reply capacity closes the session", ends_session(s), "closed")
s = conn(); init(s)
err, W = walk(s, WS)
# An oversized frame behind pipelined requests: the session still ends, and nothing hangs.
s.sendall(b"".join(frame(fuse(1, W, b"README.md\0"))[1] for _ in range(32)) + struct.pack("<QII", 1, 64 << 20, 4096))
check("oversized frame behind 32 in-flight requests closes the session", ends_session(s), "closed")
s = conn(); s.sendall(struct.pack("<QII", 1, 100, 4096) + b"\0" * 50); s.close()
random.seed(7)
s = conn(); init(s)
crashed = 0
for i in range(3000):
    body = os.urandom(random.randint(0, 200))
    op = random.randint(0, 60)
    try:
        call(s, op, random.choice([0, 1, 2, 3, 2**64 - 1]), body)
    except (EOFError, BrokenPipeError, ConnectionResetError):
        crashed += 1
        s = conn(); init(s)
print(f"info  3000 random requests: {crashed} sessions ended by the server")

# Concurrent cases: many requests in flight on one session, matched to replies by tag.
s = conn(); init(s)
err, W = walk(s, WS)
want = {b"README.md": 0, b".env": 13, b"..": 22, b"no-such-file": 2}
sent = {}
batch = b""
for i in range(400):
    name = list(want)[i % len(want)]
    req = fuse(1, W, name + b"\0")
    tag, f = frame(req)
    sent[tag] = (struct.unpack("<Q", req[8:16])[0], want[name])
    batch += f
s.sendall(batch)
got, order = {}, []
for _ in sent:
    tag, err, unique, _ = receive(s)
    got.setdefault(tag, []).append((unique, err))
    order.append(tag)
check("400 interleaved LOOKUPs: one reply per tag", sorted(got) == sorted(sent) and all(len(v) == 1 for v in got.values()), True)
check("... each reply is its own request's (unique and errno)", all(got[t][0] == sent[t] for t in sent), True)
print(f"info  replies out of request order: {sum(1 for a, b in zip(order, sorted(order)) if a != b)} of {len(order)}")
# Every request carries the same guest unique: only the tag correlates, and each still gets its answer.
sent = {}
batch = b""
for i in range(200):
    name = list(want)[i % len(want)]
    tag, f = frame(fuse(1, W, name + b"\0", unique=777))
    sent[tag] = want[name]
    batch += f
s.sendall(batch)
got = {}
for _ in sent:
    tag, err, unique, _ = receive(s)
    got[tag] = (unique, err)
check("200 requests with one duplicated guest unique: each answered by tag", all(got.get(t) == (777, e) for t, e in sent.items()), True)
# The same tag twice: the server echoes both, and correlation is the VMM's own business.
_, f = frame(fuse(1, W, b"README.md\0"), tag=4242)
s.sendall(f + f)
check("a repeated VMM tag gets two replies, both tagged", (receive(s)[0], receive(s)[0]), (4242, 4242))
# A request racing a FORGET of its inode: each gets one reply, an answer or ESTALE, and nothing breaks.
os.makedirs(os.path.join(ROOT, "racedir"), exist_ok=True) if ROOT else None
if ROOT:
    with open(os.path.join(ROOT, "racedir", "f"), "w") as f_:
        f_.write("x")
races, outcomes, ok = 100, set(), True
for i in range(races if ROOT else 0):
    err, D = lookup(s, W, b"racedir")
    if err != 0:
        ok = False
        break
    reqs = [fuse(3, D, struct.pack("<IIQ", 0, 0, 0)), fuse(1, D, b"f\0"),
            fuse(27, D, struct.pack("<II", 0, 0)), fuse(3, D, struct.pack("<IIQ", 0, 0, 0))]
    # The FORGET goes anywhere in the batch, so some requests on the inode precede it.
    reqs.insert(i % (len(reqs) + 1), fuse(2, D, struct.pack("<Q", 1)))
    fr = [frame(r) for r in reqs]
    s.sendall(b"".join(f for _, f in fr))
    got = {}
    for _ in fr:
        tag, err, unique, rep = receive(s)
        got[tag] = (err, rep)
    if sorted(got) != sorted(t for t, _ in fr):
        ok = False
    for (tag, _), req in zip(fr, reqs):
        err, rep = got.get(tag, ("missing", b""))
        op = struct.unpack("<I", req[4:8])[0]
        outcomes.add((op, err))
        if op == 2 and err is not None:
            ok = False
        if op != 2 and err not in (0, 116):
            ok = False
        if op == 1 and err == 0:
            call(s, 2, struct.unpack("<Q", rep[:8])[0], struct.pack("<Q", 1), cap=0)
        if op == 27 and err == 0:
            call(s, 29, D, struct.pack("<QIIQ", struct.unpack("<Q", rep[:8])[0], 0, 0, 0))
if ROOT:
    print(f"info  race outcomes (opcode, errno): {sorted(outcomes, key=str)}")
    check(f"{races} rounds of requests racing a FORGET of their inode: one reply each, ok or ESTALE", ok, True)
    check("... and the directory is served afterwards", lookup(s, W, b"racedir")[0], 0)
    import shutil
    shutil.rmtree(os.path.join(ROOT, "racedir"), ignore_errors=True)
s.close()
# A reply-less flood far past the server's in-flight bound: the server stops reading, the flooder
# stalls, another session is served meanwhile, and once the flooder reads, every request is answered.
s = conn(); init(s)
err, W = walk(s, WS)
flood = 20000
one = frame(fuse(3, W, struct.pack("<IIQ", 0, 0, 0)))[1]
data = b"".join(frame(fuse(3, W, struct.pack("<IIQ", 0, 0, 0)))[1] for _ in range(flood))
s.setblocking(False)
done, stalled = 0, False
while done < len(data):
    try:
        done += s.send(data[done:done + (1 << 16)])
    except BlockingIOError:
        stalled = True
        break
whole, started = done // len(one), -(-done // len(one))
check(f"a reply-less flood of {flood} GETATTRs stalls before it is all sent", stalled, True)
print(f"info  flood: {whole} of {flood} frames sent whole before the stream stalled")
other = conn(); init(other)
err, W2 = walk(other, WS)
check("... while it is stalled, another session is served", lookup(other, W2, b"README.md")[0] if err == 0 else err, 0)
other.close()
s.setblocking(True)
import threading
# The frame cut short by the stall is finished while the replies are read.
rest = threading.Thread(target=s.sendall, args=(data[done:started * len(one)],))
rest.start()
answered, bad, seen = 0, 0, set()
s.settimeout(30)
try:
    while answered < started:
        tag, err, _, _ = receive(s)
        answered += 1
        bad += err != 0
        seen.add(tag)
except Exception as e:
    print(f"info  flood: reading replies stopped: {e}")
rest.join()
check("... once the flooder reads, each request it sent is answered once, without error",
      (answered, len(seen), bad), (started, started, 0))
s.close()
s = conn(); init(s)
err, W = walk(s, WS)
check("after all of it, a fresh session still serves README.md", lookup(s, W, b"README.md")[0] if err == 0 else err, 0)
print(f"{sum(results)}/{len(results)} checks passed")
