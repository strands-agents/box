# POC: concurrent virtio-fs requests through the forwarder and boxfs

**Question.** Concurrent file operations in the agent VM ran one at a time. The libkrun forward backend sent one FUSE request, waited for its reply, then took the next, and boxfs served its one connection on one thread. 8 parallel small-file writers ran at the speed of 1, about 200 create+write+unlink/s. Can requests pipeline end to end, so independent ones are served in parallel, with every security property kept?

**Answer.** Yes, and it helps, but less than hoped. The pipe is now concurrent end to end, and every functional suite gives the same results as before.

- **Writers in their own directories:** 207 → 503 ops/s at 8 to 16 processes (2.4x).
- **Cold small-file readers:** 860 → 1,317 files/s (1.5x).
- **Writers sharing one directory:** no change, about 193 ops/s. The guest kernel holds the parent directory's lock across each CREATE and UNLINK, so they serialize before they reach the device.
- **The ceiling:** about 500 ops/s, because every policy decision goes through one Dogwood engine mutex. With the trusted VM at 8 vCPUs instead of 4, writers reached only 530 to 542 ops/s.
- **The cost:** one sequential open+read+close got 7–18% slower (701 → 825 µs at TTL 1 s), from the extra thread hand-offs.

This is prototype code on branch `feature/vmfs-poc`.

## Design

```text
 guest kernel ── one request virtqueue ──► libkrun forward backend ──── Unix socket / vsock ────► boxfs (trusted VM)
                 (up to 1024 chains)        queue worker: pop chain,                               reader thread: frame in,
                 hiprio queue (FORGET)        copy readable part, tag it,                            take an in-flight slot
                                              record writable regions,      ◄── tagged replies ──  8 workers: decode, decide,
                                              write the frame                    in any order        act, write the reply whole
                                            reply thread: read the reply,
                                              check tag and length, copy it
                                              into the chain, eventfd ──► worker: add_used, interrupt
```

### Frame format

Both directions are little-endian.

| Direction | Header | Body |
|---|---|---|
| VMM → boxfs | `u64` tag, `u32` request length, `u32` reply capacity | the request bytes |
| boxfs → VMM | `u64` tag, `u32` reply length | the reply bytes |

- **The tag is the VMM's own counter,** never the guest's FUSE `unique`. A guest that repeats or forges uniques can't make one reply complete another request's descriptor chain. boxfs echoes the tag back and never interprets it.
- **Lengths come from the descriptor chain,** as before, never from the guest's FUSE header.
- **The VMM still decodes no FUSE.** Every request gets exactly one reply frame, FORGET included, so the VMM needs no table of FUSE opcodes.

### Forwarder (libkrun patch: 462 lines changed, 282 of them in `forward.rs`)

- **Submitting a chain.** The queue worker copies the chain's readable part, validates its writable part with `Writer::new` and records those regions. It enters the tag in the pending table before sending, so even a fast reply finds it, and then writes the frame.
- **Bound.** At most 256 chains are outstanding (`MAX_IN_FLIGHT`). At the bound, the worker puts the chain back (`undo_pop`) and takes no more until a completion frees a slot. Notifications stay off until then, so it doesn't spin.
- **Replies.** A separate reply thread reads each frame and removes the pending entry for its tag. It writes at most that entry's capacity into the recorded regions with `GuestMemoryMmap::write_slice`. It then queues `(queue, head, len)` and signals an eventfd; the queue worker does `add_used` and raises the interrupt, so the virtqueue keeps a single owner.
- **No deadlock.** Because replies are drained on their own thread, a server that has stopped reading can't deadlock against a VMM that is blocked writing.
- **Fail closed.** Any of these fails every outstanding chain with a 0-length reply, so the guest sees EIO, and shuts the socket down:
  - an unknown or repeated tag;
  - a reply longer than its chain's capacity;
  - a short read;
  - a write error.

  From then on, every new request fails the same way at once, as before.
- **Multiqueue: skipped.** libkrun advertises `num_request_queues = 1`, and the guest driver uses what the device advertises. The guest kernel (libkrunfw 5.6.2, Linux 6.12.109) can spread several request queues across vCPUs, but only if the device offers them. One queue already carries many in-flight requests from different processes; the old bottleneck was the device answering one at a time. The remaining limits are the guest's directory lock and Box's policy lock, and more queues would change neither.
- **Checks.** `cargo check` and `cargo clippy -p krun-devices` are clean for `aarch64-apple-darwin` and for Linux. The patch applies cleanly to a pristine 1.19.8 checkout.

### boxfs (`crates/box/src/run/broker/boxfs/mod.rs`, `fs.rs`)

**Bounded pipeline**
- The reader thread takes an in-flight slot before reading each frame (`BOXFS_IN_FLIGHT`, default 64) and releases it only after that request's reply is written.
- Past the bound, the reader stops reading. A client that never reads replies stalls only itself, and Box's memory stays bounded at about 64 request buffers.
- Requests run on a pool of worker threads (`BOXFS_WORKERS`, default 8). Each worker has its own reply buffer, and replies are written whole under one writer lock.

**Ordering rules**
- `INIT` is served on the reader thread, and nothing after it is read until it is answered. Before the first `INIT`, requests are served one at a time, as before.
- A later `INIT` or `DESTROY` waits until it is the only request in flight.
- `FORGET` and `BATCH_FORGET` are served on the reader thread, in stream order.
- Everything else goes to the pool. Requests the guest issues concurrently are independent under FUSE semantics: the kernel holds an inode while a request on it is in flight, and holds directory locks across namespace changes.

**Places that assumed one session thread, now fixed**
- **Walking to an inode (`node()`).** It no longer assumes the inode table is unchanged between its two locks. Each name it opens is checked against the recorded identity `(dev, ino)`, and `cache()` keeps nothing for a node that is gone. A concurrent rename, forget or eviction costs that request an `ESTALE`, never an effect on a different inode.
- **FORGET racing an in-flight request.** The request keeps the descriptor it already holds, so its effect lands on the inode it resolved. A child it enters under the forgotten parent can't be walked again (`ESTALE`). Inode numbers are never reused.
- **rename.** It now updates the table for the inode it finds at the new name after the rename, not the one it saw at the old name before the decision.
- **create.**
  - It passes `O_CREAT` only when the policy decision included creating the file. If a concurrent request removed the name in between, the open fails instead of creating a file no decision covered.
  - `O_EXCL` on an existing name still gives `EEXIST`.
- **Policy runtime and tracing.** The runtime is now one shared multi-thread Tokio runtime instead of a per-session current-thread one. `BOXFS_TRACE` counters are shared, so per-request policy time is approximate under concurrency.

**Unchanged:** identity checks (`ESTALE`), the reach floor, one policy decision per effect, the refusal of files with more than one link, no-follow symlink handling, grant ceilings, and the synthetic directory tree, which never changes after startup.

**History stays consistent**
- Dogwood takes its engine mutex for each submission, so concurrent decisions are serialized into one history with monotonic offsets.
- Pending outcomes are flushed under their own lock before the next decision.
- In the parbench run, the decision log has exactly one `fs:write` per CREATE and MKDIR (7,801 + 34 = 7,835) and one `fs:delete` per UNLINK and RMDIR (7,835). These are the same counts as before the change.

## Results

All runs are on the c7g.metal test host. Both VMs have 4 vCPUs, the workspace is on tmpfs in the trusted VM, and the cache TTL is 1 s unless stated. "Before" is the e4df463e build of Box with the earlier patch; "after" is this commit.

### parbench (`workload/parbench.c`, 100 ops per process)

Writers are create+write+unlink per second; readers are open+read+close per second, after the TTL has expired.

| | P=1 | P=2 | P=4 | P=8 | P=16 |
|---|---|---|---|---|---|
| Writers, own directories, before | 205 | 223 | 224 | 222 | 220 |
| Writers, own directories, **after** | 207 | 335 | 467 | **493** | **503** |
| Writers, own directories, after, trusted VM at 8 vCPUs | 200 | 352 | 496 | 542 | 530 |
| Writers, one shared directory, before | 216 | 201 | 193 | 191 | 194 |
| Writers, one shared directory, after | 208 | 198 | 193 | 191 | 191 |
| Readers, 1,600 files of 4 KiB, before | 799 | 867 | 866 | 861 | 859 |
| Readers, 1,600 files of 4 KiB, **after** | 698 | 1,052 | 1,248 | **1,317** | 1,294 |

| One 256 MiB file, 1 MiB at a time | Before | After |
|---|---|---|
| Sequential write | 343 MB/s | 346 MB/s |
| Sequential read | 888 MB/s | 951 MB/s |

- **Why writers stop at about 500 ops/s.** In the `BOXFS_TRACE` table, policy time summed across concurrent workers rose from 785 µs to 7.5 ms per UNLINK, and from 1.8 ms to 13 ms per CREATE. Requests queue on the Dogwood engine lock. Doubling the trusted VM's CPUs barely moved the plateau, so the limit is that lock, not CPU.
- **Why writers sharing a directory don't improve.** The guest kernel takes the parent's lock exclusively for create and unlink, so these never reach the device concurrently. That is how FUSE works in the guest, not a property of this pipe.
- **Why one reader got slower** (799 → 698 files/s): the hand-off latency described below.

### Suites

| Check | Before | After |
|---|---|---|
| Hostile client against native Box (`boxfs-native-grants.sh`, `BOXFS_DIR_FDS=4`) | 66/66, old client | **78/78**: the 66 checks on the new framing, plus 12 concurrent ones |
| `boxfs.sh` at TTL 1 s and TTL 0 | baseline | **same results on every line** |
| `coherence.sh` | baseline | **same results on every line** |
| `boxfs.sh` latency at TTL 1 s: open+read+close / stat | 701 / 25 µs | 825 / 26 µs |
| `boxfs.sh` latency at TTL 0: open+read+close / stat | 2,435 / 1,304 µs | 2,619 / 1,376 µs |
| `boxfs.sh` 64 MiB `dd` write | 435 MB/s | 421 MB/s |

The 12 new hostile checks:
- **Frame bounds:**
  - a reply capacity above the maximum ends the session;
  - an oversized frame behind 32 in-flight requests ends the session without hanging;
  - a READ of 4,096 bytes with a 16-byte reply capacity gets a bare EIO header, never more than 16 bytes.
- **Correlation:**
  - 400 interleaved LOOKUPs get exactly one reply per tag, each carrying its own request's unique and errno. 391 of the 400 came back out of request order.
  - 200 requests that all share one guest unique are each answered correctly by tag.
  - A repeated VMM tag gets two replies, both tagged.
- **Forget races:**
  - 100 rounds of GETATTR, LOOKUP, OPENDIR and GETATTR racing a FORGET of the same directory, with the FORGET at every position in the batch, get one reply each, either success or `ESTALE`. Both outcomes occurred.
  - Afterwards the directory is served normally.
- **Flood:**
  - 20,000 GETATTRs sent without reading any reply stalled after 3,238 frames.
  - During the stall, another session was served.
  - Once the flooder read, every request it had sent was answered once, without error.

The 3,000-frame random fuzz pass ended no session.

### Workload

| | Before (`sbx-smoke`, `sbx-claude`) | After (`conc-smoke`, `conc-claude`) |
|---|---|---|
| `wl-smoke.sh` (OCI agent image, tools in the agent VM) | 11/11 `exit=0` | **11/11 `exit=0`**, 53 s wall |
| Claude session task | Done | **Done.** Both features added, `cargo test` and `jest` (169/169) pass, both commits made, `COMMIT_EDITMSG` read back through the mount |
| Turns / wall / cost | 55 / 335 s / $0.84 | 68 / 281 s / $1.03 |
| Tool errors | 3, all the known heredoc bug | 6: 2 heredoc bug, 2 policy default-deny on Shell writes to `/tmp`, 2 Grep tool not in the session. None from boxfs |
| boxfs request failures or session errors | 0 | 0 |
| Decisions | 92,333 | 42,253 |

The turn count, cost and decision count are session noise. This session took a different path: it tried Grep, wrote commit messages to `/tmp`, and didn't walk `node_modules`. Wall time fell by 54 s with more turns, but one session each is not a speed measurement.

### Local checks

- `cargo build`, `cargo clippy --all-targets` and `cargo fmt --check` with `-p strands-box --all-features` are clean, with 0 owned warnings. The containment crate's existing macOS warnings are not owned here.
- `cargo test -p strands-box --all-features --no-fail-fast`: 2,048 passed, 0 failed, 7 ignored, no `skipping:` lines.
- There are 7 new unit tests:
  - **The session, against a fake filesystem:**
    - replies carry the VMM tag and come back as requests finish, including with a duplicated guest unique;
    - nothing after INIT is served before INIT is answered;
    - the reader stops at its in-flight bound, shown by a FORGET it doesn't read;
    - 4 slow requests on 4 workers take one request's time;
    - an oversized frame ends the session.
  - **`PolicyFs`:**
    - a request keeps its descriptor when its inode is forgotten, a child under the forgotten parent can't be walked, and a forgotten directory is never cached again;
    - 8 threads of concurrent lookups, getattrs, renames and forgets leave the inode table consistent: only the root left, no dangling entries, and no file lost.

## Reproduce

```sh
# Host: libkrun with the patch, built with the features krun-launch needs.
cd ~/libkrun && git apply libkrun-forward.patch && make BLK=1 NET=1
# Box: release build with all features, copied into both trusted-VM rootfs.
cargo build --release -p strands-box --all-features --bin strands-box
gcc -O2 -static -o parbench workload/parbench.c   # copy it to the agent rootfs /poc, with wl-parbench.sh
~/wl-run.sh new-parbench /poc/wl-parbench.sh      # POLICY_CPUS=8 for the 8-vCPU row
BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/pair-run.sh /poc/boxfs.sh   # also TTL 0, and coherence.sh
~/boxfs-native-grants.sh                           # hostile client against native Box
~/oci-wl.sh conc-smoke /usr/bin/bash /poc/wl-smoke.sh; ~/oci-claude.sh conc-claude
python3 host/claude-summary.py ~/wl-out/conc-claude/claude.jsonl
```

The previous builds are kept on the host as `libkrun.so.1.19.8.prev-e4df463e` and `box.prev-e4df463e`. The host is left running, with no SG or IAM changes.

## Open gaps

1. **The policy lock is now the ceiling.** Every decision serializes on one Dogwood engine mutex. Lifting the 500 ops/s plateau needs work in Dogwood, such as cheaper or batched history writes, or evaluating outside the lock and only appending under it. Reusing a recent permit in boxfs would also help.
2. **Writers sharing one directory stay serialized** by the guest's directory lock. Only spreading the work across directories changes that.
3. **Single-request latency rose by 60–180 µs.** The cause is the reader-to-worker hand-off in boxfs plus the VMM's hop from reply thread through the eventfd to the queue worker. I did not measure how it splits between the two. Possible fixes are serving directly on the reader thread when the pool is idle, or letting the reply thread complete chains itself with the queue behind a lock.
4. **Multiqueue was not tried.** It isn't needed while the limits above stand.
5. **The FUSE decoder is still inside the trusted process** (`REPORT-boxfs.md` finding 2). It now runs on 8 threads, so a decoder bug could also race.
6. **boxfs doesn't check that VMM tags are unique,** and doesn't need to. The tag is a 64-bit counter in the VMM, so it is never reused in practice.
7. **Not run:** macOS end to end (only `cargo check` and `clippy` for the darwin target), a long session, and Box restarting mid-session.
