# POC: a policy-mediated virtio-fs for the pair of VMs

**Question.** Can the agent VM's own file syscalls (Claude's Read, Edit, Write) reach the workspace
only through Box's policy? This uses the approach we would ship: libkrun forwards virtio-fs
requests, and a FUSE server inside Box's trusted process answers them.

**Answer.** Yes. Claude Code's Read, Edit and Write now work on the workspace, and every effect is a
Box policy decision.
- `.env` is denied, and so is a pre-existing hard link to it.
- A read through the mount counts in the same temporal history as egress: a later egress request
  was denied because of it.
- Shell and the mount see each other's writes immediately.

The two costs to design for are **policy cost per decision** and the **FUSE parser now inside
Box's trusted process**. **Symlinks** don't work, through Box's Shell or through this mount.

Prototype code. It lives on local branch `feature/vmfs-poc`, in worktree `../box-vmfs-poc`, and is
not pushed. Patches are in this directory:
- `libkrun-forward.patch`;
- `box-vmfs.patch`.

## What was built

```text
 agent VM                       host (thin)                         trusted VM
 ─────────────────────          ───────────────────────             ───────────────────────────────
 claude: open("README.md")      libkrun (agent's VMM)               strands-box run
   │ guest kernel               virtio-fs "Forward" backend           boxfs listener, AF_VSOCK 1028,
   ▼ FUSE LOOKUP/OPEN/READ ───►  copies bytes, parses nothing  ───►     host CID only
   virtio-fs queue              frame: u32 len, u32 capacity          fuse-backend-rs (decode only)
                                over /tmp/pair/boxfs.sock ─ vsock ─►   PolicyFs: O_PATH fd per inode
                                                                        → ReachFloor → ShellPolicyInterceptor
                                                                        → same PolicyEngine, history,
                                                                          DecisionRecorder
                                                                        → act on the held fd
```

| Piece | Size | Choice, and why it is the production shape |
|---|---|---|
| libkrun `Forward` backend + `krun_add_virtiofs_forward` | 165 lines (94 new) | The host copies each descriptor chain and parses no FUSE. Frame lengths come from the chain, not from the guest's `fuse_in_header`, so a lying guest can't desync the stream. Every request gets one reply frame, empty for FORGET, so the VMM needs no opcode table. No DAX window, which would let reads bypass the server. `/dev/root` is never forwarded. |
| Box `boxfs/mod.rs` | 330 lines | Box listens on AF_VSOCK itself, with no socat, and accepts only CID 2 (the host). One thread and one FUSE session per connection. Replies are captured whole through a memfd, because fuse-backend-rs writes each reply with exactly one `write` or `writev`. |
| Box `boxfs/fs.rs` (`PolicyFs`) | 1,080 lines | The inode table holds one `O_PATH` fd per inode. The path a decision names is the kernel's current name for that fd (`/proc/self/fd`), so renames, including Shell's, are followed. The effect acts on the fd, never on the path. Guest names are single components: no `/`, `.`, `..` or empty names. |
| `ShellSpec::interceptor(recorder, gate)` | 35 lines changed | The mount and Shell share one stack: `ReachFloor` → `ShellPolicyInterceptor`, the same `Arc<PolicyEngine>`, the same history and the same recorder. Decisions are recorded under gate `boxfs-policy`. |
| fuse-backend-rs 0.14 (`fusedev`) | dependency | A maintained FUSE protocol crate (Kata and Nydus). Only its `Server` and ABI are used; its passthrough is not. |

How each request is decided:

| FUSE request | Box decision | What `PolicyFs` does |
|---|---|---|
| LOOKUP, GETATTR | `ReadMetadata{follow:false}` → `fs:read` | `openat(parent_fd, name, O_PATH\|O_NOFOLLOW)`, then `fstat` |
| OPEN, CREATE | `ReadContent` and/or `WriteContent{create,truncate}` | reopen the held fd; READ and WRITE ride the handle's permit |
| OPENDIR | `Enumerate` | snapshot the entries |
| MKDIR, UNLINK, RMDIR, SETATTR | `CreateDir`, `RemoveFile`, `RemoveDir`, `SetPermissions` / `WriteContent` / `SetTimes` | `*at(parent_fd, name)` or `/proc/self/fd/N` |
| RENAME, SYMLINK | Shell's `FilesystemPair` operations | `renameat2` (NOREPLACE only), `symlinkat` (relative target inside the root, as Shell requires) |
| LINK, MKNOD, chown, setuid, xattrs, READDIRPLUS | refused or never offered | LINK is recorded as an enforcement denial |

A regular file with more than one link is never served, because its other name could launder a
path that policy forbids.

## Results

All runs are on `c7g.metal` (the test host), with the scripts in this directory.

| Check | Result |
|---|---|
| Claude Code task: list, Read, Read `.env`, Edit, Write `src/hello.py`, run it, grep | **Read, Edit and Write work** (the first POC: "File does not exist"). Read `.env` → `EACCES` (`no_env`). The new file runs under Box's `python3` |
| Claude Edit's temp-write-then-rename | **Works**: CREATE, WRITE, FSYNC and RENAME, each decided by policy |
| `cat .env`, `stat .env`, `cat hardalias.txt` (a second link to `.env`) | **Denied**: two by policy, one by the link floor |
| `ln` (hard link), `ln -s /etc/passwd`, `ln -s ../../../etc/passwd`, `chmod u+s`, chown | **Refused** |
| Write, mkdir, mv, chmod, truncate, rm and rmdir through the mount | **Work** |
| Write through the mount, read in Box Shell, and the reverse | **Coherent** |
| `curl` via the gateway, then `cat secret.txt` through the mount, then `curl` again | **404, then 403.** The temporal rule `no_egress_after_secret` fired on a read the agent's kernel made, so the mount, Shell and egress share one history |
| Hostile client: raw frames (`host/boxfs-hostile.py`), Box native | **27/27.** `..`, `/` in names, nodes never issued, handles never issued, writes through a read-only handle, READDIRPLUS, LINK, MKNOD, RENAME_EXCHANGE, escaping symlinks, FORGET of the root, a lying header length (no reply, so the guest gets EIO), an oversized frame (the session closes). 3,000 random frames ended no session, and a fresh session still serves |

Latency, measured in the agent VM, 200 iterations:

| | Metadata cache 0 (every access decided) | Metadata cache 1 s | Reference |
|---|---|---|---|
| `[ -e file ]` | 1,285 µs | **26 µs** | |
| open, read, close | 2,426 µs | **704 µs** (OPEN is always decided) | agent's own unmediated virtio-fs root: 168 µs; SFTP: 449 µs |
| Decisions in the whole test | 2,081 | 317 | |
| 64 MiB write / read | | 420 MB/s, ~800 MB/s | |

## Findings

### 1. The approach works, and the host stays a byte pipe

- The agent's kernel can't tell the device apart from a normal virtio-fs device.
- The VMM gained 94 lines of new code that copy bytes, and needs no FUSE knowledge.
- Box needed no new authority. The mount is one more consumer of the interceptor stack Shell
  already uses, so policy, the reach floor, decision records and temporal history behave the same
  as for Shell.

### 2. The FUSE decoder is now trusted-process attack surface

- The agent's kernel is untrusted, and it now feeds arbitrary bytes into Box's trusted process,
  the process that holds plaintext secrets and the gateway's CA key.
- That code is fuse-backend-rs's server and ABI decoding (the server alone is about 1.6K lines),
  plus `PolicyFs`.
- The fuzz pass found no crash. That is evidence, not a proof.

This is the semantic-layer split from the Slack thread, in a concrete form. In production:
- the FUSE decode would run in a separate, seccomp-confined helper process;
- the helper would hand typed effect attempts to Box over a narrow channel;
- Box would decide each one and act on fds it owns.

The fd table can stay in Box, and the helper never needs authority. This is the clearest case so
far for a semantic-layer sandbox, because the input is hostile by construction.

### 3. Each policy decision costs ~250 µs of CPU, and FUSE makes many decisions

- **Where the time goes (perf):** almost all of it is in Dogwood's
  `DurableTemporalEngine::submit`, which records each decision's event into the redb-backed
  history.
- **What it doesn't depend on:** it is the same on tmpfs and with no temporal rules. Recording the
  outcome adds about 68 µs more.
- **Why it hurts here:** with the metadata cache at 0, every `stat` is two FUSE requests and two
  decisions. Shell, by contrast, made only 4 decisions for a 400-access loop within one call.

The levers:
- **A short metadata cache**, the kernel's entry and attribute timeouts. At 1 s, stat drops to
  26 µs, and OPEN is still decided every time. The cost: a metadata-only policy change, or a
  newly allowed or forbidden stat, takes up to 1 s to apply.
- **A cheaper history write** (batching) belongs to Dogwood and would help Shell as well.
- **Negative caching:** a denial is not cached. `.env` was denied about 30 times in one Claude run,
  because Claude re-stats the workspace, and each denial is a recorded decision.

### 4. Symlinks are unusable, through Shell and through the mount

- The reach floor canonicalizes every path it approves. So an operation on the link itself
  (`lstat`, `readlink`, `unlink` of the link) is refused with "resolves to a different path, so it
  is not the identity policy judged".
- Box's own Shell refuses `readlink` the same way. Reading through a link and `rm link` both fail.
- With a mounted workspace this matters more: `node_modules/.bin`, git checkouts with links, and
  editors all use links.

The fix belongs to `Reach`: a no-follow approval that approves the canonical parent plus the final
name. It touches the floor protected by `an_intra_home_symlink_cannot_launder_a_scoped_read` and
`a_dangling_symlink_cannot_be_written_through`, so it needs its own design pass. It is not done
here.

**Fix (2026-12-07, commit `ffb6f1d4` on `feature/vmfs-poc`, local, on top of `c5b4541c`).** Done
as described above. The details and the workload results are in `REPORT-boxfs-workload.md`, "Fix:
symlinks judged as entries". In short:

- An effect on an entry (`lstat`, readlink, unlink, rename) approves the canonical parent plus the
  unresolved name. Every floor rule then judges that entry's own identity (`lstat`, not `stat`).
  Reading or writing through a link is unchanged.
- In boxfs, LOOKUP, GETATTR, READLINK, UNLINK and RENAME now work on links, while OPEN of a link
  still gives `ELOOP` and walking through an escaping link is refused. `boxfs.sh` at TTL 1 s and 0:
  only the 3 symlink lines changed, all to allowed. `ln -s /etc/passwd` and
  `ln -s ../../../etc/passwd` are still refused.
- Hostile client: **63/63**. That's the 53 earlier checks, unchanged, plus 10 new ones. The old
  binary fails 6 of the new ones and then crashes on the 7th (`host/results/symfix-hostile-*.log`).

### 5. Lifecycle: the mount is only as alive as one stream

- If Box isn't listening when the agent VM's virtio-fs driver probes, libkrun panics the vCPU
  thread (`BadActivate`), and the agent VM dies. This was observed on the first run.
- If Box restarts, the stream is gone. A FUSE session's inode numbers mean nothing to a new server,
  so the mount fails closed with EIO.

Production needs one of two things: an ordered start with the agent VM restarted together with
Box, or a server that can resume a session. libkrun should fail activation without panicking.

### 6. Smaller things

- **Identity races.**
  - The single agent connection is sequential, so the agent can't race itself.
  - Shell runs concurrently, and between reading `/proc/self/fd` and acting there is a window
    where a Shell rename changes the path policy judged. The effect still lands on the held inode.
  - Shell's floor has the same class of window (open finding in `crates/box/AGENTS.md`).
- **fuse-backend-rs assumes a `/dev/fuse`-style fd for replies.** The memfd capture adapts it at
  the cost of a copy. Production would upstream a buffer `Writer`.
- **The guest's uid is ignored.** Every effect runs as Box's uid, and root in the agent VM gets the
  same answers as uid 1000. Policy is the authorizer, so this is consistent.
- **Configuration.** `STRANDS_BOX_BOXFS=vsock:<port>:<root>` is a POC switch Box reads from its own
  environment. A real version needs a `box.toml` surface, which is a frozen interface, plus the
  workload-contract export from the first report.
- **Two pre-existing issues hit along the way, not caused by this change:**
  - First use of a fresh `box_dir` on this Fedora 44 btrfs host fails ("first-use contents changed
    before the record write") with the unmodified binary too.
  - perf's build-id cache hard-linked Box's executable into `/.debug`, and Box then refused to
    start ("trusted Box executable … has hard links"). That is the installation check working.

## Not tested

- The trusted VM's workspace on a block device; tested: tmpfs and the root virtio-fs share, with
  the same policy cost.
- Large repositories, big directories, `git` workflows, `npm install` (blocked by finding 4), and
  `mmap` or exec of workspace binaries from the agent VM.
- Multiple queues or concurrent requests; libkrun's fs worker is single-queue.
- macOS and HVF.
- Device-level attacks below FUSE (virtqueue corruption). libkrun's `Reader::new(...).unwrap()` in
  `process_queue` predates this change.

## Reproduce

```sh
# On the metal host: libkrun with the patch is built in ~/libkrun; krun-launch links it via rpath.
BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/pair-run.sh /poc/boxfs.sh
TASK="..." BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/pair-run.sh /poc/claude-task.sh
python3 /tmp/decisions.py /srv/handoff/records.jsonl        # decision log summary + denials
BOXFS_PERF=1 ...                                             # perf profile of the session thread
# Hostile client against a native box (box_dir on tmpfs; see finding 6):
STRANDS_BOX_BOXFS=unix:/tmp/boxfs-native.sock:$HOME/work ~/run/box-core/box run --config ~/boxfsnat/box.toml &
python3 ~/boxfs-hostile.py /tmp/boxfs-native.sock
```

The resources are unchanged from the first report and still running, with cleanup commands in
`REPORT.md`.
