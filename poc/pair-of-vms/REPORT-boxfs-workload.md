# POC: a real workload through the pair of VMs and boxfs

**Question.** Can a real coding session run in the box today? Claude Code is in the agent VM, and its workspace is the boxfs mount. Its Bash commands go through the alias to Box Shell in the trusted VM.

**Answer.** Yes, with two deployment fixes. Claude finished a two-project task in both sessions:
- explored a Rust crate and a TypeScript library;
- edited five files;
- ran `cargo test` (35 tests) and `jest` (169 tests) through Box Shell, fetching crates.io dependencies through the gateway;
- made a `git commit` in each repo;
- read back a file that git had created.

Every Read and Edit through the mount succeeded: 23 of 23 calls, then 25 of 25.

Two things have to be set up for it to work properly:

1. **Claude Code's Bash tool shares files with its shell.** It writes a cwd file to `TMPDIR` and a shell snapshot to `CLAUDE_CONFIG_DIR`, and the shell must see both.
   - The shell is now Box Shell in another VM, so with the default `/tmp`, 27 of 44 Bash calls returned exit 1.
   - Each of those calls tried to write `/tmp/claude-XXXX-cwd`; policy denied the write, and Shell keeps `/tmp` in memory anyway.
   - With both directories inside `~/work`, the noise went away. The session took 184 s instead of 268 s, and 41 turns instead of 50.
   - Now fixed through generic configuration: boxfs serves the agent's `[agent.filesystem]` grants, and the two variables point at a granted `~/.box-claude` ("Fix: shared folders from box.toml grants").
2. **boxfs holds one descriptor per inode the agent kernel knows.** At the VM's default hard limit of 4096, `rg` over `node_modules` got `EMFILE` on most of the tree. After raising the limit, Box held **50,854** descriptors after a single ripgrep pass.

What breaks or hurts, ranked below: the per-operation policy cost on big trees, Shell writes that stay stale for the cache TTL without inotify, serialized writes, symlinks, and three Box Shell bugs the session ran into.

Prototype code. The boxfs fix is on local branch `feature/vmfs-poc`, commit `851e1a17`, not pushed. The configs, probes and logs are in `workload/`.

## Setup

| | |
|---|---|
| Host | `c7g.metal` (the test host), the same patched libkrun as `REPORT-boxfs.md` |
| Workspace | Planted with `BOXFS_PLANT`. `dtolnay/semver` and `vercel/ms` were cloned on the host, with `npm install` run there: 40,687 entries and 37 symlinks in `node_modules`, 301 MB. It is copied to the trusted VM's root share before each run (`host/wl-run.sh`). Not cloned through Box Shell, to keep github egress out of the policy |
| Trusted VM | 6 GiB. `dnf --installroot` added git, cargo/rust, gcc and nodejs/npm. Box state on tmpfs. `BOXFS_TTL_MS=1000` |
| Agent VM | 4 GiB. Claude Code 2.1.336 with `us.anthropic.claude-sonnet-5` over Bedrock. ripgrep added for the probes |
| Box config | `workload/box.toml`: `[tool.git]`, `[tool.cargo]`, `[tool.node]`, `[tool.npm]` and `[tool.npx]`, plus `limits.shell.timeout = 900` |
| Policy additions | `workload/policy.dw`: `dev_tools` (`shell:spawn` on `/usr/bin/git`, `/usr/bin/cargo`, `/usr/bin/node-22`, and npm's `npm-cli.js` and `npx-cli.js`); `crates_connect` and `crates_request` (`index.crates.io` and `static.crates.io`) |
| Task | `workload/task.txt` |

Getting the dev tools to run under Box Shell took config friction worth knowing:
- `[tool] workspace` pins the launch directory, so `cd semver && git status` ran in `~/work`. The fix is to leave it out.
- An interpreter reached through a symlink (`cc`, `sh`, `node`, `ld`) needs the link path granted, not its target. Granting both is refused as a duplicate.
- npm needs `command` to name `npm-cli.js`. Through `/usr/bin/npm`, node can't resolve `../lib/cli.js`.
- `cargo test`'s doc tests need `rustdoc` granted.
- jest's worker processes crash in the tool sandbox, and `-i` avoids them.
- `npx jest` works even though `.bin/jest` is a symlink, because tools run in their own sandbox, outside the reach floor.

## Part A: Claude Code sessions

| | Session 1: Claude's `/tmp` and config in the agent VM | Session 2: `TMPDIR` and `CLAUDE_CONFIG_DIR` in `~/work` (`workload/claude-env-mount`) |
|---|---|---|
| Task | **Done.** Both features, tests passing, both commits | **Done** |
| Wall time / turns / cost | 268 s, 50 turns, $1.15 | 184 s, 41 turns, $0.81 |
| Tool calls | Bash 44, Read 13, Edit 10, Agent 2, ToolSearch 4 | Bash 29, Read 12, Edit 9, Write 4, Agent 2, ToolSearch 4 |
| Read, Edit and Write through the mount | 23/23 ok | 25/25 ok |
| Bash errors | 27× exit 1 from the denied `/tmp/claude-XXXX-cwd`; output intact. 2× `git commit -m "$(cat <<'EOF' …)"` gave an empty message (a Shell bug, below) | 2× the heredoc bug. 2× Claude wrote its commit message to `/tmp` with Write, but the git in Box Shell can't see the agent VM's `/tmp`. Claude worked around it by writing into `.git/` |
| Decisions in total | 57,394. ~1,300 were boxfs requests (by the trace); the rest were Shell's, mostly from Claude's `find` and `grep` over `node_modules` | 9,860 |
| boxfs requests | LOOKUP 1,073, GETATTR 121, OPEN 46, CREATE 10, RENAME 10, SETATTR 11. 406 ms of admit CPU in all | LOOKUP 3,721, GETATTR 512, OPEN 313, CREATE 67, UNLINK 56, MKDIR 32, RENAME 26 (Claude's config writes now land on the mount) |
| Denials | 33 Shell `/tmp` cwd writes; 5 snapshot reads and writes on `~/.claude` (agent VM only); reach-floor symlink refusals in `node_modules` from Shell's `find` | 33 reach-floor symlink refusals (Shell's `find`); `no_env` on `.env` once; **boxfs-floor: a hard link on `~/work/.agent-claude/.claude.json`** (Claude's config save; it carried on) |
| Files Shell created, seen by Claude through the mount | `ms/.git/COMMIT_EDITMSG`, written by git in Box Shell: Read ok. Claude's edits were seen by `cargo` and `jest` at once | Same |

- **Glob and Grep weren't exercised.** Claude Code 2.1.336 offers no Glob or Grep tool, and `ToolSearch` found none. Claude searched with `find` and `grep` through Bash, which is Box Shell, not the mount. So in this version, the mount carries Read, Edit and Write and Claude's own process I/O.
- **Part B uses ripgrep as a stand-in** for a Glob or Grep that runs in the agent VM.
- **Step 7 of the task** (Glob `target/debug/deps`) found nothing in either session. This cargo puts test binaries under `target/debug/build/<crate>/<hash>/out`, so that is not a boxfs result.

## Part B: direct probes in the agent VM

`workload/probe.c` and `workload/wl-probe.sh`, run against `~/work` on the build with the raised limit (`results/probe2`).

| Probe | Result | FUSE ops, cost |
|---|---|---|
| `flock`, two descriptors | **Works.** The second one gets `EWOULDBLOCK` (lock enforced in the guest kernel) | none |
| `fcntl` F_SETLK across processes | **Works.** The child is blocked | none |
| `O_EXCL` lockfile, twice (git's `index.lock`) | **Works.** The second gets `EEXIST` | CREATE |
| mmap read; `MAP_SHARED` write + msync | **Work** | READ, WRITE |
| Running a `#!` script and an ELF binary from `~/work` | **Work** | OPEN with exec |
| `statfs` / `df` | **Works**: the trusted VM filesystem's numbers | STATFS |
| `fallocate` 1 MiB, `utimes`, `O_APPEND` from two descriptors | **Work** | FALLOCATE, SETATTR |
| `O_TMPFILE` | **`EOPNOTSUPP`**. Programs fall back to a named temp file | TMPFILE (51), not implemented |
| 255-byte name; 64-level deep tree; 8 MiB in 4 MiB chunks | **Work** | |
| A non-UTF-8 name | **`EACCES`**. Policy names paths as strings; Shell refuses these too | LOOKUP refused in `component` |
| 10,000 files in one directory | Create **25.7–31.3 s (~2.6–3.1 ms per file)**, readdir 11 ms | CREATE 1.67 ms of policy each, after a decided negative LOOKUP |
| 8 parallel readers, 1 MiB files × 64 | No collapse: 0.5–1.4 GB/s, the same with 1 or 8 processes | READ isn't decided |
| 8 parallel writers of small files | **No speedup:** ~200 create+write+unlink/s with 1 or with 8 processes | one session thread, one queue |
| git run by the agent VM itself: status, log, commit, gc | **Work**: 0.12 s, 0.03 s, 0.21 s, 1.4 s | |
| `rg --files --no-ignore node_modules` | Before the limit fix: **`EMFILE`**, 4,304 files listed. After: 34,035 files in **8.0 s** | 62k LOOKUP, 16k GETATTR |
| `rg -l --no-ignore 'module.exports' node_modules` | Before: 0 matches (EMFILE). After: 2,096 files in **51.5 s** | +36k OPEN at ~0.39 ms of policy each |
| `rg -l parse .` (honours `.gitignore`, so skips `node_modules`) | 45 ms | |
| `node` loading a dependency from the mount | Works, 0.25 s | |
| `ls -la` / `stat -L node_modules/.bin/jest` | **`EACCES`**: the symlink finding from `REPORT-boxfs.md` | LOOKUP refused by the reach floor |
| inotify (`fs.watch`) for the agent's own writes | Works: 2 events | |
| inotify for a write Box Shell makes | **0 events** | FUSE can't notify |
| A file Box Shell rewrites, read in a loop by the agent | **The old content for ~1.0 s** (the 1 s attribute TTL; the cached size bounds the read) | |
| A file Box Shell creates, after the agent saw it absent | Visible at once: negative lookups aren't cached | |
| Descriptors Box held after the probe | **50,854** | one `O_PATH` per inode |

## Gaps, ranked

| # | Gap | Cause | Fix location | Size |
|---|---|---|---|---|
| 1 | Claude's Bash tool returns exit 1 on every call, and its shell snapshot is never sourced | The tool writes `$TMPDIR/claude-XXXX-cwd` and reads `$CLAUDE_CONFIG_DIR/shell-snapshots`. The shell that should see them is Box Shell in the other VM, where `/tmp` is memory-only and `~/.claude` doesn't exist | **Fixed (see "Fix: shared folders from box.toml grants" and "Fix: every effect inside the grants is decided").** boxfs serves the `[agent.filesystem]` grants, the workspace included only when granted, and policy decides every effect inside them. The Claude config points both variables at a granted `~/.box-claude`, and a pack policy rule covers Shell's writes there. Session 3 had 0 cwd-file exit 1s, the snapshot was sourced, and `~/work` stayed clean. Not yet checked: whether a native box shows the same noise | boxfs (done: commit `c5b4541c`) plus pack config | ~430 lines in `exports.rs`, ~200 in `fs.rs` |
| 2 | `EMFILE` on big trees | **Fixed (see "Fix: bounded directory descriptors").** boxfs keeps at most `BOXFS_DIR_FDS` directory fds open (default 1024) and reopens an evicted directory from its nearest held ancestor. Box peaked at 1,098 fds on the pass that used to need 50,854, with no errors at the 4096 default limit | boxfs (done: commits `0fc04dc0` and `0d9d60a1`) | ~280 lines changed in `boxfs/fs.rs` |
| 3 | Per-operation policy cost on big trees | ~0.4 ms of policy per LOOKUP or OPEN, ~1.7 ms per CREATE, 0.8–2.2 ms per UNLINK, MKDIR or RENAME. Grep over 34k files took 51 s; 10k creates took 26–31 s | Dogwood (cheaper history writes, as `REPORT-boxfs.md` found) and boxfs (reuse a permit, e.g. a recent read decision for a repeat OPEN) | Dogwood: unsized. Permit reuse: needs a policy-semantics decision |
| 4 | The agent sees Shell's writes up to the TTL late, and no inotify event fires | Kernel attribute and data caching (1 s), and no server-to-guest invalidation | An invalidation path: FUSE notify needs a virtio-fs notification queue, which the Linux guest driver lacks (guest kernel + libkrun + boxfs). Or TTL 0 with cheap revalidation (policy design). Watchers (`jest --watch`, `tsc -w`, dev servers) in the agent VM miss Shell's writes until then | Large |
| 5 | Writes serialize | One boxfs session thread and libkrun's single fs queue. Reads are unaffected | libkrun forward (multi-queue, or a request id) plus a boxfs worker pool | Medium. Also an item for the RFC |
| 6 | Symlinks | Known (`REPORT-boxfs.md` finding 4): `lstat` of `node_modules/.bin/*` gives `EACCES` in the agent VM, and Shell's `find` was refused 33 times. Tools aren't affected | **Fixed (see "Fix: symlinks judged as entries").** The reach floor judges an effect on a link itself on the link. The same probes went from 79 reach-floor refusals to 0. In a Claude session that ran `find` 3 times, there were 0 refusals, against 33 in session 2 | Reach (done: commit `ffb6f1d4`) | ~140 lines in `reach.rs`, ~30 in `shell.rs`, 1 line in Box Shell `kernel.rs`, plus tests |
| 7 | Hard links refused on Claude's own config (`.claude.json`) | The boxfs link floor, by design | None needed: Claude carried on. Revisit if the config dir is served by boxfs | — |
| 8 | Non-UTF-8 names `EACCES`; `O_TMPFILE` `EOPNOTSUPP` | Policy paths are strings; TMPFILE isn't implemented | boxfs: `O_TMPFILE` would need a decision when the file is linked in | Low priority |
| 9 | **Box Shell bugs that gave Claude wrong results**, not boxfs | (a) A heredoc inside `$()` isn't parsed: the substitution is empty, and the body runs as commands. (b) BRE `\|` alternation in `grep` silently matches nothing (0 vs 7 with `-E`), so Claude got false negatives. (c) Pathname globs don't expand here (`echo *` prints `*`); cause not isolated, check on a native box before filing | Upstream Shell | Each small |

## Fixes made

| Fix | Where | Effect |
|---|---|---|
| A one-time `[boxfs] out of file descriptors …` warning when a request hits `EMFILE` | `boxfs/fs.rs` `os_error`, commit `851e1a17` on `feature/vmfs-poc` | Before, the agent saw `EMFILE` and Box's log showed nothing. Verified: at `BOXFS_NOFILE=4096` the warning appears, and 143 rg errors followed (`results/probe4`) |
| `ulimit -n ${BOXFS_NOFILE:-1048576}` before Box starts | `policy-vm/policy-init.sh` (POC deployment) | rg over `node_modules` works |
| Tried, then reverted: caching negative lookups for the TTL | `boxfs/fs.rs` `lookup` | LOOKUPs fell only 2% (62,264 to 60,802; `results/probe3`), and a file Box Shell created stayed invisible for ~1 s. Not worth the new staleness |

The hostile client still passes 27/27 on the committed build, which is native Box with `BOXFS_TTL_MS=1000`. `cargo check -p strands-box --all-features` is clean for boxfs. `cargo fmt --check` reports import ordering in `fs.rs` that predates this change.

## Not tested

- Claude Code's Glob and Grep tools: absent in 2.1.336.
- `npm install` or `git clone` through Box Shell. Both trees were planted. Neither touches the mount except for files created afterwards.
- A long session, a repo much larger than `node_modules`, and Box restarting mid-session.
- TTL 0 for a whole Claude session.
- Watch-mode tools run in the agent VM.
- macOS.
- The native-box comparison for gap 1 and the glob bug in gap 9.

## Reproduce

```sh
# On the c7g host. ~/wl/seed is the planted workspace; ~/wl/{box.toml,policy.dw,task.txt} are from workload/.
~/wl-run.sh smoke /poc/wl-smoke.sh                                   # dev tools through Box Shell
~/wl-claude.sh claude1                                               # Claude session, default /tmp
CLAUDE_ENV=~/wl/claude-env-mount ~/wl-claude.sh claude2              # Claude's tmp and config in ~/work
~/wl-run.sh probe2 /poc/wl-probe.sh                                  # Part B probes
BOXFS_NOFILE=4096 ~/wl-run.sh probe4 /poc/wl-probe.sh                 # the old limit: EMFILE plus the warning
~/wl-run.sh shellbugs /poc/wl-shellbugs.sh                           # the three Shell behaviours
python3 ~/decisions.py ~/wl-out/<run>/records.jsonl                  # decision summary
```

Each run writes `run.log`, `box.log` (with the `BOXFS_TRACE` opcode table), `decisions.txt` and the Claude transcript to `~/wl-out/<run>/`. Copies, without `records.jsonl` (93 MB for session 1), are in `workload/results/`. The instance is left running, with no SG or IAM changes. The trusted VM rootfs now also has git, rust, gcc and nodejs, and the agent rootfs has ripgrep.

## Fix: descriptors only for directories

**What changed** (`boxfs/fs.rs`, commit `0fc04dc0` on local branch `feature/vmfs-poc`, not pushed):
- A directory node keeps its `O_PATH` fd, as before.
- Any other node (a regular file or a symlink) keeps only its parent directory, its name, and its `(dev, ino)` identity.
- Each request for such a node re-resolves it:
  1. `openat(parent, name, O_PATH|O_NOFOLLOW)`, then `fstat`;
  2. `ESTALE` unless the identity is the same (a missing name also gives `ESTALE`);
  3. then the existing code runs unchanged on that fresh fd. Policy still decides on that fd's `/proc/self/fd` path, and the effect acts on that fd. The `nlink > 1` refusal and the symlink handling are where they were.
- Open handles keep their own fds while open, as before.
- An agent-side RENAME moves the node to its new parent and name. UNLINK needs no table change, because the name no longer resolves, so the node gets `ESTALE`. FORGET is unchanged.

One mechanism detail differs from "parent inode": a file node holds a clone of its parent's held descriptor (`Arc<OwnedFd>`), not the parent's inode number. That way the guest forgetting the parent first can't leave a child pointing at nothing, and it costs no extra fd, because the `Arc` is shared. A parent directory renamed by Shell is still followed, since the descriptor follows the inode. There is no directory LRU yet.

| Check | Before (`851e1a17`) | Directories only |
|---|---|---|
| `cargo build`, `cargo clippy --all-targets` (`-p strands-box --all-features`) | | Clean for boxfs. The only warnings are pre-existing dead-code warnings in `strands-box-containment`'s macOS backend on Linux |
| `cargo test -p strands-box --all-features` | | 1,846 passed, 2 failed, 7 ignored. The two failures (`runtime_mcp_start`: `overlapping_wildcard_commands_are_refused_before_the_workload_starts`, `two_servers_whose_commands_expand_to_one_command_are_refused_at_start`, both "process did not exit within 8s") **fail the same way with HEAD's `fs.rs`**, and boxfs doesn't run in them. The suite needs the helpers built first (`cargo build -p strands-box -p strands-box-containment --all-features`): without them, 81 lib tests fail on a missing trampoline |
| `cargo fmt --check` on `fs.rs` | 27 findings (pre-existing) | 28: one more `self.table.lock()` line in the file's existing style |
| Hostile client, native box | 27/27 | **32/32**: the 27, plus five that replace `swap.txt` on disk behind the server. GETATTR and OPEN of the old node give `ESTALE`, and a new LOOKUP gives a new node |
| `boxfs.sh`, TTL 1 s and TTL 0 | all as in `REPORT-boxfs.md` | **Identical results** on all 23 checks: `.env` and the hard-link alias denied, symlink refusals, Shell coherence both ways, and egress 404 → 403 after the `secret.txt` read (`no_egress_after_secret`) |
| `[ -e ]` / open+read+close, TTL 1 s | 26 / 704 µs | 26 / 737 µs |
| `[ -e ]` / open+read+close, TTL 0 | 1,285 / 2,426 µs | 1,302 / 2,436 µs |
| Box's fds after `wl-probe.sh` (raised limit) | **50,854** | **6,735** (the workspace has 6,628 directories) |
| `rg --files --no-ignore node_modules` | 34,035 files, 8.0 s | 34,035 files, 8.4 s |
| `rg -l --no-ignore 'module.exports' node_modules` | 2,096 files, 51.8 s | 2,096 files, 52.5 s |
| `wl-probe.sh` at `BOXFS_NOFILE=4096` | EMFILE | **Still EMFILE** (364 rg errors; Box peaked at 4,056 fds): there are more directories than the limit |
| Box Shell `mv A B` then a new A, agent reads at once (TTL 1 s) | **A read `orig-A`: stale, the old inode through its held fd** | **A = `new-A`, B = `orig-A`**, with no error seen by the agent (the kernel's ESTALE retry) |
| The same after 1.2 s, and at TTL 0 | correct | correct |
| Box Shell replaces C in place (temp + rename), agent reads at once and after 1.2 s | correct | correct (`new-C`, size 6) |
| Agent `mv D E`, then Box Shell and the agent read E | correct | correct |

**What it means:**
- The fd count now scales with directories, not files: 7.5× fewer here.
- A name Box Shell reuses is no longer served from the old inode during the TTL. Re-resolving each request also fixed that staleness.
- The re-resolve costs nothing measurable next to policy (open+read +2 to +33 µs, within run-to-run noise).
- The 4096 default is still not enough for a `node_modules` tree. Either keep raising the hard limit (one line, in `policy-init.sh`), or add a bounded directory cache that re-resolves an evicted directory the same way (~150 lines). The directory count is what to size it against.

Scripts: `agent-vm/coherence.sh` (new), `host/boxfs-hostile.py` (new checks, takes `SERVED_ROOT`). Logs on the host: `~/dironly-ttl{1000,0}.log`, `~/dironly-coh-{1000,0}.log`, `~/prev-coh-1000.log`, `~/wl-out/dironly-probe{,4096}/`. The previous binary is kept at `~/run/box-core/box.prev-851e1a17`.

## Fix: bounded directory descriptors

Commit `0d9d60a1` on `feature/vmfs-poc` (local, not pushed), on top of `0fc04dc0`. It changes only `boxfs/fs.rs`.

- **What every node records:** its parent node, its name, and its `(dev, ino)` identity.
- **Which fds stay open:** at most `BOXFS_DIR_FDS` directory `O_PATH` fds (default 1,024), least recently used out first. The root is pinned. Open file handles don't count, and are never evicted.
- **How an evicted directory, or any file, is reached:** boxfs walks up to the nearest held ancestor, then reopens each name below it with `O_PATH|O_NOFOLLOW`. Each step must match its recorded identity, or the request gets `ESTALE`. The policy path still comes from `/proc/self/fd` of the fd being acted on.
- **Renames:** agent renames, and lookups that find a known inode under a new name, update the node's parent and name.
- **Freeing nodes:** a node stays while it has known children, so a parent can't vanish under a child.
- **Loops:** a parent chain longer than the table, which stale records after unseen Shell renames could produce, returns `ESTALE`.

| Check | Result |
|---|---|
| `cargo build`, `clippy --all-targets` (`-p strands-box --all-features`) | Clean for boxfs. The only warnings are pre-existing dead code in containment's macOS backend. `rustfmt --check` finds 29 items in `fs.rs`, against 28 before; the new one is in the existing lock-line style |
| Hostile client, `BOXFS_DIR_FDS=4` | **39/39:** the 32 earlier checks plus 7 new ones. MKDIR a chain 12 deep; GETATTR every directory in it again (the evicted ones reopen); LOOKUP, OPEN and READ a file under the deepest; GETATTR the first directory; an evicted directory swapped on disk gives `ESTALE` for GETATTR and LOOKUP; a fresh lookup gives a new node. 3,000 random frames ended no session |
| Hostile client, default limit | 32/32 |
| `boxfs.sh`, TTL 1 s and TTL 0 | All 23 result lines match the earlier run. That includes the `.env` and hard-link denials, Shell/mount coherence, and egress 404 → 403 after the `secret.txt` read |
| `coherence.sh`, plus a new directory case: Shell runs `mv dirA dirB` and creates a new `dirA/sub/f.txt` while the agent has `dirA` cached | With `BOXFS_DIR_FDS=8` (the directory evicted), at TTL 1 s and 0: every check is correct, at once. At the default limit (the directory still held), TTL 0 is correct, but at TTL 1 s the agent reads `dirA/sub/f.txt` as the old contents for up to 1 s. A held fd follows the rename, so the agent's cached `dirA` now leads into `dirB`. The earlier builds behave the same way. It is the 1 s cache, not this change |
| Workload probe at `BOXFS_NOFILE=4096`, default `BOXFS_DIR_FDS` | **No `EMFILE`** (0 rg errors; 364 before). Box's fds peaked at **1,098**, final 1,095 (6,735 before, 50,854 originally). Glob 34,035 files in 8.4 s, Grep 2,096 files in 52.7 s (8.4 s and 52.5 s before) |
| The same with `BOXFS_DIR_FDS=64` (stress) | No errors. Peak **139** fds. Glob 8.0 s, Grep 50.9 s, 10k creates 30.6 s: eviction doesn't show up next to the policy cost |
| Latency loops (`boxfs.sh`) | TTL 1 s: stat 25 µs, open+read 697 µs. TTL 0: 1,286 / 2,420 µs. `REPORT-boxfs.md` had 26 / 704 and 1,285 / 2,426 |
| `cargo test -p strands-box --all-features` | 1,823 passed and 1 failed: `runtime_ignores_workspace_and_private_generated_schema_artifacts` (MCP policy staging). It passed twice when rerun alone, and no test sets `STRANDS_BOX_BOXFS`, so boxfs doesn't run in it. It looks like a load-dependent flake. The earlier `runtime_mcp_start` timeouts didn't recur |

Script changes, uncommitted:
- `host/boxfs-hostile.py` takes an optional third argument, `DIR_FDS`, for the eviction checks.
- `agent-vm/coherence.sh` has the directory case.
- `host/pair-run.sh` and `policy-vm/policy-init.sh` pass `BOXFS_DIR_FDS` through.
- `host/wl-run.sh` saves the `fdcount` samples.
- The binary on the host and in the trusted VM is sha256 `e4ec8182bbd9…`. The previous one is kept at `~/run/box-core/box.prev-0fc04dc0`.


## Fix: shared folders from box.toml grants

Commit `c5b4541c` on `feature/vmfs-poc` (local, not pushed), on top of `0d9d60a1`. It adds `boxfs/exports.rs` (431 lines with its test) and changes `boxfs/fs.rs`, `boxfs/mod.rs` and `broker/host.rs`. It also runs rustfmt over the boxfs module, which accounts for much of the `fs.rs` diff.

boxfs used to serve one root, `~/work`. Now it serves the agent's `[agent.filesystem]` grants plus `workspace`, through the same single device, the same session and one synthetic tree.

- **Shape.** The FUSE root and every directory above a served root are synthetic and read-only (`0555`). A LOOKUP in them finds only the next step towards a served root: an unserved sibling gets `ENOENT`, and OPEN or MKDIR in them gets `EACCES`. Each served root is a pinned `O_PATH` node, so the directory-descriptor LRU never evicts it.
- **Manifest.** `STRANDS_BOX_BOXFS=vsock:1028:/handoff/boxfs-exports` names a file where Box writes one `MOUNT<TAB>dir|file<TAB>rw|ro` line per served root (it had a third mode, `policy`, until the next fix), by temp file and then rename. The host copies it into the read-only contract share. `agent-init` mounts the device at `/.box/fs` and bind-mounts `/.box/fs$MOUNT` at each `$MOUNT`. With no manifest, nothing is mounted.
- **Mode per path** (`exports.rs`, `Rights::gate`). *Superseded by "Fix: every effect inside the grants is decided": this design let grants skip policy, which was wrong.* Each path gets the union of every rule that covers it:

  | Source | Served | Operations allowed without a decision | Anything else |
  |---|---|---|---|
  | `write`, `write_file` | read-write | all | — |
  | `read`, `read_file`, `exec` | read-only | metadata, list, read, readlink, exec | `EACCES` |
  | `list` | names only | metadata, list | `EACCES` |
  | `metadata` | attributes only | metadata | `EACCES` |
  | `workspace` | read-write | none: every effect is a policy decision, as before | policy |
  | `deny`, `deny_write` | subtracted | | `EACCES` |

  RENAME and LINK need write on both paths. A path outside every rule, under the workspace, falls back to policy. Anywhere else it is refused. Granted operations take no permit and leave no record. The identity, single-link, symlink and name checks run on every path, granted or not.
- **System paths.** A grant under `/usr`, `/lib*`, `/bin`, `/sbin`, `/etc`, `/opt`, `/boot`, `/dev`, `/proc`, `/sys`, `/run` or `/nix` isn't served: the agent VM's image supplies it. This is one list (`IMAGE_SUPPLIED`), and each skipped grant is logged as `[boxfs] not serving X: the agent VM's image supplies it`. A missing path is also skipped and logged.
- **Shell is unchanged.** The grants only stop boxfs from asking policy (no longer true: see the next fix). A Box Shell write into a granted folder is still decided by policy. The pack therefore adds a rule for its scratch dir (`agent_scratch` in `workload/policy.dw`, which permits `fs:*` on `~/.box-claude/*`).

Claude's config now goes through generic configuration only. `workload/box.toml` sets `CLAUDE_CONFIG_DIR=/home/box/.box-claude/config` and `TMPDIR=CLAUDE_CODE_TMPDIR=/home/box/.box-claude/tmp` in `[agent.env]`. It also adds `/home/box/.box-claude` to `read` and `write`, beside the stub's `/handoff`. `workload/claude-env-mount` is gone, and Box has no Claude-specific code.

POC deployment changes, uncommitted:
- `policy-init.sh` creates `~/.box-claude/{config,tmp}`.
- `wl-run.sh` clears `~/.box-claude` between runs.
- `pair-run.sh` copies the manifest.
- `agent-init.sh` does the bind mounts.
- **The workload env now goes in as `/contract/workload.env`, not as `--env` boot arguments.** `agent-init` sources it just before `setpriv` and reads the two proxy ports from it. With `TMPDIR` among the boot arguments, the agent VM's init died before `agent-init` printed anything: the first rerun ended in 4 s with no output. Dropping only `TMPDIR` fixed it. The workload's environment belongs to the workload, not to the VM's PID 1.

| Check | Result |
|---|---|
| `cargo build`, `clippy --all-targets` (`-p strands-box --all-features`) | Clean: 0 warnings. `cargo fmt -p strands-box --check` is clean too, after the boxfs module was formatted (it wasn't clean at `0d9d60a1`) |
| `cargo test -p strands-box --all-features` | 1,911 passed, 3 failed, 7 ignored, with `--no-fail-fast`. The 3 failures were `overlapping_wildcard_commands_are_refused_before_the_workload_starts`, `two_servers_whose_commands_expand_to_one_command_are_refused_at_start` and `runtime_ignores_workspace_and_private_generated_schema_artifacts`, and each passed when rerun alone. The earlier lib-only run also failed `cached_image_exec_uses_the_opened_directory_after_a_path_swap` once (`ETXTBSY`), and it passed alone too. All four are startup or MCP tests that time out or race under parallel load. No test sets `STRANDS_BOX_BOXFS`, so none of them runs boxfs |
| Unit test `grants_map_to_served_roots_and_unasked_rights` | Passes. It covers write, read, list and metadata rights, deny and deny_write, the workspace policy fallback, skipped image paths, deduplication and nested roots, and the manifest |
| Hostile client, native Box, `BOXFS_DIR_FDS=4`, TTL 1 s | **53/53**: the 39 earlier checks plus 14 new ones, with roots `~/boxfs-ro` (read), `~/boxfs-rw` (read and write) and `~/work`. OPEN and MKDIR on the synthetic root give `EACCES`, and LOOKUP of an unserved sibling gives `ENOENT`. Under the read-only root, OPEN for read works, while OPEN for write and CREATE give `EACCES`, and `..` and `a/../../x` give `EINVAL` (no escape). Under the read-write root, CREATE, WRITE and UNLINK work. `/usr/share/zoneinfo` was logged as image-supplied |
| Write grant makes no decision (the defect the next fix removes) | The native run wrote 4 records: 2 name `~/work` and 2 are lifecycle. **0** name `boxfs-rw` or `boxfs-ro` |
| `boxfs.sh` in the pair, TTL 1 s | **All 23 result lines are identical** to the `0d9d60a1` run (`diff` is empty). The manifest served `/handoff` rw, `/poc/stub.sh` ro and `~/work` policy |
| Claude session 3 (session 2's task, new config) | Below |

**Claude session 3** against session 2 (`claude-env-mount`):

| | Session 2 | Session 3 (grants) |
|---|---|---|
| Task | Done | **Done.** Both features, `cargo test` and `jest` (169) passing, both commits. `ms/.git/COMMIT_EDITMSG` read back through the mount |
| Wall time / turns / cost | 184 s, 41 turns, $0.81 | **195 s** (Claude's own 187 s), **48 turns**, **$0.75** |
| Tool calls | Bash 29, Read 12, Edit 9, Write 4, Agent 2, ToolSearch 4 | Bash 25, Edit 11, Read 5, ToolSearch 5, Glob 1 (not available) |
| Bash exit 1 | 2 (heredoc bug) | **2, both the heredoc bug** (`git commit -m "$(cat <<'EOF' …)"`: empty message). **0 from the cwd file**: Shell wrote 18 `~/.box-claude/tmp/claude-*-cwd` files, all permitted by `agent_scratch` |
| Shell snapshot | Sourced | **Sourced**: Shell wrote it (4 writes) and read it on every Bash call (26 reads), all permitted |
| `git status` | Claude's `.agent-claude/` sat in `~/work` | **Clean in `semver`.** In `ms`, only `?? package-lock.json`, which the seed already had from the host's `npm install`. `~/work` holds only `.env`, `README.md`, `ms` and `semver`. Claude's config, transcript, backups and temp files are all under `~/.box-claude` |
| Decisions | 9,860 | **2,268**. `~/work`: 1,303 (fs:read 1,270, fs:write 22, fs:move 11). `~/.box-claude`: 48, all Shell's (the cwd files and the snapshot), plus 1 floor refusal. `/dev/null`: 323. Shell exec and spawn: 511. Egress: 77. Claude's own writes into `~/.box-claude` made **no decision** (now decided: 3,712 in the next fix's session) |
| Denials | listed above | 11× `fs:read` of `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` and 11× of `~/.local/bin/claude` (Shell running the snapshot's lookups; 12 + 12 in session 2). 1× `net:connect bedrock.us-west-2.amazonaws.com` (also in session 2). 1× **boxfs-floor hard link on `~/.box-claude/config/.claude.json`**: the floor applies in a granted folder too, and Claude carried on. No reach-floor symlink refusals and no `.env` read this time: Claude didn't run `find` over `node_modules` |
| Box fds | not sampled | Peak 154 |

The decision count fell mostly because Claude didn't walk `node_modules` this time, not because of the grants. The grants remove the decisions for Claude's config and temp I/O, which in session 2 went through `~/work`. The turn count is within session-to-session noise.

**Grants skipped as system paths.** In the pair: `/usr/bin/sleep` (the stub agent's `exec`). In the native run: `/usr/share/zoneinfo`. `[agent]` grants in Core's runtime minimum (`/usr/share/zoneinfo`, `/dev/null`, `/`, `/etc`, `/var`) aren't in `[agent.filesystem]`, so boxfs never sees them.

**Where grants don't map cleanly to mounts:**
- **Rights are a union, not "most specific wins".** A `read` on `/a` and a `write` on `/a/b` give read-write at `/a/b` and read-only above it. The other order, `write` on `/a` and `read` on `/a/b`, is read-write everywhere, because a read rule can't narrow a write. Only `deny` and `deny_write` narrow. That matches how grants add up, but a mount with one mode per root can't show it, so the manifest's mode is the mode at the root alone.
- **A nested grant isn't its own mount.** It's served inside its ancestor's root, gated per path. A file grant (`read_file`) is a bind-mounted file, and the agent VM needs an empty file at that path to mount over.
- **The trusted VM's `[agent]` is the stub, not Claude.** Its own grants (`/handoff` rw, `/poc/stub.sh` ro) are served into the agent VM too. A real split needs a separate "grants for the agent VM" list, or the agent's `[agent]` section in place of the stub's.
- **`list` and `metadata` grants have no mount mode.** They are served read-only, and boxfs refuses OPEN and READ per operation.
- **The image-supplied list is a guess** about what the agent VM's image contains. A grant under `/opt` for something only the trusted VM has is skipped, and the agent VM doesn't see it.
- **`chown` in `agent-init` gets `EPERM`** on the bind-mounted roots: boxfs refuses ownership changes. That's harmless, because boxfs reports every file as owned by uid 1000.
- **Shell writes stay decided**, so every scratch dir the agent's shell writes to also needs a policy rule in the pack, beside the grant. Grant and rule say the same thing twice.

## Fix: symlinks judged as entries

Commit `ffb6f1d4` on `feature/vmfs-poc` (local, not pushed), on top of `c5b4541c`. It fixes gap 6 and
`REPORT-boxfs.md` finding 4.

**What changed**
- `Reach::approve_entry`, in `broker/reach.rs`: an effect on a directory entry itself
  canonicalizes the parent, keeps the final name unresolved (`PathResolver::approve_host_entry`,
  which already existed) and applies every floor rule to that path.
- Those floor rules are the roots, the forbidden roots and their identities, the exact authority
  sources and the "encloses Box state" checks. In entry mode, the leaf's own identity is read with
  `lstat`, so a link is judged as a link and never as its target:
  - `AuthoritySource::matches_entry`;
  - `entry_has_ancestor_among`;
  - `encloses`.
- Every ancestor is still resolved. The single-link (`nlink`) refusal is untouched.
- `ReachFloor`, in `broker/shell.rs`, uses entry approval for `ReadMetadata{follow_symlinks:false}`,
  `ReadLink`, `RemoveFile` and both ends of `Rename`. `RemoveDir`, link creation and every follow
  effect are unchanged.
- boxfs needed no change. Its LOOKUP, GETATTR, READLINK, UNLINK and RENAME already send those
  operations through the same `ReachFloor`, and already act through `*at` on the held parent.
- **A Box Shell bug the old floor hid**, in `crates/shell/src/kernel.rs` `rename_effect`: the
  source's host path was resolved by following the link. So `mv link x` failed the parent-identity
  pin with "filesystem identity changed during effect admission". It failed safe: the target was
  never moved. Now the source is resolved unfollowed (`resolve_host_for(.., Follow::No)`). This is
  the shell#386 shape, but in Box's own Shell adapter. Upstream's direct binds still have it.

**Tests**

All new tests fail without the change: I reverted it, ran them, and restored it.

| Test | Pins | Fails when |
|---|---|---|
| `reach::an_entry_approval_judges_the_link_and_following_it_stays_refused` | `public/x -> ../.env`: entry approval allowed, read or mutation; follow approval still `NotCanonical` | no-follow disabled |
| `reach::an_entry_approval_of_a_link_into_the_box_directory_names_only_the_link` | Links to `boxes/codex/private/policy.dw` and to `boxes/codex` itself pass as entries; following them is refused | no-follow disabled, **or** the leaf identity read with `stat` |
| `reach::an_entry_inside_the_box_directory_is_still_beneath_the_floor` | A link inside the box directory, and the stored policy, are refused as entries with `BENEATH_THE_FLOOR` | no-follow disabled (the resolver refused it then, for a different reason) |
| `shell::the_floor_judges_an_effect_on_a_link_itself_on_the_link` | `lstat`, readlink, unlink and rename are allowed on a link; `ReadContent` and `stat` through it are refused | no-follow disabled |
| `box_shell::shell_acts_on_an_intra_workspace_link_itself_and_never_reads_through_it` | In real Box Shell: `test -L`, `readlink`, `mv` and `rm` of a link work, and `mv` keeps the link text. `cat public/x` (to `.env`) is denied by a `forbid` on `*/.env`. `rm authority` (a link to `.strands-box/policy.dw`) removes only the link. `rm -r dl` (a link to a directory) leaves `target/keep.txt` intact (shell#385) | no-follow disabled; **or** the leaf identity read with `stat` (`rmauth=1`); **or** the `kernel.rs` line reverted (`mv=1`) |

`an_intra_home_symlink_cannot_launder_a_scoped_read`, `a_dangling_symlink_cannot_be_written_through`
and every other floor test pass unchanged.

| Check | Result |
|---|---|
| `cargo build`, `clippy --all-targets`, `fmt --check` (`-p strands-box -p strands-box-shell --all-features`) | Clean: 0 clippy warnings. `cargo build` prints containment's 67 macOS dead-code warnings on Linux, which predate this change |
| `cargo test -p strands-box-shell --all-features` | All pass |
| `cargo test -p strands-box --all-features --no-fail-fast` | **1,916 passed, 3 failed, 7 ignored.** The 3 failures are the same 3 as at `c5b4541c`: `overlapping_wildcard_commands_are_refused_before_the_workload_starts`, `two_servers_whose_commands_expand_to_one_command_are_refused_at_start` and `runtime_ignores_workspace_and_private_generated_schema_artifacts`. Each passes when rerun alone. No `skipping:` lines |
| Hostile client, native Box, `BOXFS_DIR_FDS=4` | **63/63**: the 53 earlier checks with no expectation changed, plus 10 new ones. LOOKUP of an escaping link (`esc-link -> /etc/passwd`) is ok, its READLINK returns `/etc/passwd`, and OPEN gives `ELOOP`. LOOKUP of `esc-dir -> /etc` is ok, and LOOKUP `passwd` through it gives `EACCES`. READLINK and RENAME of an intra-workspace link work, and the moved link keeps its text. UNLINK of the escaping link removes only the link. LOOKUP `..` still gives `EINVAL`. The old binary fails 6 of the new checks with `EACCES`, then crashes on the 7th |
| `boxfs.sh` in the pair, TTL 1 s and TTL 0, old binary against new | The only result lines that changed, identically at both TTLs, are listed below. Every other line, `ln -s ../../../etc/passwd esc` and `ln -s /etc/passwd abs` included (still `EPERM`), is identical. Timing is within noise |

The `boxfs.sh` lines that changed:
- `ln -s README.md link.md; cat`: rc 1 `Permission denied` → **rc 0**, reads README.
- `rm: cannot remove 'link.md'` → gone.
- `Box Shell: ln -s, readlink, rm`: the readlink refusal → **`README.md`**, and the content is read.
- `boxfs: ln -s, readlink, rm`: `rm: cannot remove 'l3.md'` → **`README.md end`**.

**Agent VM against the workload tree** (`workload/wl-symlinks.sh`, `~/wl-run.sh symfix-links`; the old
binary in `symfix-links-prev`):

| Probe | Old (`c5b4541c`) | New |
|---|---|---|
| `ls -la node_modules/.bin` | 33× `Permission denied`, `l?????????` | All 33 links listed with their targets |
| `stat` / `stat -L` `.bin/jest` | `EACCES` / `EACCES` | `symbolic link -> ../jest/bin/jest.js` / `regular file 324` |
| `readlink .bin/jest` | exit 1 | `../jest/bin/jest.js` |
| `node_modules/.bin/jest --version` | exit 126, `Permission denied` | **`30.0.4`** |
| `rg --files --no-ignore node_modules` | 34,035 files, 0 errors | 34,035 files, 0 errors (rg doesn't follow links) |
| Box Shell `find node_modules -type l \| wc -l` | **0** | **37** |
| Box Shell `ln -s`, `readlink`, `rm` | readlink refused | Works |
| Box Shell `ln -s` then `rm` in `.bin` | `rm: No such file or directory` | Works |
| boxfs `ln -s`, `mv`, `readlink`, `rm` | `mv: Permission denied` | Works |
| Reach-floor refusals in the decision log | **79** | **0** (67,767 decisions, all permits) |

**Claude session** (`~/wl-claude.sh symfix-claude`, session 3's config and task):

| | Session 2 | Session 3 | This session |
|---|---|---|---|
| Task | Done | Done | **Done.** Both features, `cargo test` and `jest` (169) passing, both commits (`a86f1ef`, `de77364`). Claude left the stray `package-lock.json` untracked, on purpose |
| Wall / turns / cost | 184 s, 41, $0.81 | 195 s, 48, $0.75 | 228 s (236 s run), 40, $0.61 |
| Bash calls with `find` | some | 0 | 3 |
| Decisions | 9,860 | 2,268 | 109,950 (Claude walked `node_modules` this time) |
| **Reach-floor refusals** | **33** | 0 (no `find`) | **0** |
| Other denials | — | 22 + 1 + 1 | 10× `fs:read` of the `claude` binaries (the snapshot's lookups), 1× `net:connect` bedrock, 1× boxfs-floor hard link on `.claude.json`. All as in session 3 |
| Bash failures | 2 heredoc | 2 heredoc | 2 heredoc (gap 9a) |

**What no-follow judging now opens that follow mode refused.** Each item is intended, but it is a
widening:
1. **`lstat`, readlink, unlink and rename of a link that points outside the reachable set, into the
   box directory, or at a loaded authority source.** Each acts on the link alone: the hostile client
   and `rm authority` show the target is untouched. Policy judges the link's own path.
2. **A link's text is now readable** (READLINK of `esc-link` returns `/etc/passwd`). The text lives
   in the workspace, so the workload could always write it; reading it back reveals nothing new.
3. **A rename destination is judged as an entry.** So `mv a b` where `b` is a link to the policy
   replaces the link, not the policy. The destination's own path is still refused when it is an
   authority source or lies in Box state.

These stay as they were:
- reading or writing through any link;
- link creation (`ln -s /etc/passwd` is still refused);
- `RemoveDir`;
- a link inside a forbidden root;
- the `nlink` refusal.

The installation, commands and upstream-trust mutation checks still resolve the leaf. So removing
a link that *points at* a trusted executable or a trust file is still refused. That is conservative,
and no workload hit it.

**Deployment.** The host build is `~/box-vmfs` (from `git archive ffb6f1d4`), with sha256
`e786ed2f0c25…`, in `~/run/box-core/box` and in the trusted VM rootfs. The previous binary is kept at
`~/run/box-core/box.prev-c5b4541c`. New scripts:
- `workload/wl-symlinks.sh`;
- `host/symfix-boxfs.sh` (it runs `boxfs.sh` with either binary at both TTLs);
- `~/native-grants-bin.sh` on the host (`native-grants.sh` with `BOX=`).

The logs are in `host/results/symfix-*` and `workload/results/symfix-*`. The instance is left
running, with no SG or IAM changes.

## Fix: every effect inside the grants is decided

The previous two fixes served the grants without asking policy, and served the workspace even
without a grant. That was a design error: it contradicts native filesystem policy, where grants
bound what the workload can reach and policy decides each open, create, unlink, rename, truncate and
chmod inside them ([native filesystem policy](../../docs/user/native-filesystem-policy.md): "Both
restrictions apply. A policy permit cannot expand containment grants"). Box mediates the filesystem
natively so that every effect is a policy decision; a mount that let a write grant act unasked
undid that, and a `forbid` on a file inside a granted folder did nothing. The skip also bypassed
the reach floor, which runs inside the same interceptor, so a granted path was judged by no floor
either; only boxfs's own identity, name and single-link checks still applied.

boxfs now matches native Box:
- **It serves exactly the `[agent.filesystem]` grants**, each bounded by its mode. The workspace is
  served only if a grant covers it.
- **Every effect inside a served root is a policy decision.** An effect the grant's mode doesn't
  cover (a write under a `read` grant, anything under `deny`) is refused with `EACCES` before policy
  sees it, as containment refuses it natively.
- **Removed:** the branch where a granted effect skipped policy (`Gate::Granted`, and the
  `Option` permit it needed), the workspace special case (the `policy` right and the
  `workspace` argument to `Exports::of_agent`), and the manifest's `policy` mode. Rust diff:
  **+65 −147, net −82 lines**.
- **Kept:** the synthetic tree, the mode bounds, the identity, name and single-link checks, and the
  reach floor with its no-follow mode.

Config changes:
- `workload/box.toml` and `policy-vm/box.toml` grant `/home/box/work` read and write.
- `workload/policy.dw`'s `agent_scratch` now permits `~/.box-claude` itself as well as everything
  under it: the root's own LOOKUP is a decision now. It still covers Shell's scratch writes.
- `host/boxfs-native-grants.sh` and `host/boxfs-native.dw` are the native hostile run, previously only
  on the host. The policy adds permits for `~/boxfs-ro` and `~/boxfs-rw`, which the old design never
  asked about, and `agent_scratch` plus a `forbid` on `~/.box-claude/forbidden.txt`.
- `host/decisions.py` also prints filesystem decisions by root.

| Check | Result |
|---|---|
| `cargo build`, `clippy --all-targets`, `fmt --check` (`-p strands-box`, `-p strands-box-shell`, `--all-features`) | Clean: 0 clippy warnings in either package, `fmt --check` clean. `cargo build` prints containment's 68 macOS dead-code warnings on Linux, which predate this change |
| `cargo test -p strands-box --all-features` | **2,035 passed, 0 failed, 7 ignored**, no `skipping:` lines. The 3 flaky startup tests from the earlier runs passed this time. `cargo test -p strands-box-shell --all-features`: 156 passed, 0 failed |
| Unit test `grants_are_the_served_roots_and_bound_what_policy_decides` | Passes. An ungranted workspace isn't served, and only its granted `out` is. Covers write, read and `deny_write` bounds, skipped image paths, and the manifest modes |
| Hostile client, native Box, `BOXFS_DIR_FDS=4` | **66/66**: the 63 earlier checks plus 3 new ones. No expectation changed. One label changed: "CREATE under a writable grant (no policy decision)" is now "(policy permits)", because the CREATE is now decided and passes only because `grant_rw` permits it |
| The 3 new checks | An ungranted sibling of the workspace (`~/boxfs-sibling`) gives `ENOENT`. The CREATE under a write grant shows up in the decision log. A CREATE of `~/.box-claude/forbidden.txt` inside a write grant gives `EACCES` from the `forbid` |
| Old binary, same config with `~/work` granted | **62/66.** It fails the decision-log check and the `forbid` check, and also **`LOOKUP .env (policy forbids)`**, which gave ok: once the workspace was granted, the old design read `.env` without asking policy. The 4th failure is the walk through `esc-dir`, which gave `ENOTDIR` instead of `EACCES`, because the granted walk skipped the floor's verdict. The sibling check passes on both binaries |
| Decisions by root in the native run | `~/work` 45 permits and 3 denials, `~/boxfs-rw` 3, `~/boxfs-ro` 3, `~/.box-claude` 1 permit and 1 denial (the `forbid`) |
| `boxfs.sh` in the pair, TTL 1 s and TTL 0 | **Every check line is identical** to the previous binary at both TTLs, and the two TTLs match. Only the mount lines changed: `~/work` is now `(rw)` instead of `(policy)`, and the stub's `/handoff` and `/poc/stub.sh` fail to bind-mount. Policy has no permit for them, so their root LOOKUP is denied. Before, both were served into the agent VM unasked, `/handoff` read-write. That is the trusted VM's handoff directory, holding `box.log` and the decision records |

**Claude session** (`~/wl-claude.sh grants1`, session 3's config plus the `~/work` grant, same task):

| | Session 3 | Symlinks session | This session |
|---|---|---|---|
| Task | Done | Done | **Done.** Both features, `cargo test` and `jest` passing, both commits, `ms/.git/COMMIT_EDITMSG` read back through the mount. Glob isn't available in the session, as before |
| Wall / turns / cost | 195 s, 48, $0.75 | 228 s, 40, $0.61 | **252 s run (Claude's own 245 s), 58 turns, $0.92** |
| Tool calls | Bash 25, Edit 11, Read 5 | — | Bash 33, Read 10, Edit 9, ToolSearch 4, Glob 1 |
| Bash exit 1 | 2 heredoc | 2 heredoc | **3, all the heredoc pin bug** (gap 9a): Claude retried one commit before switching to several `-m` flags. One more Bash call hit the known glob bug (shell#421: `grep … src/*.rs`, "host path does not exist"), which Claude reported as failed but which didn't return exit 1 |
| Decisions | 2,268 | 109,950 | **8,087.** Filesystem: `~/.box-claude` 3,712 permits and 1 denial, `~/work` 3,184 permits and 1 denial, `/dev` 391 |
| Denials | 22 + 1 + 1 | 10 + 1 + 1 | 32× `fs:read` of the two `claude` binaries (the snapshot's lookups, as before), 1× `net:connect` bedrock (as before), 1× boxfs-floor hard link on `~/.box-claude/config/.claude.json` (as before), 1× `no_env` on `~/work/.env` (Shell, a recursive search). **New:** 2× `/handoff` and 2× `/poc/stub.sh`, which are agent-init's bind mounts of the stub's grants, now correctly unreachable |
| Box fds | 154 | — | Peak 143 |

The new denials need no pack rule: they are the stub's own grants, which the agent VM should never
have reached. `~/.box-claude` was the one root whose effects moved from undecided to decided, and
`agent_scratch` permits all 3,712 of them. That is the cost of mediating Claude's config and
transcript I/O, about as many decisions as the workspace itself. It is the likely reason this
session is slower than the earlier ones, together with session-to-session noise in turns. A pack
that knows these files are the agent's own could still permit them with one rule, but the decision
is policy's, not the mount's.

**Deployment.** The host build is `~/box-vmfs`, from the working tree on top of `7898eb7c`, in
`~/run/box-core/box` and in the trusted VM rootfs. The previous binary is kept at
`~/run/box-core/box.prev-7898eb7c`. The host logs are `~/grants-hostile.log`,
`~/grants-hostile-prev.log`, `~/grants-boxfs-{1000,0}.log` and `~/wl-out/grants1/`. The instance is
left running, with no SG or IAM changes.
