# POC: the agent runs only Box's aliases, and what policy approved is what runs

**Question.** In the agent VM, can the agent be stopped from running image programs itself, which
bypasses Box Shell and `shell:spawn`? Can it be stopped from reaching Box's vsock ports directly?
And can the exec helper guarantee that the file it checked is the file it runs?

**Answer.** Yes, apart from one residual path, covered under open gaps.

- **The sandbox.** The exec helper's new `sandbox` mode starts the agent (uid 1000) in a private
  mount namespace. Every mount there is `noexec`. Only Claude Code, Box's aliases, and the ELF
  loader and libraries they load are bind-mounted back as exec-capable. A seccomp filter refuses
  `socket(AF_VSOCK)` and `io_uring_setup`, and `no_new_privs` is set.
- **The image root.** It is read-only for everyone in the VM, root included.
- **The helper.** It opens each tool once, hashes that descriptor, and runs that same descriptor
  with `execveat(fd, "", .., AT_EMPTY_PATH)`.

The smoke, the exec probe, the MCP probe and a full Claude session all pass. Claude Code needed no
exec beyond itself and the aliases.

**Why not Landlock.** The guest kernel has no Landlock. The launcher loads the distro's libkrunfw
5.6.2, kernel 6.12.109, where `landlock_create_ruleset` returns ENOSYS and securityfs is absent.
The libkrunfw 6 build on the host (kernel 7.3, Landlock enabled) isn't the one libkrun loads.

The `noexec` approach is needed on a Landlock kernel too. Landlock's `EXECUTE` right is checked at
`execve` and on the ELF interpreter, not at `mmap(PROT_EXEC)`. The loader has to be executable for
Claude Code to start, so `ld-linux /usr/bin/git` would map git and run it. `noexec` mounts refuse
that mapping (EPERM). Landlock would add per-file `execve` precision on top.

## What changed

| Piece | Where | What it does |
|---|---|---|
| `exec-helper sandbox [--exec PATH]... -- UID GID PROGRAM ARGS` | `exec-helper/src/sandbox.rs` | As root: resolves each `--exec` file's ELF interpreter and `DT_NEEDED` closure (headers only); sets `user.max_user_namespaces=0` and `vm.memfd_noexec=2`; `unshare(CLONE_NEWNS)`; bind-remounts every mount `noexec,nosuid`; bind-mounts each allowlisted file and library back without `noexec`; drops to UID/GID with no groups; sets `no_new_privs`; installs seccomp (arm64 only; `socket(AF_VSOCK)` → EACCES, `io_uring_setup` → EPERM); execs PROGRAM. Any failure exits 126 before PROGRAM runs |
| Exec by verified descriptor | `exec-helper/src/main.rs` (`open_verified`, `command_for`) | After the existing checks (image digest, absolute paths, `realpath == identity`), opens the identity `O_RDONLY\|O_CLOEXEC\|O_NOFOLLOW`, checks it's a regular file with `fstat`, hashes that fd, and in the child calls `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`. For a `#!` script the child clears `FD_CLOEXEC` first, because the kernel hands the interpreter `/dev/fd/N`. Log lines say `exec=fd` |
| Agent init | `agent-vm/image-init.sh` | Tool caches become root-only tmpfs (the image dirs were owned by uid 1000). The agent's `~/.cache` is a uid 1000 tmpfs. The aliases are root:root 0555. Once every mount point exists, `mount -o remount,ro /`. The harness starts the agent through `box-exec-helper sandbox --exec /.box/agent/claude --exec <each alias> -- 1000 1000 ...` |
| Harness | `agent-vm/image-claude.sh`, `workload/wl-*.sh`, new `wl-sandbox.sh`, `host/oci-poc-share.sh` | Each agent action runs inside the sandbox as uid 1000. `wl-sandbox.sh` tries each escape |
| Escape probe (test only) | `exec-helper/src/bin/sandbox-probe.rs` | A static stand-in for a hostile agent, allowlisted only in the probe scripts |
| Image hash timing | `agent-vm/hash-tree.sh` | Hashes every regular file on the image root, twice |

Box code is unchanged: the wire format and Box Shell's decisions are the same.

## Results

| Check | Result |
|---|---|
| Helper build, test, clippy, fmt (native and musl) | Clean, 0 warnings. 8 tests, 7 new. The two path-swap tests fail when the exec is pointed back at the path (checked in a scratch copy) |
| Kernel probe | Landlock: ENOSYS; securityfs absent. seccomp and mount and user namespaces present |

### Escapes, as uid 1000 inside the sandbox

| Attempt | Result |
|---|---|
| `execve` git, bash, busybox, the helper | EACCES |
| `ld-linux-aarch64.so.1 /usr/bin/git` | "failed to map segment" |
| Copy git to `/tmp` or the workspace, `chmod +x`, exec | EACCES |
| A memfd copy of git, exec | EACCES / EPERM |
| The loader on that memfd | git mapped, then its library `libpcre2-8` failed to map (see open gaps) |
| `unshare(CLONE_NEWUSER)` | ENOSPC |
| vsock to 2:1029 (exec) and 2:1024 (broker) | EACCES |
| `io_uring_setup` | EPERM |
| Write `whereami`, git, `libc.so.6`; create `/usr/bin/new-tool` | EROFS (root gets EROFS too) |
| Write or create in the aliases dir | EACCES |
| Same probe without the sandbox | vsock 1024 connects, git runs |
| The allowed path: the bash alias running `git --version` | Works; the helper logged `RAN cid=2 /usr/bin/git ... exec=fd` |
| Cost of entering the sandbox | 11.9 ms, against 1.6 ms for the old privilege drop |

### The workload, compared with the `oci-*` runs

| Run | Before | Now |
|---|---|---|
| `wl-smoke.sh` | 11/11, 50 s | 11/11, jest 167, 58 s (about 2.4 s from an earlier, slower sandbox entry; the rest not investigated) |
| `wl-exec.sh`: the agent runs git itself | Ran | EACCES |
| `wl-exec.sh`: `git push` | Denied by `no_git_push` | Same; 0 push requests reached the helper |
| `wl-exec.sh`: per spawn through Shell | 6.2 ms | about 6.0 ms |
| `wl-exec.sh`: tamper | Helper refused an edited `whereami` | The agent can't edit it (EROFS); the refusal is covered by a unit test |
| `wl-mcp.sh` | Works | Works: example.com fetched, example.org denied, the server ran by fd |

| Full Claude session | `oci-claude` | `sbx-claude` |
|---|---|---|
| Task | Done | Done: both features, jest 169/169, both commits |
| Turns / wall / cost | 42 / 253 s / $0.57 | 55 / 335 s / $0.84 |
| Bash errors | 3, none regressions | 3, all the Box Shell heredoc-in-`$(...)` empty-commit-message bug, hit three times instead of once; that accounts for the extra turns |
| Programs run in the agent VM | 18 | 20, all `exec=fd` |
| Decisions / Box fd peak | 91,428 / 886 | 92,333 / 885 |
| Sandbox-caused failures | — | None: no EACCES, EROFS or EPERM in the transcript or stderr |

Box's layer ships Claude Code without ripgrep, so Glob and Grep weren't available and ripgrep
wasn't exercised. Adding it means adding `rg` to the layer and to `--exec`.

### Is a full-image hash at boot worth it?

17,115 files (1.08 GB) hashed in 1.36 s, then 1.14 s, on 4 CPUs with a warm host page cache.
Cheap, but not worth it: the host is trusted, the root is read-only before anything runs, and the
helper hashes each program it runs through the descriptor it executes. Libraries and interpreters
are covered by the read-only root. Checking the host's prep (re-hashing unpacked layers against the
image digests) belongs on the host.

## Reproduce

On the test host, with the setup in `REPORT-oci-image.md`:

1. Build the helper and probe with `cargo build --release --target aarch64-unknown-linux-musl` in
   `exec-helper/`, then run `host/oci-poc-share.sh` and `host/box-layer.sh <helper> <claude-linux-arm64>`.
2. Run `oci-wl.sh sbx-probe /usr/bin/bash /poc/wl-sandbox.sh`, `oci-wl.sh sbx-smoke /usr/bin/bash
   /poc/wl-smoke.sh`, `oci-wl.sh sbx-exec /usr/bin/bash /poc/wl-exec.sh`, `oci-wl.sh sbx-mcp
   /usr/bin/bash /poc/wl-mcp.sh`, and `oci-claude.sh sbx-claude`.
3. For hash timing, boot the image rootfs alone and run `/usr/bin/bash /poc/hash-tree.sh`.
4. Summarize with `python3 host/claude-summary.py ~/wl-out/sbx-claude/claude.jsonl`, and grep
   `exec=fd` in `~/wl-out/<run>/exec-helper.log`.

## Open gaps

- **Userland exec remains.** The agent can still run a program's bytes in its own address space: a
  static binary loaded from a memfd, or a loader in anonymous JIT memory (Claude Code is a Bun
  binary with a JIT). Such code runs with the agent's authority only (boxfs-mediated files, the
  gateway, no vsock) but isn't decided by `shell:spawn`. Refusing `memfd_create` in seccomp would
  close the easy variant; whether Claude Code needs it is untested.
- **No Landlock in this guest kernel,** so the allowlist is per file through bind mounts and the
  libraries are `execve`-able too. Moving to the libkrunfw build with Landlock would add `EXECUTE`
  precision; the `noexec` layer stays either way.
- **VM-wide sysctls:** `max_user_namespaces=0` and `memfd_noexec=2` apply to the whole VM. A future
  tool sandbox that needs user namespaces would have to filter `clone`/`unshare` with seccomp
  instead.
- **The allowlist is hardcoded** to Claude Code and the aliases. `[agent] command` would need
  translating into an allowlist, and `[agent.filesystem] exec` grants aren't honored yet.
- **Tools and MCP servers are still unsandboxed root,** though the read-only root and root-only
  caches stop them rewriting the image or each other's caches.
- **Caches are per run** (tmpfs). A workload with real dependencies refetches each run unless a
  root-owned persistent cache is added.
- **Seccomp is arm64-only** by design.
