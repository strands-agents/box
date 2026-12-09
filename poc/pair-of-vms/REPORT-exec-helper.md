# POC: tools run in the agent VM, decided in the trusted VM

**Question.** Can the programs Box Shell spawns (git, cargo, npm) run in the agent VM, while Box
Shell in the trusted VM still decides every spawn?

**Answer.** Yes. Box Shell still makes the `shell:spawn` decision, selects the tool and composes
its environment in the trusted VM. Box then sends the spawn to a small exec helper in the agent VM.
The helper checks the program's sha256 against the file Box bound, runs it, and returns status,
stdout and stderr. The workload smoke passes, and so does a full Claude session.

The tools' workspace writes now reach the workspace through boxfs, so each `git commit` object and
each cargo build artefact is a policy decision. Natively a tool runs against the kernel and makes
none.

A remote spawn costs about 7 ms through Box Shell, against 36 ms for today's contained local spawn.
That comparison isn't fair yet: the remote tool runs with no sandbox at all.

## What changed

| Piece | Where | What it does |
|---|---|---|
| Remote spawner | `crates/box/src/run/remote_exec.rs`, a 10-line branch in `hosted.rs` `tool_spawner` | Reads `STRANDS_BOX_REMOTE_EXEC=vsock:<cid>:<port>` or `unix:<path>`. After `Boundary::translate` and the working-directory check, so the decision, tool selection, egress record and composed environment are unchanged, it sends the executable, canonical identity, the identity file's sha256, `argv[0]`, arguments, environment and cwd. It streams stdin and returns the captured outcome. A helper refusal becomes a spawn error (status 126). Dropping the future shuts the socket, and the helper kills the tool's process group. `REMOTE_EXEC_TRACE=1` logs one line per spawn. Linux only |
| Exec helper | `exec-helper/` (Rust, std only) | Listens on vsock port 1029 in the agent VM and accepts only peer CID 2. Refuses unless `realpath(executable)` is the identity Box sent and the file hashes to Box's sha256. Runs exactly that argv, cwd and environment (`env_clear`) in a new process group, as root, and logs every request. Holds no policy |
| Wiring | `agent-vm/agent-init.sh`, `policy-vm/policy-init.sh`, `host/pair-run.sh`, `host/wl-run.sh` | `REMOTE_EXEC=1` starts the helper as root before the agent drops to uid 1000. The agent VM's guest-listen port 1029 and the policy VM's connect-out port 1029 map to one host socket, so libkrun itself is the relay. Box gets `STRANDS_BOX_REMOTE_EXEC=vsock:2:1029` |
| Workload | `workload/box.toml`, `policy.dw`, `whereami`, `wl-exec.sh`, `wl-env.sh`, `host/tool-writes.py` | `[tool.whereami]` (same script in both VMs; only `/etc/box-vm-role` differs), a `no_git_push` forbid on `shell:spawn` (`program_path == "/usr/bin/git"` and `arg1 == "push"`), probes, and a counter of decisions on `.git/` and `target/` |
| Agent VM rootfs | the test host | The same package versions as the trusted VM: cargo and rust 1.100.0, gcc 16.2.1, binutils 2.46.1, nodejs22-npm 10.9.8. git, cargo, rustc, rustdoc, node-22, `npm-cli.js`, `npx-cli.js`, bash and whereami hash the same in both VMs |

The cwd Box sends, such as `/home/box/work/semver`, is the same path in the agent VM, because boxfs
mounts each grant at its absolute path. The trust bundle and the proxy and OTLP ports also match.

## Results

| Check | Result |
|---|---|
| `cargo build`, `clippy --all-targets`, `fmt --check` (`-p strands-box --all-features`) | Clean, 0 owned warnings. Three new unit tests |
| `cargo test -p strands-box --all-features --no-fail-fast` | 2,038 passed, 0 failed, 7 ignored, no `skipping:` lines. No test takes the remote path |
| Smoke, remote | All 11 steps exit 0: git, node, npm, `cargo build`, jest (167 passed), `cargo test`. 55 s, against 35 s local; the agent VM's cargo cache started cold |
| Where it ran | `whereami` through Box Shell printed `vm=agent uid=0` remote and `vm=policy` local. The helper logged every spawn from `cid=2` |
| Tool writes go through boxfs | `git add` plus `git commit`: 477 decisions on `.git/` remote, 0 local. Whole smoke: about 28,900 filesystem decisions remote, 16 local |
| Deny | `git push origin HEAD` denied in the trusted VM by `no_git_push`, exit 126. The helper log has 0 `push` requests. The next `git log` ran normally. `git -C semver push` (`arg1 = -C`) would not match this rule |
| Hash mismatch | The agent (uid 1000) edited its copy of `whereami`. The helper refused it: `sha256 mismatch`, exit 126. Run directly by the agent, the tampered copy ran |
| Cancellation | Killing the Box Shell client stopped a remote 30 s `node` within 12 ms |
| A tool's environment | `/proc/<pid>/environ` of the root tool: `Permission denied` for uid 1000 |

### Claude session

| | `grants1` (REPORT-boxfs-workload.md) | `rexec-claude` |
|---|---|---|
| Task | Done | Done: both features, jest (169) and cargo tests passing, both commits |
| Wall / turns / cost | 252 s, 58 turns, $0.92 | 273 s, 42 turns, $0.63 |
| Bash errors | 3 exit 1s (heredoc bug) | 0. The heredoc bug still emptied both commit messages; git exited 0 and Claude amended both. The glob bug hit twice |
| Spawns through the helper | — | 17, all status 0 |
| Decisions | 8,087 | 90,352: 63,360 `fs:read` on `ms/node_modules` (jest), about 18,000 on `semver/target`, about 2,400 on `.git` |
| Denials | — | 272 hard links refused by the boxfs floor in `target` and `.git`; git and cargo fall back. No tool failed |
| Box fds, peak | 143 | 914 |

No outcome regressions. Wall time is about 8% longer, which fits tools' file I/O now paying
per-operation policy.

### Spawn latency (100 × `git --version`)

| Path | Per spawn |
|---|---|
| Box Shell, remote | 7.2 ms (round trip 3.8–4.5 ms) |
| Box Shell, local (contained leaf box, today) | 36 ms |
| The agent running git itself | 3.8 ms |
| Box Shell builtin `true` | 1.1 ms |

Local is slower only because it builds a containment sandbox per spawn, which remote doesn't do yet.

## Environment and secrets

The remote path sends exactly what `boundary::environment::compose` builds: a phantom per
credential binding, `HOME`, the `[tool.<name>.env]` literals, the proxy and OTLP variables,
`PWD`, `USER`, `PATH`, the six trust variables, and the fixed AWS signing placeholders for an
`aws://` route. No plaintext secret from a credential binding crosses: the gateway in the trusted
VM substitutes or signs the real credential. A secret an operator writes as a literal in
`[tool.*.env]` is sent as is; a native box hands it to the tool anyway. Arguments and environment
cross the host socket in clear; the host is trusted here.

## Open gaps

1. **The agent isn't sandboxed inside its VM.** It can exec any program in its rootfs directly,
   bypassing Box Shell and `shell:spawn`. That is the next increment.
2. **Tools aren't sandboxed in the agent VM.** They run as root with no `[tool.*.filesystem]`
   grants or containment profile; `egress:native` tools have no path; a workspace git hook runs as
   root. Their workspace effects are decided through boxfs instead of one `shell:spawn` verdict
   covering the process tree, so policy must permit tool writes.
3. **Root and a uid workaround.** boxfs reports files as uid 1000, so a non-root tool uid can't
   write the workspace. The helper sets `SUDO_UID=1000` to get past git's "dubious ownership".
   npm lifecycle scripts as root weren't exercised. A sandboxed tool uid with an id-mapped mount is
   the cleaner shape.
4. **Identity covers only the program file**, not the shebang interpreter, shared libraries or the
   toolchain cargo runs, and the helper hashes then execs by path. The agent rootfs is
   agent-writable (files owned by uid 1000), so the agent could swap a library or interpreter.
5. **The helper authenticates only the CID.** Any host process that can open the socket can run
   anything as root in the agent VM.
6. **Two installs to keep in step.** A version skew fails closed but breaks the tool. `CARGO_HOME`
   and the npm cache live unmediated in the agent VM (root-only `0700`).
7. **Policy cost moves to boxfs**: jest alone made 63k read decisions.
8. **Not moved:** stdio MCP servers and Monty still run in the trusted VM. Output is captured, not
   streamed (1 GiB cap per stream).

## Reproduce

```sh
# Locally
cargo build -p strands-box -p strands-box-containment --all-features
cargo test -p strands-box --all-features --no-fail-fast
(cd poc/pair-of-vms/exec-helper && cargo test --release && cargo build --release)

# On the test host, after installing Box into the policy VM rootfs, the helper at
# /usr/local/libexec/box-exec-helper in the agent rootfs, whereami in both, and
# /etc/box-vm-role in each:
REMOTE_EXEC=1 ~/wl-run.sh rexec-exec  /poc/wl-exec.sh    # whereami, git commit, push denied, latency, tamper
~/wl-run.sh              local-exec  /poc/wl-exec.sh     # the same, tools local
REMOTE_EXEC=1 ~/wl-run.sh rexec-smoke /poc/wl-smoke.sh   # git, cargo, npm
REMOTE_EXEC=1 ~/wl-run.sh rexec-env   /poc/wl-env.sh     # environment, /proc access, cancellation
REMOTE_EXEC=1 ~/wl-claude.sh rexec-claude                # Claude session
python3 host/tool-writes.py ~/wl-out/<run>/records.jsonl
```
