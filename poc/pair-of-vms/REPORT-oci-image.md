# POC: the agent VM boots an OCI image, and the trusted VM holds no tools

**Question.** Can every program the agent runs, both tools and stdio MCP servers, come from an OCI
image in the agent VM? Can the trusted VM hold no copy of any of them, while Box Shell still decides
each spawn and the broker decides every MCP frame?

**Answer.** Yes.

- **Image prep.** The operator names an image, or Box uses a small default one. A host script
  unpacks it under its digest, adds Box's own read-only layer, and writes a manifest of
  `{image digest, files: {path: sha256}}`.
- **What Box reads.** Box reads the manifest, not the trusted VM's filesystem. From it, Box
  resolves each `[tool.*]` and `[mcp.*]` program and pins its identity (image digest + path +
  sha256). It refuses at startup any program the image lacks.
- **What the agent VM checks.** Before running anything, the exec helper checks the digest the VM
  booted and each file's hash.

The trusted VM's rootfs lost git, cargo, rust, node, npm, gcc and binutils (1.7 GB to 1.1 GB). The
workload smoke, a real stdio MCP server (`mcp-server-fetch`) and a full Claude session all pass
against it.

## What changed

| Piece | Where | What it does |
|---|---|---|
| Image manifest | `crates/box/src/run/agent_image.rs` | Reads `STRANDS_BOX_AGENT_IMAGE_MANIFEST` once. Finds a program by absolute path, or by bare name on the table's search path. Builds the startup refusal and binds Box Shell's program identities to the image |
| Shell identities | `crates/shell/src/program.rs` (`bind_programs_to_image`) | When an image is bound, program lookup resolves through the manifest instead of `canonicalize()`. So `shell:spawn`'s `program_path` is the image's real path, the same identity policy names today |
| Startup refusal | `run/commands.rs` (`leave_out_absent`, `ConfiguredCommand::from_image`) | A `[tool.*]` or contained `[mcp.*]` table whose program is missing from the manifest fails startup |
| Remote launch | `run/contain/boundary.rs` (`Boundary::remote`) | The image counterpart of `Boundary::translate`. It keeps the same checks (home and box-state, identity against the approved command, workspace canonicalization, composed environment and trust bundle) and sends digest, path, sha256, argv, environment and cwd |
| Tool spawns | `run/hosted.rs` (`tool_spawner`), `remote_exec.rs` (`run_image`) | After the `shell:spawn` decision, sends a request that includes the image digest |
| MCP servers | `run/broker/host.rs` (`start_mcp_server`), `RunningMcpServer::from_remote`, `remote_exec.rs` (`stream`) | `authorize_mcp_start` decides using the image identity. Box opens a stream to the helper and hands it to a local `exec-helper attach` child with plain stdin and stdout pipes, so the broker reads and decides each frame exactly as for a local server |
| Exec helper | `exec-helper/src/main.rs` | `--image` names the digest the VM booted. It refuses requests for another image, checks each file's sha256, streams as well as captures, and kills the process group when either side closes. New modes: `relay`, `drop UID GID PROG...` and `attach`. Built static with musl |
| Box's layer | `host/box-layer.sh`, `agent-vm/image-boot.sh`, `agent-vm/image-init.sh` | A read-only virtio-fs share at `/.box`: static busybox, the helper, Claude Code (Linux arm64) and Box's init. A stub in the image rootfs (`/.box-boot`) mounts the layer and runs the init, so the image's entrypoint never runs |
| Image prep | `host/oci-rootfs.sh`, `host/image-manifest.py` | `podman build` (optional), then `podman export` into a rootfs dir per image. Hashes the programs `box.toml` declares, resolving symlinks inside the rootfs, and lists declared programs it can't find |
| Images | `workload/image/Dockerfile`, `agent-vm/default-image/Dockerfile` | Workload: Fedora 44 with git, node 22, npm, rust 1.100.0, gcc, python3 and `mcp-server-fetch`. Default: Debian trixie-slim with bash, coreutils, CA certs and git |
| Trusted VM | `host/pair-run.sh`, `policy-vm/policy-init.sh` | Boots a rootfs with the tool packages removed, mounts the manifest read-only at `/image`, and sets the switches |
| Workload | `workload/box-image.toml`, `policy-image.dw`, `wl-mcp.sh`, `mcp.json`, `box-default*.toml`, `task-*.txt` | `[mcp.fetch]`, `mcp:call` permits, a permit for example.com and a forbid for example.org |

Policy is unchanged in shape: `program_path == "/usr/bin/git"` now names the image's file, and the
manifest pins its sha256.

## Results

| Check | Result |
|---|---|
| `cargo build` / `clippy --all-targets` / `fmt --check` (`-p strands-box -p strands-box-shell --all-features`) | Clean, 0 owned warnings; 3 new unit tests |
| `cargo test -p strands-box --all-features --no-fail-fast` | 2,041 passed, 0 failed, 7 ignored, no `skipping:` |
| `cargo test -p strands-box-shell --all-features` | 156 passed, 0 failed |
| Helper | build, test, clippy and fmt clean |
| Smoke, no tools in the trusted VM | 11/11 steps exit 0, including jest (167 passed) and `cargo test`. 50 s; 9 programs ran in the agent VM |
| Where it ran | `whereami` through Box Shell printed `vm=agent uid=0`; run directly by the agent, `uid=1000` |
| Deny | `git push` denied by `no_git_push` in the trusted VM, exit 126; the helper received 0 push requests |
| Latency (100 runs) | 6.2 ms per spawn through Box Shell, 3.7 ms run directly, 1.2 ms for builtin `true` |
| Tamper | An edited `whereami` was refused on sha256 mismatch (exit 126); restored, it ran |
| Missing tool | `[tool.rg]`, and `[tool.cargo]` against the default image, both refused at startup: "its program rg on PATH /usr/bin:/bin is not in the agent image … Add the program to the image, or remove this table" |
| MCP probe: server | `initialize` and `tools/list` work; `ps` in the agent VM shows python3 running `mcp-server-fetch` |
| MCP probe: fetches | example.com returned "Example Domain"; example.org denied by `no_example_org_connect` at the gateway |
| MCP Claude session | 4 turns, 11 s, $0.04; 2 fetch calls, 1 expected denial. The helper logged the stream (12.2 s) |
| Default image | 4 turns, 6 s, $0.08. Builtins work and `git --version` runs from the image (2.47.3). `ls /usr/bin` fails: `ls` is a Shell builtin running in the trusted VM, where `/usr/bin` isn't granted |

| Full Claude session | Turns | Wall | Cost | Bash errors | Programs run in agent VM | Box fd peak |
|---|---|---|---|---|---|---|
| `oci-claude` (image, no tools in the trusted VM) | 42 | 253 s | $0.57 | 3, none regressions | 18 (git 14, cargo 3, npx 1) | 886 |
| `rexec-claude` | 42 | 273 s | $0.63 | 0 | 17 | 914 |
| `grants1` | 58 | 252 s | $0.92 | 3 | — | 143 |

`oci-claude` finished both tasks (169/169 jest) with 91,428 decisions. Its Bash errors were a grep
with no match, a `cat` with exit 1, and `git commit -m "$(cat <<'EOF'...)"` reaching git as an empty
message: Box Shell's existing heredoc-in-command-substitution bug (fixed upstream; the pin needs a
bump). Claude retried with a plain `-m`.

## Reproduce

On the test host (libkrun 1.19.8 with `libkrun-forward.patch`, podman):

1. Build `box` from this branch. Copy the policy rootfs to `/srv/vm/policy-notools`, remove the
   tool packages in it with `rpm -e --nodeps git-core cargo rust rust-std-static nodejs22
   nodejs22-npm nodejs22-libs nodejs22-full-i18n gcc cpp binutils`, and install `box` there.
2. Build the helper with `cargo build --release --target aarch64-unknown-linux-musl` in
   `exec-helper/`, install it in the policy rootfs, then run
   `host/box-layer.sh <helper> <claude-linux-arm64>` and `host/oci-poc-share.sh`.
3. Prepare both images:
   - `host/oci-rootfs.sh localhost/box-workload:poc workload/box-image.toml workload/image workload/image/Dockerfile`
   - `host/oci-rootfs.sh localhost/box-default:poc workload/box-default.toml agent-vm/default-image agent-vm/default-image/Dockerfile`
4. Run `oci-wl.sh oci-smoke wl-smoke.sh`, `oci-wl.sh oci-exec wl-exec.sh`, `oci-wl.sh oci-mcp
   wl-mcp.sh`, `WL_MCP=mcp.json WL_TASK=task-mcp.txt oci-claude.sh oci-mcp-claude`,
   `oci-claude.sh oci-claude`, and `IMAGE=localhost/box-default:poc WL_TOML=box-default.toml
   WL_TASK=task-default.txt oci-claude.sh oci-default-claude`. For the missing-tool case, use
   `IMAGE_MANIFEST_FOR=box-default-missing.toml` with `oci-wl.sh`.
5. Summarize with `python3 host/claude-summary.py ~/wl-out/<name>/claude.jsonl`.

## Open gaps

- **The agent isn't sandboxed inside its VM,** so it can run image programs directly, bypassing
  Shell. That's the next increment.
- **Remote tools and MCP servers run as root with no sandbox** in the agent VM; the helper only
  checks identity.
- **Children of a tool or MCP server aren't spawn-mediated.** readabilipy inside `mcp-server-fetch`
  spawned npm; only the gateway saw it (and denied `registry.npmjs.org`).
- **Shell builtins and coreutils run in the trusted VM, not the image,** so `ls /usr/bin` fails
  against the default image.
- **The harness doesn't propagate the startup refusal:** the agent VM still boots and
  `policy-init` reports "box exit=0".
- **The image isn't verified on the host.** The manifest is as trustworthy as the host prep
  script; nothing re-hashes the unpacked layers, and an unprivileged unpack drops owners and
  device nodes.
- **The manifest is computed per `box.toml`,** so a changed `box.toml` needs a new manifest.
- **The alias and Claude Code are dynamic glibc,** so the image needs glibc. A static alias was
  built but isn't used.
- **Grammar bindings refuse image programs.** No grammar was tested.
