# PROTOTYPE: Box as a pair of VMs, with a policy-mediated virtio-fs

Throwaway prototype material, not product code. The question it answers: can the agent run in one
VM and Box's trusted process in another, with a thin host, while the agent's own file syscalls
still reach the workspace only through Box's policy?

Firecracker is the VM monitor now: both VMs run on the `box` branch of
[ferdingler/firecracker](https://github.com/ferdingler/firecracker/tree/box), Marc Brooker's fork
with in-place reset plus a vhost-user-fs device. The prototype began on libkrun, and that path is
removed from this branch. Every report except `REPORT-firecracker.md` describes runs on the
superseded libkrun path, as does `fs-path.html`. Their reproduce steps name launchers and patches
that are no longer here; Git history has them.

boxfs was called vmfs until the rename commit, so earlier commits, the reports' commit references,
and the branch name use `vmfs` paths and `VMFS_*` variables.

| Piece | Where |
|---|---|
| boxfs, the FUSE server inside Box, plus the reach floor's no-follow mode for symlinks | `crates/box/src/run/broker/boxfs/`, `reach.rs`, `shell.rs` on this branch |
| Both VMs on Firecracker: the fork's vhost-user-fs device, a host relay into boxfs, and a vsock bridge | `vufs-relay/`, `host/fc-*.sh`, `host/fc-vsock-bridge.py`, `agent-vm/fc-*.sh`, `policy-vm/box-fc.toml` |
| VM init and guest-side scripts | `agent-vm/`, `policy-vm/`, `workload/` |
| Remote tool exec: Box decides, the agent VM's exec helper runs (not yet ported to Firecracker) | `crates/box/src/run/remote_exec.rs`, `exec-helper/` |
| Agent VM booted from an OCI image; the trusted VM holds no tools | `crates/box/src/run/agent_image.rs`, `crates/shell/src/program.rs` (`bind_programs_to_image`), `host/oci-*.sh`, `host/box-layer.sh`, `host/image-manifest.py`, `agent-vm/image-*.sh`, `workload/image/`, `agent-vm/default-image/` |
| The agent's sandbox in its VM: an exec allowlist, no direct vsock, a read-only image root, and exec of the verified descriptor | `exec-helper/src/sandbox.rs`, `exec-helper/src/main.rs` (`open_verified`, `command_for`), `agent-vm/image-init.sh` |
| The agent VM's network broker: programs that ignore the proxy variables still leave only through Box's gateway | `exec-helper/src/netbroker.rs`, `exec-helper/src/sandbox.rs` (`--net-broker`), `agent-vm/image-init.sh`, `workload/wl-net.sh`, `workload/net-py.py` |
| The broker, part 2: real DNS from the trusted VM, tunnels named by SNI or `Host`, the gateway serving TLS, plaintext HTTP/1 or raw bytes in a tunnel (HTTP or TLS never raw, even late or after a server's greeting), trust stores for GnuTLS/NSS and Java, `getpeername`, tools as their own uid | `exec-helper/src/netbroker.rs`, `exec-helper/src/main.rs` (`--tool-uid`), `crates/egress-gateway/src/proxy/server.rs` (`serve_tunnel`) on this branch, `policy-vm/policy-init.sh` (vsock 1030), `agent-vm/image-init.sh`, `workload/net-matrix.sh`, `workload/net/` |
| Test suites | `host/boxfs-hostile.py` (raw FUSE frames), `agent-vm/boxfs.sh`, `agent-vm/coherence.sh`, `workload/` (`wl-sandbox.sh` with `exec-helper/src/bin/sandbox-probe.rs` for the sandbox) |
| Findings on Firecracker | `REPORT-firecracker.md` |
| Findings on the superseded libkrun path | `REPORT.md` (the pair of VMs), `REPORT-boxfs.md`, `REPORT-boxfs-workload.md`, `REPORT-boxfs-concurrency.md`, `REPORT-boxfs-macos.md`, `REPORT-vhost-user-fs.md`, `REPORT-exec-helper.md`, `REPORT-oci-image.md`, `REPORT-agent-sandbox.md`, `REPORT-egress-broker.md`, `REPORT-egress-broker-2.md` |
| Step-through diagram of the libkrun file path | `fs-path.html` |

Notes:

- On Firecracker only the file path runs: boxfs, coherence, the hostile-frame client and latency.
  The OCI-image agent, remote tool exec, the agent sandbox and the egress broker have Box and guest
  code here (`host/oci-rootfs.sh`, `host/box-layer.sh`, `host/image-manifest.py`,
  `host/oci-poc-share.sh`, `agent-vm/image-*.sh`, `workload/`) but no Firecracker launcher yet.
- Since this branch merged `main`'s gateway caller credentials, the gateway refuses a caller that
  does not present the run's proxy credentials. The exec helper's network broker sends its
  `CONNECT` without them, so its tunnels should now be refused. That path has no Firecracker
  launcher, so this is untested.
- The reports cite the prototype's original commit hashes. On this branch those commits are
  squashed into one.
- Run logs, decision logs and agent transcripts are not included, so references to `results/`
  directories point at files that were not published.
- Box reads `STRANDS_BOX_BOXFS` (`vsock:<port>:<root>` or `unix:<path>:<root>`) as a prototype
  switch; there is no `box.toml` surface yet.
- Box reads `STRANDS_BOX_REMOTE_EXEC` (`vsock:<cid>:<port>` or `unix:<path>`) as a second
  prototype switch: tools Box Shell admits run in the agent VM through `exec-helper/`.
- Box reads `STRANDS_BOX_AGENT_IMAGE_MANIFEST` (a JSON file of `{image, files: {path: {real,
  sha256}}}`) as a third prototype switch. With it, Box resolves `[tool.*]` and `[mcp.*]` programs
  from the agent image instead of its own filesystem, refuses at startup a program the image lacks,
  and runs stdio MCP servers in the agent VM through the helper's streaming mode
  (`STRANDS_BOX_REMOTE_ATTACH` names the local `exec-helper attach` binary).
