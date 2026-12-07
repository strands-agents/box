# POC: Box as a pair of libkrun VMs

**Question.** Can Strands Box run with the agent in one microVM and Box's trusted process in a
second microVM, on a thin host? What breaks, and in particular, why is the filesystem the hard part?

**Answer.** It works.
- Box Core runs unmodified inside a libkrun guest.
- Claude Code, in a second VM with no network, completed coding tasks through Box.
- Every model call went through the policy VM's egress gateway, which added the real credential.
- Every shell and Python effect was decided by policy in the other VM.

Six real problems showed up. Four have direct fixes. Two need design work: the filesystem, and
what the host must provide to the policy VM.

Throwaway code. Scripts are in this directory. Nothing in production crates changed.

## Setup

| | |
|---|---|
| Host | EC2 `c7g.metal` (Graviton, real KVM), Fedora 44, (the test host), us-west-2, a test AWS account. No inbound rules; SSH over SSM only. |
| VMM | libkrun 1.19.8 + libkrunfw 5.6.2 (guest kernel 6.12), Fedora packages. One host process per VM (`krun-launch.c`). |
| Box | This branch, release build of `strands-box` and its helpers. |
| Agent | Claude Code 2.1.336, Bedrock `us.anthropic.claude-sonnet-5` |

```text
 host (thin)  ─────────────────────────────────────────────────────────────────────────
   krun-launch[policy VM]    passt --no-map-gw        krun-launch[agent VM]
        │  virtio-net ◄──────── (userspace TCP/IP)          │  no NIC, TSI off
        │  virtio-fs: rootfs, /srv/handoff, (/srv/work)     │  virtio-fs: rootfs, contract (ro)
        │  vsock 1024..1027 (listen) ◄── /tmp/pair/*.sock ──► vsock 1024..1027 (connect)
 ───────┼───────────────────────────────────────────────────┼──────────────────────────
   policy VM                                           agent VM
   strands-box run  (Dogwood, Shell, Monty, gateway)   claude (uid 1000)
     workload = stub (stands in for the agent)           bin/bash, python3 → aliases
   socat: vsock 1024 → run/box.sock                    socat: run/box.sock → vsock 1024
          vsock 1025 → gateway 127.0.0.1:P1                   127.0.0.1:P1 → vsock 1025
          vsock 1026 → OTLP 127.0.0.1:P2                      127.0.0.1:P2 → vsock 1026
```

The host does not relay or parse anything. The two libkrun processes meet at host Unix sockets.

## Results

| Check | Result |
|---|---|
| Box's native Linux example inside the policy VM | **Pass**: namespaces, seccomp, grants, refusals |
| Agent → Box shell, Python (Monty) across VMs | **Works.** Policy denies `.env` (`no_env`) and `/proc` (default deny) |
| Agent → Bedrock with phantom AWS keys | **200.** The gateway in the policy VM signs with the real credential (instance role) |
| Agent → unlisted host via gateway / direct | **Refused / no route** |
| Claude Code task, workspace only in the policy VM | **Completes via Bash.** `Read` says "File does not exist"; `Edit` and `Write` are unusable |
| Claude Code task, workspace shared into both VMs | `Read` and `Edit` work, and **policy is bypassed** |
| Root shell in the policy VM (a compromised Box) | No host processes, no host loopback; **gets the host's IMDS role credentials** and every share read-write |

## Findings

### 1. Box itself needed no changes, but it has no "remote workload" mode

The agent contract Box composes is small:
- the environment: phantom keys, proxy settings, and CA variables;
- `trust/cert.pem`;
- the `bin/` alias images;
- `run/box.sock`;
- two loopback TCP ports, one for the egress gateway and one for OTLP.

Three vsock ports carry all of it.

To get the contract out, I ran a stub as Box's workload. It writes its environment to a handoff
directory and blocks until the agent VM exits. A real version needs Box to compose and export the
workload contract instead of spawning the workload. That is a new external interface, which is
frozen and needs approval. The ports are dynamic, so the agent VM can't start until Box reports
them. The handoff took about 0.6 s, including Box's startup.

### 2. libkrun's default networking (TSI) is unsafe here and breaks Box

With no NIC configured, libkrun turns on TSI. TSI turns guest sockets into sockets the host
process opens on the guest's behalf.
- **Host loopback:** a guest read a file from an HTTP server bound to the host's `127.0.0.1`.
- **IMDS:** a guest obtained an IMDS token, the first step to the host's instance-role
  credentials.
- **Box under TSI** grew to about 1,022 sockets within 8 s and then hung at teardown. As a side
  effect, the VMM's fd limit was exhausted (`EMFILE` everywhere in the guest). The root cause
  isn't pinned down.

Fix: the agent VM gets vsock only (`krun_disable_implicit_vsock` + `krun_add_vsock(ctx, 0)`). The
policy VM gets virtio-net through `passt --no-map-gw`, which blocks host loopback.

### 3. The filesystem, part 1: two path namespaces that both assume they are the same

- **The broker protocol carries the caller's cwd.** Box resolves it in the policy VM. The first
  shell call failed with `cannot start in /home/box: policy denied '~'`, because the agent's cwd
  did not exist in the policy VM. It worked only after creating an empty `/home/box/work` in the
  agent VM to match.
- **Claude's Bash wrapper** ends each command with `pwd -P >| /tmp/claude-XXXX-cwd`, then reads
  that file back.
  - The write runs in Box's shell, so it goes to the policy VM's `/tmp`, and policy denies it.
  - The read runs in the agent VM, where the file doesn't exist, so it gets `ENOENT`.
  - So every Bash call reports exit 1, and Claude's cwd tracking is broken.

  Native Box has the same write. There it succeeds, because both sides share one `/tmp` and
  policy permits it.

### 4. The filesystem, part 2: the agent's own tools read its own disk

Claude's `Read`, `Edit`, `Write`, `Glob` and `Grep` are syscalls in the agent VM.
- **Workspace only in the policy VM:** `Read` → "File does not exist", and `Edit`/`Write` refuse
  without a prior `Read`. Claude falls back to Bash, which works but is degraded.
- **The syscalls of one small task**, measured with strace in the agent VM (about 3,600 file
  syscalls in total):

  | Area | Syscalls | Needs mediation? |
  |---|---|---|
  | `~/.claude` (Claude's own state) | 1,303 | no, it can stay private |
  | workspace | 447 | **yes**; mostly `statx` and `realpath`-style probes, plus `Read` getting `ENOENT` |
  | `/tmp` | 97 | no (the cwd handshake from part 1 aside) |

  Most of the workspace traffic is metadata.

### 5. Sharing the workspace with virtio-fs works, and bypasses policy

When the same host directory is shared into both VMs:
- **Unmediated access:**
  - Through Box's shell, `cat .env` is denied by policy (`no_env`). Natively, the agent reads it
    without any check.
  - Renames and deletes don't go through policy.
  - Box's decision log never sees any of it.
- **Coherence is fine:** writes are visible in the other VM within a few ms.

### 6. libkrun can't have the policy VM serve the agent's filesystem as it stands

The agent's virtio-fs device is served by `krun_devices::virtio::fs::linux::passthrough`. That code
runs inside the agent VM's own VMM process on the host, and it serves host directories only. So a
policy decision on the agent's file access needs one of three things:

| Option | What it takes | Cost |
|---|---|---|
| a. Hook policy into the host VMM process | Put a Dogwood hook in libkrun's passthrough | Puts policy and Box state back on the host, which defeats the pair |
| b. A VMM fs device that forwards to the policy VM | New libkrun backend: the host relays raw FUSE frames to a FUSE server in the policy VM | Thin host. The policy VM needs a trusted inode table plus Dogwood |
| c. A file protocol over vsock | A client in the agent VM talks to a server in the policy VM; tested here with sshfs → `sftp-server` | Works today. The client runs in the untrusted VM, which is fine because enforcement is server-side. Slower |

### 7. Why path policy is hard over FUSE and easy over a path protocol

What libkrun's virtio-fs server received (from its debug log):
- **Paths are gone.** `LOOKUP(parent inode, "README.md")` arrives once. The guest kernel caches the
  dentry, and the next `cat` arrives as `OPEN(inode 2)` with no path.
- **Symlinks** are resolved by the guest kernel. The server sees `READLINK` and then the target's
  `LOOKUP`.
- **`LINK`** makes inode 2 reachable as `hard.md`. **A directory `RENAME`** moves every path
  beneath it.
- **`READ` and `WRITE`** carry a file handle. The `OPEN` reply is effectively a capability.

So a path policy over FUSE has to keep a trusted inode → path(s) map. It also has to decide on
`LINK`, `RENAME` and `SYMLINK` as well as on `OPEN`.

SFTP is the contrast. Every request carries the full path, for example
`open "/home/box/work/.env" flags READ`, which maps directly onto `fs:read`.

**Hardlinks bypass a path policy in both protocols.** Over SFTP the server saw
`hardlink old ".env" new "y.txt"` and then `open "y.txt"`, and the secret came back. Box's own shell
already refuses (`ln: hard links not supported; use -s`). A mediated filesystem must either refuse
hard links or treat one as a read of the source plus a write of the target.

### 8. Claude's Edit is write-temp-then-rename

Over SFTP: `open README.md.tmp.<pid>.<rand> WRITE`, `set mode`, then a rename over `README.md`. A
policy for a mediated filesystem must permit `fs:write` on the temp name and `fs:move` onto the
target. Today's examples permit no moves, because native Box never mediates Claude's `Edit` (the
agent gets no workspace grant).

### 9. Performance

| Measure | Native Box (host) | Pair of VMs |
|---|---|---|
| Box shell `true`, per call | 1.66 ms | 4.83 ms |
| Box shell `cat README`, per call | 2.14 ms | 5.98 ms |
| `exec /usr/bin/true` | 0.64 ms | 1.97 ms in the agent VM, whose root is virtio-fs; each exec is about 60 FUSE round trips |
| Open, read, close a small file | 19 µs | virtio-fs 137 µs (unmediated); SFTP over vsock 449 µs |
| Same over SFTP without `TCP_NODELAY` | | **~50 ms** (Nagle and delayed ACK; the repo's TCP rule applies to any bridge) |
| Policy VM ready, including Box startup | | 0.6 s |
| Agent VM boot | | ~0.2 s |
| Host RSS during a Claude run | | policy VM 215 MiB, agent VM 447 MiB, passt 12 MiB |

Most of the extra cost per call is the agent VM's virtio-fs root slowing down `exec`, not the vsock
hop. A block-device root (`virtio-blk`) for the agent would remove most of it, and would also shrink
the host's attack surface.

### 10. What a compromised policy VM gets

From a root shell in the policy VM, standing in for code execution in Box (`policy-vm/compromise.sh`):
- **Cut off from:** host processes, host loopback (`--no-map-gw`), and the agent VM's kernel.
- **Still reachable:**
  - **IMDS:** the host's instance-role credentials. passt connects as the host, and Box's
    `aws://` source relies on exactly that path.
  - the internet;
  - read-write access to every host directory shared in: the root filesystem, the handoff
    directory, and the workspace;
  - 8 virtio devices on the host VMM: net, 3× fs, vsock, console, rng and balloon.

To keep the host thin, then:
- block IMDS from passt, for example with a host firewall rule matching passt's uid, and give
  the policy VM credentials explicitly;
- share as few host directories as possible;
- make the root filesystems read-only.

### 11. The thin host isn't automatically thin

The host orchestrator is part of the trusted base, and both guests can write some host
directories. The agent, as an unprivileged user, replaced `/home/box/pair` in its root filesystem
with a symlink to `/tmp/hostprobe`. On the next run, the host's staging step (`rm -rf` and `cp`
into the agent's root filesystem) wrote `cert.pem` and the alias images into the host's
`/tmp/hostprobe`. It could just as easily have deleted host files.

Fixed in the POC: the host writes only into a fresh directory it owns, shared read-only.

The rule: host code never follows paths inside a guest-writable tree. It either avoids those
trees or uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. The handoff directory, which the
policy VM writes, carries the same risk if the policy VM is compromised.

### 12. Smaller things

- **Shared fd budget.** One VMM process per VM serves every device for that VM. virtio-fs holds a
  host fd for each inode the guest knows about, so the fd limit needs raising (here
  `ulimit -n 524288`).
- **Guest kernel.** libkrunfw's kernel has no `/proc/config.gz`, and `securityfs` isn't mounted, but
  everything Box needs works.

## Not tested

- **macOS and HVF.** By analysis: the policy VM would run Linux Box even on a Mac, so Box's
  Seatbelt path goes unused. The agent VM would be Linux, so Mac-native agents and tools wouldn't
  run in it.
- **Tools and stdio MCP servers.** They'd run inside the policy VM under Box's containment, so
  their binaries must be in the policy image.
- **Credential sources other than `aws://`**, and the OTLP relay end to end (it's bridged, but
  wasn't checked).
- **The TSI hang's root cause.**
- **Device-level attacks** from a guest kernel.

## What this means for the virtio-fs-with-policy phase

1. **Decide which files are private.** The agent's own state (`~/.claude`, `/tmp`) stays private
   in the agent VM. Only the workspace and other granted paths go through mediation. The strace
   counts suggest that removes about two-thirds of file traffic from the mediated path.
2. **Prefer option 6b.** It's a libkrun fs backend that forwards FUSE frames over vsock or a Unix
   socket to a server in the policy VM. That server:
   - keeps the inode → path map itself;
   - enforces at `LOOKUP`, `OPEN`, `CREATE`, `LINK`, `RENAME`, `SYMLINK` and `SETATTR`;
   - treats file handles as capabilities;
   - refuses hard links;
   - disables or bounds guest caching wherever policy has to observe every access.

   Option 6c, a path protocol (SFTP or 9p-like), is the fallback. It works today, at roughly
   0.45 ms per open before any policy cost.
3. **Fix the path namespace with it.** The broker's cwd, and Claude's `/tmp/claude-*-cwd`
   handshake, need the workspace to have the same path in both VMs. The mediated mount provides
   that. Agent-private paths like `/tmp` stay split, so Claude's cwd file needs a policy permit plus
   either a shared mediated `/tmp/claude-*` or acceptance of the breakage.

## Reproduce

```sh
# On the test host (reached over SSM-tunnelled SSH):
~/pair-run.sh /poc/smoke.sh           # shell, python, gateway, refusals
~/pair-run.sh /poc/claude-task.sh     # Claude Code task (workspace only in the policy VM)
POLICY_FS="--fs work:/srv/work" AGENT_FS="--fs work:/srv/work" ~/pair-run.sh /poc/shared-ws.sh
POLICY_FS="--fs work:/srv/work" SFTP_WORK=1 ~/pair-run.sh /poc/hardlink.sh
```

The test host was a `c7g.metal` EC2 instance in a test account, with an SSM-only instance profile and no inbound rules.
