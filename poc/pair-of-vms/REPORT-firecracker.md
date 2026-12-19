# POC: the pair of VMs on Firecracker, with boxfs over vhost-user-fs

## Question

Can both VMs run on Firecracker, built from Marc Brooker's fork with in-place reset, while the
agent VM's own file syscalls still reach boxfs, the policy-mediated FUSE server in the trusted VM?
Firecracker has no virtio-fs device.

## Answer

Yes, on Linux. Two pieces carry every boxfs check that passed on libkrun:

- a vhost-user-fs device (virtio ID 26) added to the fork, about 600 lines;
- a host-side vhost-user-fs relay into boxfs.

`boxfs.sh`, `coherence.sh` and the 40 hostile-frame checks give the same results. Uncached
round trips are 3–12% slower than on libkrun's forward backend, and cached open-read-close
about 15% slower.

Four things differ from libkrun:

- **The host relays bytes.** Firecracker has no VM-to-VM vsock, so the host now copies the bytes
  of every boxfs frame and every other cross-VM stream. libkrun let both VMs share one host
  socket.
- **The relay maps all of the agent VM's RAM.** It is one more host process that can read the
  agent's guest RAM.
- **A dead relay hangs the guest.** The guest's next boxfs access hangs instead of returning EIO,
  as with libkrun's vhost-user frontend.
- **In-place reset does not work with the fs device attached yet.** `reset-mark` refuses a VM
  that has the fs device: "Fs devices cannot be reset in place".

## Setup

| | |
|---|---|
| Firecracker | Marc's fork at master `8dd225d31` ("reset: check slot bounds before the unsafe slot calls"), 1.19.0-dev, plus `firecracker-vhost-user-fs.patch`. Built with `cargo build --release -p firecracker`, which needs `libseccomp-devel`. Run with `--no-api --no-seccomp --config-file`, because the gnu build has no default seccomp filter |
| The patch | `devices/virtio/fs/` is a vhost-user-fs device on the existing `VhostUserHandleImpl`. It negotiates the CONFIG and MQ protocol features and reads the 40-byte config (tag and request-queue count) from the backend. It sizes the queues at 1 + the backend's request-queue count, at most 8, and activates only the queues the guest made ready. `vmm_config/fs.rs` adds the `fs-devices` JSON key (`fs_id`, `socket`) and connects to the backend at config time. Guest memory becomes memfd-backed when an fs device exists. The MMIO transport answers the shared-memory registers (0xb0–0xbc) with "no region". Snapshots skip the device with a warning |
| Guest kernel | Linux 6.1.195 with Firecracker's `microvm-kernel-ci-aarch64-6.1.config`, plus `VIRTIO_FS`, `FUSE_FS`, `IKCONFIG` and `IKCONFIG_PROC`. The base config already has user namespaces, seccomp, Landlock and vsock |
| Root disks | `host/fc-images.sh` builds ext4 images from the existing rootfs directories: the agent rootfs, and the trusted rootfs that holds no tools. Each run uses a reflink copy. `/fc-init` (`host/fc-init.sh`) mounts the pseudo filesystems, links `/dev/fd`, runs the init script and powers off |
| boxfs path | Agent kernel → Firecracker vhost-user-fs → `vufs-relay` (`vufs-relay/`, Rust, `vhost-user-backend` 0.24) → the trusted VM's Firecracker vsock socket, `CONNECT 1028` → boxfs. The frames are the same as the libkrun forward backend's (`libkrun-forward.patch`) |
| Other shares | `handoff` (read-write) and `contract` (read-only) come from stock `virtiofsd --cache never` through the same device |
| Other vsock ports | `host/fc-vsock-bridge.py` takes the agent's guest-initiated ports 1024–1026 (`<agent uds>_<port>`) and sends each with `CONNECT <port>` to the trusted VM. It also exposes boxfs on a host socket for the hostile client |
| Box config | `policy-vm/box-fc.toml` is the usual `box.toml` minus `[egress.model]`. The trusted VM has no NIC, and Box resolves `aws://` credentials from IMDS at startup |
| Host | The c7g.metal test host, unchanged |

## Results

| Check | Result |
|---|---|
| `boxfs.sh` (TTL 1 s, planted secrets) | **Passes as on libkrun.** See the detail below the table |
| `coherence.sh` (TTL 1 s) | **Same as libkrun.** Every case is right except a directory rename, which reads the old contents at once and the new ones after 1.2 s. That comes from the 1 s cache with the directory fd held |
| `boxfs-hostile.py` over the bridge | **40/40.** 3,000 random frames ended 0 sessions; the flood and stall checks pass |
| No relay listening at boot | **Clean refusal.** Firecracker exits before boot: "vhost-user-fs device error: … Failed to connect to UDS … No such file or directory" |
| Relay killed (`kill -9`) mid-run | **The guest's next boxfs access hangs.** Even `timeout 15 cat` did not return within the run's 120 s limit. libkrun's vhost-user frontend behaves the same |
| `reset-mark` with the fs devices attached | **Refused, nothing changed:** "In-place reset: device boxfs: Fs devices cannot be reset in place". The VM resumed and finished normally. The fork resets only virtio-block, net and vsock |
| Repeated runs | 19 of 20 `fc-lat.sh` and `boxfs.sh` runs were clean. One run got a 0-byte reply ("virtio-fs: response too short"), and its 64 MiB write failed with EIO. That run used TTL 1 s and an earlier relay build that did not log the reason. A dedicated loop did not reproduce it in 10 runs. **Unexplained** |

What `boxfs.sh` showed:

- The share mounts as `boxfs /home/box/work virtiofs`.
- ls lists the planted secrets. `cat` and `stat` of `.env` and its hard alias get EACCES; README reads.
- Write, mkdir, mv, edit-by-rename, chmod, truncate, rm and rmdir work.
- Hard links, escaping symlinks, absolute symlinks and setuid get EPERM. A relative symlink works.
- Box Shell and boxfs see each other's writes.
- Egress fails: the trusted VM has no NIC, and egress is out of scope here.

### Latency, in the agent VM, 200 iterations

| | `[ -e ]` (stat) | open, read, close | 64 MiB write / read |
|---|---|---|---|
| boxfs, TTL 1 s, Firecracker (6 runs) | 13 µs | 785–821 µs | ~365 MB/s / ~1.0 GB/s |
| boxfs, TTL 1 s, libkrun forward (`REPORT-vhost-user-fs.md`) | 26 µs | 704 µs | 420 / ~800 MB/s |
| boxfs, TTL 0, Firecracker (3 runs) | 1,324–1,399 µs | 2,617–2,730 µs | ~355 MB/s / 850–980 MB/s |
| boxfs, TTL 0, libkrun forward | 1,285 µs | 2,426 µs | |
| virtiofsd `--cache never`, Firecracker | 68–77 µs | 181–208 µs | |
| virtiofsd `--cache never`, libkrun | 103 µs | 251 µs | |
| ext4 root (virtio-block), Firecracker | 10–19 µs | 14–31 µs | |

Uncached boxfs round trips cost about 3–12% more than on libkrun. That fits the extra hops,
relay → Firecracker's host vsock socket → trusted VM. Stock virtiofsd through the same device is
faster than on libkrun, so the device itself adds nothing measurable. Box Shell's policy decision
took 11 µs.

## Findings

1. **The guest probes virtio-fs's shared-memory registers.** Linux's virtio-fs driver reads the
   MMIO shared-memory registers to find a DAX window. Firecracker's MMIO transport returned 0 for
   them, so the driver tried to reserve a zero-length region at address 0. It failed with
   "could not reserve region" and probe error -16. The patch returns `0xffff_ffff` ("no region")
   for 0xb0–0xbc and ignores writes to 0xac. Any virtio device on Firecracker with shared-memory
   support needs this.
2. **Firecracker has no VM-to-VM vsock, so the host copies bytes.** libkrun gave both VMs one host
   socket, and the host never touched a byte. On Firecracker, every cross-VM stream crosses a host
   process: boxfs through the relay, the other ports through the bridge. That puts a byte-copying
   process back on the host. It can be small (a splice loop per port), but it is TCB. Today the
   bridge is Python and the relay is Rust.
3. **The relay is one more process that maps all of the agent's guest RAM.** This is the same
   trust point as `REPORT-vhost-user-fs.md`'s Linux design. The relay could run in a jailer-style
   sandbox: it needs only the memfd, its two sockets and eventfds.
4. **A dead backend hangs the guest.** Neither Firecracker nor the guest driver times out a
   vhost-user-fs request. Box must keep the relay alive for the VM's lifetime, or tear the agent VM
   down when the relay dies.
5. **Reset needs device work in the fork.** The relay holds the vhost-user-fs queue state, and
   boxfs holds open handles and a session in the trusted VM. A reset has to put both back, or drop
   them, along with the guest. Today the device's `_reset()` returns false and snapshots skip it.
6. **Box opens its policy history through `/dev/fd/N`.** A minimal init must link
   `/dev/fd → /proc/self/fd`, or Box fails at startup with B0103 ("open durable log").
7. **Box resolves `aws://` credentials from IMDS at startup.** The trusted VM has no NIC, so
   `[egress.model]` is removed for this test. Moving egress needs a credential path that does not
   rely on IMDS from inside the trusted VM.
8. **The existing rootfs `/srv/vm/policy` is stale.** It still has `STRANDS_BOX_VMFS`-era scripts
   and Box. These runs use the trusted rootfs that holds no tools, which matches this branch, and
   install this branch's `agent-init.sh` into the agent image.
9. **Seccomp is off.** The fork's gnu build has no default filter, so these runs pass
   `--no-seccomp`. A musl build with the default filter would need the vhost-user and memfd
   syscalls allowed.

## Not tested

- Egress: the trusted VM has no NIC, and the agent VM's network broker is not ported.
- Reset with boxfs, beyond confirming the refusal; snapshots.
- More than one request queue (the relay offers one).
- The relay under a jailer, and Firecracker with seccomp.
- The OCI-image agent, remote tool exec and the agent sandbox (`REPORT-oci-image.md`,
  `REPORT-agent-sandbox.md`), the Claude workload, and `boxfs-hostile.py` with a served root.
- macOS (Firecracker is Linux-only).
- The cause of the one unexplained EIO.

## Reproduce

On the metal host. Marc's fork is in `~/fc-mb` and Linux 6.1.195 in `~/linux-6.1.195`. Copy
this directory's `host/`, `agent-vm/` and `policy-vm/box-fc.toml` files, and the patch, to `~`,
and `vufs-relay/` to `~/vufs-relay`.

```sh
# Firecracker with the device.
cd ~/fc-mb && git checkout 8dd225d31 && git apply ~/firecracker-vhost-user-fs.patch
sudo dnf install -y libseccomp-devel && cargo build --release -p firecracker

# Guest kernel.
cd ~/linux-6.1.195 && cp ~/fc-mb/resources/guest_configs/microvm-kernel-ci-aarch64-6.1.config .config
scripts/config -e VIRTIO_FS -e FUSE_FS -e IKCONFIG -e IKCONFIG_PROC && make olddefconfig && make -j"$(nproc)" Image

# Relay and images.
cd ~/vufs-relay && cargo build --release
bash ~/fc-images.sh

# Checks.
BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/boxfs.sh
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/coherence.sh
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/fc-lat.sh   # and BOXFS_TTL_MS=0
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs ~/fc-pair-run.sh /bin/sleep 100 &
python3 ~/boxfs-hostile.py /tmp/pair/boxfs.sock
bash ~/fc-dead-run.sh
BOXFS=1 NO_RELAY=1 ~/fc-pair-run.sh /bin/true

# Reset refusal: the agent VM gets an API socket.
AGENT_API=1 BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs ~/fc-pair-run.sh /bin/sleep 60 &
S=/tmp/pair/agent.api
curl --unix-socket $S -X PATCH localhost/vm -d '{"state":"Paused"}'
curl --unix-socket $S -X PUT localhost/snapshot/reset-mark -d '{}'
curl --unix-socket $S -X PATCH localhost/vm -d '{"state":"Resumed"}'
```
