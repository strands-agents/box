# POC: the pair of VMs on Firecracker, with boxfs over vhost-user-fs

## Question

Can both VMs run on Firecracker, built from Marc Brooker's fork with in-place reset, while the
agent VM's own file syscalls still reach boxfs, the policy-mediated FUSE server in the trusted VM?
Upstream Firecracker has no virtio-fs device.

This report has two rounds. The first used a ~600-line prototype device patched onto the fork. The
second, [On the fork's device](#on-the-forks-device), uses the vhost-user-fs device on the `box`
branch of ferdingler/firecracker, written to upstream quality from what the first round found. The
prototype patch is gone from this branch.

## Answer

Yes, on Linux. Two pieces carry every boxfs check that passed on libkrun:

- a vhost-user-fs device (virtio ID 26) in the fork;
- a host-side vhost-user-fs relay into boxfs.

On the fork's device, the relay runs unchanged, and Firecracker runs with its default seccomp
filter. Every check gives the same result as on the prototype device, and 11 `boxfs.sh` runs and
21 latency runs were clean. Latency is within about 10% of the prototype device's.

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
  as with libkrun's vhost-user frontend. The fork's device now logs the loss and flags the device
  for reset, but the guest's file operations still hang.
- **In-place reset and snapshots refuse a VM with the fs device.** `reset-mark` answers "Fs devices
  cannot be reset in place", and snapshot create names the fs devices.

## Setup

The first round's setup. The second round's differences are in [its own setup](#setup-on-the-forks-device).

| | |
|---|---|
| Firecracker | Marc's fork at master `8dd225d31` ("reset: check slot bounds before the unsafe slot calls"), 1.19.0-dev, plus the prototype device patch, `firecracker-vhost-user-fs.patch` (removed since; it is in this branch's history). Built with `cargo build --release -p firecracker`, which needs `libseccomp-devel`. Run with `--no-api --no-seccomp --config-file`, because the gnu build has no default seccomp filter |
| The patch | `devices/virtio/fs/` is a vhost-user-fs device on the existing `VhostUserHandleImpl`. It negotiates the CONFIG and MQ protocol features and reads the 40-byte config (tag and request-queue count) from the backend. It sizes the queues at 1 + the backend's request-queue count, at most 8, and activates only the queues the guest made ready. `vmm_config/fs.rs` adds the `fs-devices` JSON key (`fs_id`, `socket`) and connects to the backend at config time. Guest memory becomes memfd-backed when an fs device exists. The MMIO transport answers the shared-memory registers (0xb0–0xbc) with "no region". Snapshots skip the device with a warning |
| Guest kernel | Linux 6.1.195 with Firecracker's `microvm-kernel-ci-aarch64-6.1.config`, plus `VIRTIO_FS`, `FUSE_FS`, `IKCONFIG` and `IKCONFIG_PROC`. The base config already has user namespaces, seccomp, Landlock and vsock |
| Root disks | `host/fc-images.sh` builds ext4 images from the existing rootfs directories: the agent rootfs, and the trusted rootfs that holds no tools. Each run uses a reflink copy. `/fc-init` (`host/fc-init.sh`) mounts the pseudo filesystems, links `/dev/fd`, runs the init script and powers off |
| boxfs path | Agent kernel → Firecracker vhost-user-fs → `vufs-relay` (`vufs-relay/`, Rust, `vhost-user-backend` 0.24) → the trusted VM's Firecracker vsock socket, `CONNECT 1028` → boxfs. The frames are the same as the libkrun forward backend's (`libkrun-forward.patch`, also in history only) |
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

## On the fork's device

### Setup on the fork's device

| | |
|---|---|
| Firecracker | ferdingler/firecracker `box` at `6ad82e3c5` ("fs: add a vhost-user-fs (virtio-fs) device"): the fork's `8dd225d31` plus the device. The tables below were first measured on an earlier build of the device, `541c43a17`; [the rerun](#rerun-on-6ad82e3c5) repeats them on `6ad82e3c5`. The musl release build, from `tools/devtool build --release`, runs with its default seccomp filter, and without `--no-seccomp`. `FC=<gnu build> FC_ARGS=--no-seccomp` runs the gnu build |
| The device | `PUT /fs/{fs_id}` or the `fs-devices` config key, as before. Before boot, it refuses a backend that does not offer `VIRTIO_F_VERSION_1` or the vhost-user `CONFIG` and `MQ` protocol features, or whose 40-byte config has a bad tag or 0 or more than 8 request queues. The whole check is bounded at 5 s. It offers the guest only `VERSION_1`: no notification queue and no DAX window. After boot, a lost backend is logged, counted in `backend_lost`, and sets `DEVICE_NEEDS_RESET`. Snapshots, in-place reset and hotplug are refused |
| `vufs-relay` | Unchanged. It already offered what the device requires: `VERSION_1`, `CONFIG` and `MQ`, and the 40-byte config, with the tag `boxfs` and 1 request queue |
| Box | This branch after merging `main` (at `664b64b6`, then `cd6c1c6e` for the rerun), built on the host with its trampoline and socket-alias helpers. `fc-images.sh` installs them in the trusted image (`BOX_BUILD`). The trampoline must match the Box build: an older one refuses a newer Box's flags, and the workload never starts |
| Scripts | `fc-pair-run.sh` and `fc-dead-run.sh` take `PAIR_DIR`, `HANDOFF` and `FC_IMAGES`, so runs on a shared host do not share sockets or images. The trusted VM's `policy-init.sh` now reads the gateway port from a proxy URL that carries the run's caller credentials, which `main` added |

### Results on the fork's device

| Check | Prototype device | Fork's device |
|---|---|---|
| `boxfs.sh` (TTL 1 s, planted secrets) | Passes as on libkrun | **Same.** Every line matches the first round's, in 11 of 11 runs |
| `coherence.sh` (TTL 1 s) | Every case right except the directory rename, right after 1.2 s | **Same** |
| `boxfs-hostile.py` over the bridge | 40/40; 3,000 random frames ended 0 sessions | **40/40**; 3,000 random frames ended 0 sessions; the flood and stall checks pass |
| No relay listening at boot | Firecracker exits before boot: "Failed to connect to UDS" | **Same**, now as a vhost-user-fs device error from the config file |
| Relay killed (`kill -9`) mid-run | The guest's next boxfs access hangs | **The same hang.** Within 1 s Firecracker logs "vhost-user-fs boxfs: the backend … hung up; the device needs a reset". The guest kernel prints nothing, and `timeout 15 cat` had not returned when the run's 120 s limit ended it |
| `reset-mark` with the fs devices | Refused: "Fs devices cannot be reset in place" | **Same.** The VM resumed and finished normally |
| Snapshot create | Skipped the device with a warning | **Refused:** "Devices without snapshot support are present: vhost-user-fs(id: boxfs), vhost-user-fs(id: contract)" |
| `PUT /fs/x` after boot | Not tested | **Refused:** "not supported after starting the microVM" |
| Seccomp | Off (`--no-seccomp`) | **The default filter**, with no violation in any run |
| Repeated runs | 19 of 20 clean; one 0-byte reply and an EIO, unexplained | **32 of 32 clean**: 11 `boxfs.sh` and 21 `fc-lat.sh` runs (5 of them on the gnu build), with no EIO and no short reply |

Latency, in the agent VM, 200 iterations, on the musl build with seccomp:

| | `[ -e ]` (stat) | open, read, close | 64 MiB write / read |
|---|---|---|---|
| boxfs, TTL 1 s, fork's device (13 runs) | 12–14 µs | 805–900 µs | 341–358 MB/s / 810 MB/s–1.0 GB/s |
| boxfs, TTL 1 s, prototype device (6 runs) | 13 µs | 785–821 µs | ~365 MB/s / ~1.0 GB/s |
| boxfs, TTL 0, fork's device (3 runs) | 1,365–1,422 µs | 2,735–2,786 µs | 344–354 MB/s / 820–888 MB/s |
| boxfs, TTL 0, prototype device (3 runs) | 1,324–1,399 µs | 2,617–2,730 µs | ~355 MB/s / 850–980 MB/s |
| virtiofsd `--cache never`, fork's device | 78–95 µs | 207–220 µs | |
| ext4 root (virtio-block), fork's device | 10–21 µs | 13–25 µs | |

boxfs round trips are 2–10% slower than on the prototype device. That difference is not the
seccomp filter or the musl build. The gnu build without seccomp, run right after, was no faster:
874–1,382 µs at TTL 1 s. Two other test suites were building on the host during these runs,
and Box itself changed with the merge of `main`. Neither was isolated.

### Rerun on `6ad82e3c5`

`6ad82e3c5` is the same device plus fixes for gaps its specification named. The connect now counts
against the 5 s configuration bound. Configuration raises the backend socket's send buffer to at
least 128 KiB, and refuses the device if `net.core.wmem_max` will not allow it; the host allows
4 MiB. A device activates at most once, and Nitro enclave VMs refuse fs devices. Box was rebuilt
after merging `main` at `cd6c1c6e`. The relay and scripts are unchanged.

Nothing regressed:

| Check | `6ad82e3c5` |
|---|---|
| `boxfs.sh` (TTL 1 s, planted secrets) | Every line matches, in 5 of 5 runs |
| `coherence.sh` (TTL 1 s) | Same as before: only the directory rename is stale, and right after 1.2 s |
| `boxfs-hostile.py` | 40/40; 3,000 random frames ended 0 sessions |
| No relay listening at boot | Refused before boot: "Failed to connect to UDS" |
| `reset-mark`, snapshot create, `PUT /fs/x` after boot | All refused, as before. `reset-mark` now names the first fs device it meets, `contract` |
| Relay killed mid-run | The same hang. Firecracker logs the lost backend within 1 s; the guest's `timeout 15 cat` had not returned at the 120 s limit |
| Repeated runs | 16 of 16 clean: 5 `boxfs.sh` and 11 `fc-lat.sh` runs, with no EIO and no short reply |

| Latency, musl build with seccomp | `[ -e ]` (stat) | open, read, close | 64 MiB write / read |
|---|---|---|---|
| boxfs, TTL 1 s (8 runs) | 12–13 µs | 817–865 µs | 339–360 MB/s / 895 MB/s–1.0 GB/s |
| boxfs, TTL 0 (3 runs) | 1,375–1,395 µs | 2,736–2,774 µs | 342–349 MB/s / 845–909 MB/s |

These are within the `541c43a17` ranges.

## Findings

1. **The guest probes virtio-fs's shared-memory registers.** Linux's virtio-fs driver reads the
   MMIO shared-memory registers to find a DAX window. Firecracker's MMIO transport returned 0 for
   them, so the driver tried to reserve a zero-length region at address 0. It failed with
   "could not reserve region" and probe error -16. The prototype returned `0xffff_ffff` ("no
   region") for 0xb0–0xbc and ignored writes to 0xac. The fork's device does the same, and a test
   pins it. The guest now logs only "virtio_fs_setup_dax: No cache capability".
2. **Firecracker has no VM-to-VM vsock, so the host copies bytes.** libkrun gave both VMs one host
   socket, and the host never touched a byte. On Firecracker, every cross-VM stream crosses a host
   process: boxfs through the relay, the other ports through the bridge. That puts a byte-copying
   process back on the host. It can be small (a splice loop per port), but it is TCB. Today the
   bridge is Python and the relay is Rust.
3. **The relay is one more process that maps all of the agent's guest RAM.** This is the same
   trust point as `REPORT-vhost-user-fs.md`'s Linux design. The relay could run in a jailer-style
   sandbox: it needs only the memfd, its two sockets and eventfds.
4. **A dead backend hangs the guest.** Neither Firecracker nor the guest driver times out a
   vhost-user-fs request. The fork's device detects the loss and sets `DEVICE_NEEDS_RESET`, but
   Linux's virtio-fs driver does not act on it, and in-flight requests never complete. Box must
   keep the relay alive for the VM's lifetime, recover in the guest, or tear the agent VM down
   when the relay dies.
5. **Reset needs device work in the fork.** The relay holds the vhost-user-fs queue state, and
   boxfs holds open handles and a session in the trusted VM. A reset has to put both back, or drop
   them, along with the guest. The backend also writes guest memory outside Firecracker's dirty
   tracking. The fork's device refuses reset and snapshots for these reasons.
6. **Box opens its policy history through `/dev/fd/N`.** A minimal init must link
   `/dev/fd → /proc/self/fd`, or Box fails at startup with B0103 ("open durable log").
7. **Box resolves `aws://` credentials from IMDS at startup.** The trusted VM has no NIC, so
   `[egress.model]` is removed for this test. Moving egress needs a credential path that does not
   rely on IMDS from inside the trusted VM.
8. **The existing rootfs `/srv/vm/policy` is stale.** It still has `STRANDS_BOX_VMFS`-era scripts
   and Box. These runs use the trusted rootfs that holds no tools, which matches this branch, and
   install this branch's `agent-init.sh` into the agent image.
9. **Seccomp is on in the second round.** The fork's gnu build has no default filter, so the
   first round passed `--no-seccomp`. The fork's musl build carries the default filter, which
   allows the device's calls, and every second-round run used it.

## Not tested

- Egress: the trusted VM has no NIC, and the agent VM's network broker is not ported.
- Reset with boxfs, beyond confirming the refusal; snapshots, beyond confirming the refusal.
- More than one request queue (the relay offers one).
- The relay or Firecracker under a jailer.
- The OCI-image agent, remote tool exec and the agent sandbox (`REPORT-oci-image.md`,
  `REPORT-agent-sandbox.md`), the Claude workload, and `boxfs-hostile.py` with a served root.
- macOS (Firecracker is Linux-only).
- The cause of the first round's one unexplained EIO. It did not recur in 32 runs on the fork's
  device.

## Reproduce

On the metal host, with Linux 6.1.195 in `~/linux-6.1.195`. Copy this directory's `host/`
scripts, `agent-vm/` scripts and `policy-vm/` files to `~`, and `vufs-relay/` to `~/vufs-relay`.

```sh
# Firecracker with the device: the musl build has the default seccomp filter.
git clone -b box https://github.com/ferdingler/firecracker ~/fc-box
cd ~/fc-box && git checkout 6ad82e3c5 && tools/devtool -y build --release

# Guest kernel.
cd ~/linux-6.1.195 && cp ~/fc-box/resources/guest_configs/microvm-kernel-ci-aarch64-6.1.config .config
scripts/config -e VIRTIO_FS -e FUSE_FS -e IKCONFIG -e IKCONFIG_PROC && make olddefconfig && make -j"$(nproc)" Image

# Box with its helpers, from this branch, then the relay and images.
cd ~/box && cargo build --release -p strands-box -p strands-box-containment --all-features
cd ~/vufs-relay && cargo build --release
BOX_BUILD=~/box/target/release bash ~/fc-images.sh

# Checks. PAIR_DIR, HANDOFF and FC_IMAGES move the run's files off the defaults.
BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/boxfs.sh
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/coherence.sh
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ~/fc-pair-run.sh /poc/fc-lat.sh   # and BOXFS_TTL_MS=0
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs ~/fc-pair-run.sh /bin/sleep 100 &
python3 ~/boxfs-hostile.py /tmp/pair/boxfs.sock
bash ~/fc-dead-run.sh
BOXFS=1 NO_RELAY=1 ~/fc-pair-run.sh /bin/true

# Reset, snapshot and hotplug refusals: the agent VM gets an API socket.
AGENT_API=1 BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs ~/fc-pair-run.sh /bin/sleep 60 &
S=/tmp/pair/agent.api
curl --unix-socket $S -X PATCH localhost/vm -d '{"state":"Paused"}'
curl --unix-socket $S -X PUT localhost/snapshot/reset-mark -d '{}'
curl --unix-socket $S -X PUT localhost/snapshot/create -d '{"snapshot_type":"Full","snapshot_path":"/tmp/pair/snap","mem_file_path":"/tmp/pair/mem"}'
curl --unix-socket $S -X PATCH localhost/vm -d '{"state":"Resumed"}'
curl --unix-socket $S -X PUT localhost/fs/x -d '{"fs_id":"x","socket":"/tmp/pair/vfsd-contract.sock"}'
```
