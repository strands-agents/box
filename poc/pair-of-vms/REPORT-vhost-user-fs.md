# POC: can libkrun's generic vhost-user frontend carry virtio-fs?

**Question.** libkrun has a generic vhost-user frontend: `krun_vhost_user_device_new(device_type, socket_path, ...)`, Linux only. Can it carry a virtio-fs device (virtio ID 26) to an external vhost-user-fs backend with no change to libkrun? If it can, the Linux half of the forward backend in `REPORT-boxfs.md` needs no libkrun patch.

**Answer.** Yes, on libkrun main, with **zero changes to libkrun**.
- Stock virtiofsd 1.14 served the agent VM's mount through the generic frontend.
- ls, cat, write, mkdir, mv and rm all worked, and the host saw the guest's write.

Two conditions apply:
- **It needs libkrun main, which is unreleased.** The frontend (first commit `0439bb9`, 2026-02-03) is not in any release: 1.19.x is on a separate branch without it. Main has the new v2 C API and needs libkrunfw ABI 6.
- **The backend must advertise the mount tag.** The frontend has no tag field and reads the whole config space from the backend. virtiofsd does this with `--tag`; without it the mount fails.

macOS has no vhost-user, so the forward backend, or something like it, is still needed there.

Prototype only. Nothing in libkrun was modified. The only C change is a copy of libkrun's `chroot_vm` example with a vhost-user-fs device added, read from an environment variable.

## What was tested

| | |
|---|---|
| libkrun | main `7244f044` (2026-12-03), built unpatched with `make VHOST_USER=1 NET=1 BLK=1` in `~/libkrun-main`. The forward-patch build in `~/libkrun` is untouched |
| libkrunfw | 6.0.0, built from source in `~/libkrunfw-src` and loaded from `~/krunfw6`. Main refuses Fedora 44's 5.6.2 ("Error loading krunfw payload"; main wants `libkrunfw.so.6`, the TSIv4 ABI) |
| Backend | Fedora `virtiofsd-1.14.0`: `--socket-path /tmp/pair/vufs.sock --shared-dir /tmp/vufs-share --tag vufs --cache never\|auto` |
| Launcher | `examples/vufs_vm.c`, a copy of `chroot_vm.c`. When `VUFS_SOCKET` is set, it calls `krun_vhost_user_device_new(26, socket, "vhost-user-fs", 2, {1024,1024}, 2, ...)`. It also drops the GPU block, which this build lacks. Diff: `vhost-user-fs/vufs_vm-example.patch` |
| Guest | The agent rootfs `/srv/vm/agent`, running `mount -t virtiofs vufs /mnt` and the scripts in `vhost-user-fs/` |
| Host | `c7g.metal` (the test host), unchanged |

## What the code says (libkrun main)

- **No device-type allowlist.** `VhostUserDevice::new` in `src/libkrun/src/api/device_builders.rs` stores any `device_type`. The frontend in `src/devices/src/virtio/vhost_user/device.rs` only special-cases GPU.
- **Guest RAM becomes shareable automatically.** When any vhost-user device is attached, the VM builder backs every guest memory region, and the kernel region too, with a `memfd`. This is `create_guest_memory(use_vhost_user)` in `src/libkrun/src/vmm/builder.rs`. On activation, the frontend sends every file-backed region to the backend with `SET_MEM_TABLE`.
- **Config space comes from the backend.** Every guest config read is a `GET_CONFIG` to the backend, and it returns zeros if the backend didn't negotiate `PROTOCOL_F_CONFIG`.
  - For virtio-fs that means the backend owns the tag and `num_request_queues`.
  - A host-side Box relay would have to answer `GET_CONFIG` itself.
- **MMIO transport only.** "PCI transport does not currently support vhost-user devices." Linux only, behind `#if (defined(__linux__) && !defined(__ANDROID__))`.

## Results

| Check | Result |
|---|---|
| Mount, ls, cat a host file, write, mkdir, mv, rm | **Work.** `vufs /mnt virtiofs rw,relatime`. The host read back the guest's `from-guest.txt` |
| Queue count 0 (ask the backend with the MQ protocol) | **Works** |
| virtiofsd without `--tag` | **Mount fails** (exit 32): the config space is zeros, so there is no tag |
| No backend listening at boot | **Clean refusal:** `boot error: AttachDevice("vhost-user: No such file or directory")`. Compare libkrun's in-process virtio-fs device, which panics with `BadActivate` (`REPORT-boxfs.md` finding 5) |
| Backend killed mid-run | **The guest's next file access hangs.** It does not get EIO. The VM had to be killed |

Latency, measured in the agent VM with the same 200-iteration loops as `boxfs.sh`:

| | virtiofsd `--cache never` | virtiofsd `--cache auto` | boxfs forward, TTL 0 | boxfs forward, TTL 1 s |
|---|---|---|---|---|
| `[ -e file ]` | 103 µs | 28 µs | 1,285 µs | 26 µs |
| open, read, close | 251 µs | 175 µs | 2,426 µs | 704 µs |
| 64 MiB write / read | 1.9 / 3.2 GB/s | 725 MB/s / 3.6 GB/s | 420 / ~800 MB/s | |

The built-in root virtio-fs in the same VM measured 165 µs for open+read.

The columns don't isolate one effect:
- virtiofsd makes no policy decisions and runs on the host.
- boxfs crosses into a second VM over vsock and decides each request.

What they show: **the vhost-user transport costs about the same as libkrun's built-in device**, so it adds nothing to the ~250 µs-per-decision policy cost that dominates boxfs.

## What it means for Box

### Linux: a host-side vhost-user-fs relay into boxfs, with no libkrun patch

```text
 agent VM                    host                                        trusted VM
 kernel ── virtqueues ──►  libkrun generic vhost-user frontend         boxfs (unchanged)
 (guest RAM is a memfd)       │ SET_MEM_TABLE, vring kicks
                              ▼
                           box-vufs-relay (new, a vhost-user-fs backend)
                             reads descriptor chains in the agent's RAM,
                             answers GET_CONFIG (tag, queues),
                             copies the FUSE bytes  ── vsock 1028 frames ──►  same framing as today
                             writes the reply back into the agent's RAM
```

- **What the relay is.** It is the `Forward` backend moved out of libkrun into its own host process, probably built on the `vhost-user-backend` crate.
  - It parses virtqueue descriptors and never parses FUSE.
  - boxfs and its framing stay as they are.
- **Size: not measured.** The forwarder logic was 94 lines. The relay adds the vhost-user backend boilerplate.
- **Costs:**
  - one more host process to supervise and sandbox;
  - a move to libkrun's v2 C API;
  - waiting for a libkrun release that contains the frontend.

### macOS: the forward backend is still needed

On macOS (HVF) there is no vhost-user. Box on macOS needs a libkrun-level way to send virtio-fs requests out of the process: the `Forward` backend or an equivalent. That makes the RFC to libkrun narrower and easier to defend:
- "On Linux we use your vhost-user frontend; we need the same reach on macOS."
- This also answers mtjhrc's response on #876 ahead of time: there, he pointed a new-backend proposal at the existing vhost device.

### Trust: a vhost-user backend maps all of the agent's guest RAM

- `SET_MEM_TABLE` hands the backend every guest memory region as a file descriptor, read-write.
- The relay can read and write anything in the agent VM: its kernel, Claude's process, and the phantom key.
- This is no wider than libkrun itself, which already maps that memory, but it is one more host process with that reach.

What follows from that:
- **The relay must hold nothing of Box's:** no Box secrets, no workspace access, no network except the one socket to boxfs.
- **It needs the same sandbox the VMM gets** (seccomp, an empty mount namespace), because it parses virtqueue descriptors that the untrusted guest controls.
- **The agent is untrusted, so this exposure doesn't cost Box confidentiality.** The risk runs the other way: a compromised relay is a host foothold that can tamper with the agent and lie to boxfs. boxfs still decides every effect, so lying to boxfs gains nothing beyond what the agent itself could ask for.

The forward backend has no such separate process: the bytes stay inside the VMM that already maps the RAM. On Linux, then, the trade is one more mapper of agent RAM for no libkrun patch.

### Lifecycle

- **Attach is better than the in-process device.** A missing backend is a clean boot error, not a vCPU panic.
- **A dead backend still has to be designed for.** The guest hangs on its next file access, so supervision needs to restart the relay or tear the agent VM down. That is the same open item as `REPORT-boxfs.md` finding 5, now on the relay as well as on Box.

## Not tested

- A relay into boxfs. That is the next increment; this POC used stock virtiofsd only.
- Whether virtiofsd's sandbox modes work unprivileged here. It ran with its default sandbox as user `fedora`. It warned that file handles are unsafe and disabled them.
- DAX or shared-memory windows. Box must not use them anyway, because DAX lets reads bypass the server.
- More than one request queue, concurrency, and large trees.
- Any macOS behaviour.

## Reproduce

```sh
# On the metal host. libkrun main is in ~/libkrun-main; libkrunfw 6 is in ~/krunfw6.
sudo dnf install -y virtiofsd
cd ~/libkrun-main && make VHOST_USER=1 NET=1 BLK=1      # needs rustup targets: musl, plus rustfmt
cd examples && gcc -O2 -I../include -o vufs_vm vufs_vm.c -L../target/release -lkrun -lkrun_init \
  -Wl,-rpath,$HOME/libkrun-main/target/release
~/vufs-run.sh ~/guest-basic.sh                          # function
VUFS_CACHE=auto ~/vufs-run.sh ~/guest-bench.sh          # latency; VUFS_CACHE=never for no cache
VUFS_TAG= ~/vufs-run.sh ~/guest-min.sh                  # without --tag: the mount fails
```

Building libkrunfw 6 needed the kernel source through `git clone --depth 1 -b libkrunfw-linux-7.3.x https://github.com/libkrun/linux`, repacked as the tarball, because GitHub rate-limited the tarball download.

The instance is still running, with no SG or IAM changes.
