# POC: the policy-mediated virtio-fs on macOS (HVF)

**Question.** Does libkrun's virtio-fs `Forward` backend, with boxfs inside Box in a trusted VM, work end to end on macOS the way it does on Linux (`REPORT-boxfs.md`)? Box must run on macOS, and the libkrun RFC claims "forward works on Linux and macOS".

**Answer.** Yes. **The forward patch built and ran on macOS unchanged**, with no macOS-specific edits. On an M1 Mac, the agent VM's `~/work` was served by Box in the trusted VM. Every check in `boxfs.sh` came out the same as on Linux:
- README.md is read;
- `.env` and a second hard link to it are denied;
- writes, mkdir, mv, chmod, truncate, rm and rmdir work;
- Shell and the mount see each other's writes.

The hostile FUSE client passed **27/27**, run from the macOS host into the trusted VM's real vsock path. Latency is about the same as on Linux.

Two macOS differences, neither in the patch:
- The VM roots are ext4 images on virtio-blk.
- The trusted VM has no network card in this run, so the egress checks couldn't run.

The `BadActivate` panic from `REPORT-boxfs.md` finding 5 is worse on macOS: the agent VM hangs instead of dying.

Prototype code. Nothing is committed. The macOS scripts are in `macos/`.

## What was tested

| | |
|---|---|
| Mac | EC2 `mac2.metal` (Apple M1, 8 cores, 16 GiB), macOS 27.0.1 (26A434), eu-west-1. Work dir `~/boxfs-macos` |
| libkrun | 1.19.8 with `libkrun-forward.patch` **as is**: the same commit as Linux (`4af62528`). `make BLK=1`. dylib sha256 `1a12f389…94f2` |
| libkrunfw | 5.6.2, the Homebrew bottle from `slp/krun`: the same version as Fedora 44 on the Linux host |
| Box | The same aarch64 Linux binary as the Linux run, from `feature/vmfs-poc` (sha256 `a994f7c2…db0f`), inside the trusted VM's image |
| Guests | The same two rootfs trees as Linux (`/srv/vm/agent`, `/srv/vm/policy` on the c7g host), each packed as a 2 GiB ext4 image with `mkfs.ext4 -d`, and APFS-cloned fresh each run |
| Wiring | The same as Linux. The trusted VMM maps vsock 1024–1026 and 1028 to `/tmp/pair/*.sock` (listen). The agent VMM connects to them, and its forwarder connects to `/tmp/pair/boxfs.sock` |

## What macOS needed (outside the patch)

| Change | Why |
|---|---|
| **None in `libkrun-forward.patch`** | `forward.rs` uses `UnixStream` and the shared descriptor-chain `Reader` and `Writer`. The worker's `FsServer::Forward` arm sits beside the macOS passthrough's DAX `map_sender` and never uses it. No `libkrun-forward-macos.patch` is needed |
| Root on virtio-blk: `--rootdisk` → `krun_add_disk` + `krun_set_root_disk_remount("/dev/vda", "ext4")` (`macos/krun-launch.c`) | An APFS directory can't hold a Linux root: it is case-insensitive, and libkrun's macOS passthrough has to emulate owners and device nodes. A disk image is also how a shipped Box would carry its VM roots |
| The passt NIC block behind `#ifdef __linux__` | This build has no `NET=1`, and passt is Linux-only. On macOS, the trusted VM's NIC would be gvproxy or vmnet |
| Placeholder static AWS key in the trusted VM's environment (`macos/pair-run.sh`) | Without a NIC, Box failed at start: "credential setup failed … IMDS … Network is unreachable". It resolves the model credential before the workload starts. The key is a placeholder; egress fails anyway |
| Build: `brew install lld xz`, plus `libclang.dylib` symlinked into `~/lib` | `bindgen` build scripts dlopen `@rpath/libclang.dylib`. `/usr/bin/make` is SIP-protected and strips `DYLD_*`, so `DYLD_FALLBACK_LIBRARY_PATH` doesn't reach them |
| Run: `DYLD_LIBRARY_PATH=/opt/homebrew/lib`, set inside the script | libkrun dlopens `libkrunfw.5.dylib` by name, and macOS 27's default fallback is only `/usr/lib`. A shipped Box would bundle libkrunfw and load it by absolute path |
| Launcher: relink with `-headerpad_max_install_names`, `install_name_tool` to libkrun's absolute path, ad-hoc sign with `hvf-entitlements.plist` (`com.apple.security.hypervisor`) | The dylib's install name is a bare `libkrun.1.dylib`, and HVF requires the entitlement |

## Results

| Check | macOS result (same as Linux unless noted) |
|---|---|
| Mount | `boxfs /home/box/work virtiofs rw,relatime` |
| `cat README.md` | **Allowed** |
| `cat .env`, `stat .env`, `cat hardalias.txt` (second link) | **Denied**: two by `no_env`, one by the boxfs link floor |
| Write, mkdir and mv; Claude Edit's write-temp-then-rename; chmod 600; truncate; rm and rmdir | **Work** |
| `ln` (hard link), `ln -s` (inside, `../../../etc/passwd`, `/etc/passwd`), `chmod u+s` | **Refused**. The in-workspace symlink is refused by the reach floor, as on Linux (`REPORT-boxfs.md` finding 4) |
| Write through the mount, read in Box Shell, and the reverse | **Coherent** |
| Egress before and after reading `secret.txt` | **Not exercised.** 000 both times (no NIC; `net:connect` denied: "upstream connect failed: resolving …"). The shared temporal history is not re-proven on macOS |
| Decision log | 315 records at TTL 1 s, 2,079 at TTL 0 (Linux: 317 and 2,081). The denials match Linux: `no_env` ×2, `enforcement:boxfs-floor` (hard link), `enforcement:reach-floor` (symlinks) |
| Hostile client `host/boxfs-hostile.py` | **27/27.** It ran on the macOS host against `/tmp/pair/boxfs.sock`, which is the trusted VMM's vsock 1028, so frames crossed the real VMM and vsock path into Box. Box saw the host connection as CID 2. 3,000 random frames ended no session |
| Agent VM boots with the forwarder but no boxfs listener | **`BadActivate` panic in the vCPU thread, and the VM process hangs**, still running after 20 s and needing `kill -9`. On Linux the agent VM died. Production needs the same fix: fail activation without panicking |

Latency, measured in the agent VM with the same 200-iteration loops as `boxfs.sh`:

| | macOS M1, TTL 0 | Linux c7g, TTL 0 | macOS M1, TTL 1 s | Linux c7g, TTL 1 s |
|---|---|---|---|---|
| `[ -e file ]` | 890 µs | 1,285 µs | **6 µs** | 26 µs |
| open, read, close | 1,959 µs | 2,426 µs | **921 µs** | 704 µs |
| 64 MiB write / read | 523 / 606 MB/s | | 529 / 640 MB/s | 420 / ~800 MB/s |

- **Policy still dominates.** At TTL 0, the session thread spent 287 ms of admit CPU over about 2,000 decisions, about 140 µs each. Linux was about 250 µs.
- **The agent's own root isn't comparable.** It measured 12–18 µs per open+read here, but it is ext4 on virtio-blk with a page cache, not the unmediated virtio-fs root of the Linux run (168 µs).
- **Different hardware.** M1 vs Graviton3, with single runs and no repetition, so read the numbers as "the same order", not as a ranking.

## What it means for the RFC and for Box

- **The claim the RFC needs holds.** The same 94-line forwarder serves macOS (HVF) and Linux (KVM) unchanged. This is the macOS reach that libkrun's Linux-only vhost-user frontend lacks (`REPORT-vhost-user-fs.md`).
- **Shipping Box on macOS needs, outside the patch:**
  - VM roots as disk images;
  - a bundled libkrunfw loaded by absolute path;
  - an entitled, signed launcher;
  - a NIC for the trusted VM (gvproxy or vmnet) for egress.
- **The lifecycle fix is more urgent on macOS.** A hung VM is worse than a dead one, and it belongs in the same upstream change: fail activation without panicking.

## Not tested

- Egress, and the temporal rule across fs and egress, on macOS. That needs a trusted-VM NIC.
- A Claude Code session. It needs network for the model.
- The root virtio-fs case on APFS.
- Box built natively for macOS. Box runs as Linux inside the trusted VM.
- M4 and other Apple silicon, and repeated latency runs.
- Concurrent agent sessions, and large trees.

## Reproduce

```sh
# On the Mac (~ec2-user/boxfs-macos). libkrun is at libkrun/ (1.19.8 + libkrun-forward.patch).
brew trust --formula slp/krun/libkrunfw && brew install slp/krun/libkrunfw lld xz zstd
ln -s /Library/Developer/CommandLineTools/usr/lib/libclang.dylib ~/lib/libclang.dylib
(cd libkrun && LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib make BLK=1)
ln -sf libkrun.dylib libkrun/target/release/libkrun.1.dylib
clang -O2 -Ilibkrun/include -o krun-launch krun-launch.c -Llibkrun/target/release -lkrun -Wl,-headerpad_max_install_names
install_name_tool -change libkrun.1.dylib $PWD/libkrun/target/release/libkrun.1.dylib krun-launch
codesign --entitlements libkrun/hvf-entitlements.plist --force -s - krun-launch
# img/agent.ext4 and img/policy.ext4: mkfs.ext4 -d /srv/vm/{agent,policy} on the c7g host, sent via S3.
BOXFS=1 BOXFS_PLANT=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=1000 ./pair-run.sh /poc/boxfs.sh
python3 decisions.py handoff/records.jsonl
(BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs ./pair-run.sh /usr/bin/sleep 120 &); python3 boxfs-hostile.py /tmp/pair/boxfs.sock
```

Run logs are not included in this directory. The Mac instance was left running, with no SG or IAM changes.
