---
name: box-runner
description: Run a real Linux box from a checkout and show what it enforced. Builds the release binaries, runs a throwaway probe box that checks namespaces, seccomp, no_new_privs, the private /tmp, and refused reads, writes, connects, and execs from both sides, and reads kernel messages for AppArmor, out-of-memory, and segfault lines. Use when asked to smoke-test or verify Linux containment of a build, when a box refuses to start, when a test or linker dies with signal 9, or when someone asks for kernel logs from a box run.
---

# Box runner

Run a box from this checkout and report, with evidence, what the kernel enforced. Unit and
integration gates follow [Verify before commit](../../../AGENTS.md#verify-before-commit); this
skill covers a live run.

## What a Linux box enforces

A policy decision is in the box's decision log. A refusal by the kernel is not: a write to the
read-only view, a direct connect, and a syscall the filter refuses never reach policy. Check those
from the host while the workload runs, on the deepest process in `pstree -p <strands-box pid>`.
`strands-box run` and the box's reaper carry the same command line, and neither has the workload's
restrictions.

```sh
for ns in user mnt pid net ipc uts; do
  echo "$ns host=$(readlink /proc/self/ns/$ns) box=$(readlink /proc/<pid>/ns/$ns)"
done
grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs|CapEff):' /proc/<pid>/status
```

Each namespace differs from the host's, except `net` for a tool or MCP server with
`contain_egress = false`. `Seccomp` is `2`, `NoNewPrivs` is `1`, and `CapEff` is
`0000000000000000`, because Box clears every capability set before the workload starts.

These look like gaps and are not:

- `/tmp` is writable. It is the box's private storage ([containment](../../../docs/design/containment.md)).
- The workload can create a nested user namespace; read-only `/proc` refuses the writes to its
  identity maps ([Linux enforcement](../../../docs/design/linux-enforcement.md#where-enforcement-runs)).
- The cgroup namespace matches the host's. Box does not create one.

## Read the denials

Trace only a box with no credential bindings, such as the probe box or a copy of the failing
`box.toml` with its credentials removed: a tracer attached at launch keeps reading the trusted
process's memory, which `PR_SET_DUMPABLE=0` exists to protect, and that memory holds the box's
plaintext secrets. Start that box under `strace -f`; attaching later as the same non-root user
fails, by design.

```sh
strace -f -qq -e trace=openat,connect,execve,keyctl -e signal=none -o trace.txt \
  strands-box run --config box.toml
grep -E 'EPERM|EACCES|EROFS|ENETUNREACH' trace.txt
```

The syscall filter refuses with `EPERM`, and a write to the read-only view fails with `EROFS`. A
direct connect fails with `ENETUNREACH`, because the box's network namespace has no route out.
Box installs its filters without `SECCOMP_FILTER_FLAG_LOG`, so `dmesg` and `journalctl -k` show
none of these. The kernel log shows refusals from outside Box: an AppArmor denial of user
namespace creation, and an out-of-memory kill of a test or linker that exits with signal 9.

## Build

```sh
just release   # target/release/strands-box and strands-box-contain-trampoline
```

On a small host a parallel link can be killed for memory (signal 9). Rebuild with
`CARGO_BUILD_JOBS=2` and confirm the kill with `scripts/kernel-logs.sh`.

## Probe a box

`scripts/containment-probe.sh [path/to/strands-box]` writes a box under
`~/.box-probe/<timestamp>`, runs a probe that uses only Bash builtins, and checks:

| Side | Checks |
| --- | --- |
| Host, on the workload process | user, mnt, pid, net, ipc, and uts namespaces differ from the host's; `Seccomp` 2; `NoNewPrivs` 1; the box's `/tmp` write did not reach the host's `/tmp` |
| Inside the box | writes to `/` and to the workspace without a permit, reads of an ungranted host file and `/etc/shadow`, a direct TCP connect, and an ungranted program are refused; the granted probe file and `/dev/null` are reachable, as controls |

The exit status is the number of `FAIL` lines. A `FAIL` is a lead: reproduce it by hand and check
the design pages before you call it a finding. Report a containment escape through
[SECURITY.md](../../../SECURITY.md), not a public issue.

As a non-root user, the `/` write and the `/etc/shadow` read are refused with or without a box. To
show the other checks are not vacuous, run the probe outside a box; four of them fail:

```sh
r=~/.box-probe/<timestamp>
PROBE_WS=/tmp PROBE_SECRET=$r/host-secret PROBE_SELF=$r/probe.sh PROBE_MARK=x bash $r/probe.sh
```

Delete `~/.box-probe/<timestamp>` when done; the probe prints the path.

## Kernel messages

`scripts/kernel-logs.sh --since '<YYYY-MM-DD HH:MM:SS>'` reads `journalctl -k` (directly in the
`adm`, `systemd-journal`, or `wheel` group, otherwise through `sudo -n`), falls back to `dmesg`, and
keeps AppArmor, AVC (`type=1400`), seccomp audit (`type=1326`), out-of-memory, segfault, and user
namespace lines. `--all` prints the whole window. The probe prints the `--since` value for its run.

## Common mistakes

- Reading the process `pgrep -f` returns first. Only the deepest process in the tree has the
  workload's restrictions.
- Granting a path through a symbolic link, such as a home directory that is a link to another
  disk. Box refuses it; grant the `realpath`.
- Treating an empty kernel log as "nothing was refused".
