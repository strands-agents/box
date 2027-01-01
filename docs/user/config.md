# box.toml configuration reference

`box.toml` is the complete run configuration for one box. Pass its path through
`strands-box run --config FILE`; the tutorial's download names the binary `box`. Box reads the
selected file and its policy on every start.

`box.toml` is Box Core's stable interface. A program that runs Box Core, such as the `box` CLI,
writes it, and each key keeps its meaning across releases. If you use the `box` CLI, you don't
write this file: the CLI builds it from your [profile](../cli/profiles.md).

Audience: an operator who runs an agent or another command under a box, and who declares the
paths, hosts, credentials, MCP servers, and telemetry targets it can use. The example on this page
is the box that [getting started](./getting-started.md) builds: the Strands CLI on a
Mac. Each section below annotates it. To write the policy the file points at, read
[policy](./policy.md), and point a coding agent at
[the policy-authoring skill](../../.agents/skills/authoring-box-policy/SKILL.md).

## Example

Getting started builds this macOS example one file at a time, and the block is
the tutorial's `my-box/box.toml`, with its one longer comment shortened to a line.

```toml
# To author or change the policy next to this file, point your coding agent at the skill:
#   https://raw.githubusercontent.com/strands-agents/box/main/.agents/skills/authoring-box-policy/SKILL.md

# The box's name, and where it keeps its own state. The agent can't reach box_dir.
name = "strands"
box_dir = "<HOME>/box-tutorial/my-box/state"
# The policy file, next to this one.
policy = "policy.dw"

[agent]
# The program the box starts. Node loads the preload file first, then runs the CLI.
command = [
  "/opt/homebrew/bin/node",
  "--import=<HOME>/box-tutorial/proxy-preload.mjs",
  "/opt/homebrew/lib/node_modules/@strands-agents/cli/bin/strands.js",
  # Give the agent its shell and web fetch, and no file tools, so the policy decides each file it works on.
  "--set", 'builtinTools={"*":false,"shell":true,"web_fetch":{"transport":"direct"}}',
  # Keep sessions and memory out of the project.
  "--set", 'session.dir="<HOME>/box-tutorial/strands-home/sessions"',
  "--set", 'memory.dir="<HOME>/box-tutorial/strands-home/memory"',
]
# The directory the agent starts in. This alone grants nothing.
workspace = "<HOME>/box-tutorial/my-project"
# The agent gets these variables, plus the ones the box adds. Nothing comes from your shell.
env = { AWS_REGION = "us-west-2", HOME = "<HOME>/box-tutorial/strands-home", PATH = "/usr/bin:/bin", TERM = "xterm-256color" }

# What the agent's own process can touch without asking the policy.
[agent.filesystem]
# Node loads the CLI, and the CLI reads its settings.
read = ["/opt/homebrew/lib/node_modules/@strands-agents/cli", "~/box-tutorial/strands-home"]
# Node loads the preload file, and reads Homebrew's OpenSSL settings when it starts.
read_file = ["~/box-tutorial/proxy-preload.mjs", "/opt/homebrew/etc/openssl@3/openssl.cnf"]
# The CLI writes its sessions and memory.
write = ["~/box-tutorial/strands-home"]
# The CLI lists the names in its working directory. It can't open the files itself.
list = ["~/box-tutorial/my-project"]

# The box adds your Bedrock API key to each Bedrock request; the agent gets a stand-in value.
[egress.model]
destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
secret.ref = "env://AWS_BEARER_TOKEN_BEDROCK"
```

`<HOME>` is a placeholder for your home directory. Getting started replaces it with
`sed -i '' "s|<HOME>|$HOME|g" my-box/box.toml`.
Use full paths for `box_dir`, `workspace`, and `env.HOME`. Filesystem list entries can start with `~`.

An unknown key at any level is a load error.

## Keys

The file carries fifteen keys. `name` and `box_dir` are required.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Which box this is. One path component of letters, digits, `.`, `_`, or `-`, at most 32 bytes. |
| `box_dir` | string | Where the box keeps its private state. Required, and absolute. |
| `policy` | string or table | The Dogwood policy, relative to this file's directory unless absolute. Absent means no authored policy, and absent policy denies. The table form, `[policy]`, takes `source` (the file, required) and `enforcement`: `enforce` (the default) or `log_only`. See [log-only mode](policy.md#log-only-mode). |
| `[agent]` | table | The one process the box runs. |
| `[tool.<name>]` | tables | One process each, which the agent selects by invocation. The label takes the same characters as `name`. |
| `[egress.<name>]` | tables | Which secret attaches to which outbound destination. |
| `[secret-source.<scheme>]` | tables | The host program that reads the secret of a reference in `<scheme>://`. See [`[secret-source.<scheme>]`](#secret-sourcescheme). |
| `[mcp.<name>]` | tables | The MCP servers this box declares. |
| `[telemetry.<label>]` | tables | Where this box's decision records and agent spans go. |
| `[enrichment.<name>]` | tables | The host programs Box asks about the DNS name of each host the workload connects to, the body of each HTTP request it sends, or the body of each HTTP response it receives, and `[enrichment] root`, the folder that holds them. See [`[enrichment.<name>]`](#enrichmentname). |
| `file-attributes` | boolean | Whether write folders on macOS may also set file times, and with them set-ID bits, the group, the owner, and access control lists. `false` by default. |
| `[experimental-features]` | table | Optional experimental features: native filesystem policy checks, tool grammars, and ingress. Each is disabled by default. |
| `[limits]` | table | Execution limits for Strands Shell, and on Linux the process, memory, and CPU caps of the box's workload. |
| `monty` | boolean | Whether a bare `python3` or `python` in the Shell runs Monty, Box's built-in Python subset. `true` by default. With `false`, both names resolve like any other program: a `[tool.python3]` or `[tool.python]`, else the host's `PATH`. |
| `[gateway]` | table | Settings for every request through the egress gateway: `upgrade_http`, the hosts whose plain `http://` on port 80 the gateway sends as `https://` on port 443. See [`[gateway]`](#gateway). |

The example uses five of the fifteen: `name`, `box_dir`, `policy`, `[agent]`, and one
`[egress.<name>]` table. It declares no tool, no MCP server, and no telemetry target.

`name` and `box_dir` are the two required keys. `name` labels the box in its record and its
telemetry. `box_dir` selects the box: one directory is one box. A `name` outside
its limits is refused with ``box name "<name>" is invalid: <reason>; use one component of letters,
digits, '.', '_', or '-'``.

If the directory named by `box_dir` does not exist, Box creates it with mode `0700` (owner-only
access). Its parent must already exist and be writable. Box creates **no** directory above
`box_dir`; a missing parent causes the run to fail with ``the box directory's parent does not exist;
create it, because Box creates no directory above the one `box_dir` names``.

If `box_dir` already exists, it must be owned by the user running Box and have mode `0700`.
Box refuses to use an existing directory with a different owner or permissions. These requirements
apply on both Linux and macOS. Everything Box writes for a box is under `box_dir` or another path
specified in `box.toml`. The example's
`box_dir` is `my-box/state`, under the `my-box` directory the operator made for the two files.

`box_dir` may not be the agent's workspace or lie below it, and neither `box.toml` nor `policy.dw`
may lie inside it. Each is refused by name: ``` `box_dir` <path> is equal to or below the agent's
workspace <path>```, ``configuration source <path> is inside `box_dir` <path>``, and ``policy source
<path> is inside `box_dir` <path>``.

The directory holds `bin`, `run`, `trust`, and `private`. None of them is a home, and no box reaches
its own private tree from inside. It stays until you delete it: end the `run` process to stop a box,
and remove the directory after `run` has exited to delete one. Do not remove the directory while
its `run` is alive: on macOS, the kernel kills a shell or Python call of that box whose program file
loses a name during its security assessment.

<a id="protect-other-boxes"></a>
### Keep other boxes' configuration and state outside read and write access

Keep each box's configuration, policy, and generated state in locations controlled by the operator.
Do not grant a workload read or write access to another box's `box_dir`, configuration file (`box.toml`), or policy file (`policy.dw`).
Keep each policy file outside every other box's filesystem grants.
Review the filesystem lists for the agent, tools, and local MCP servers before starting a workload.

A directory grant can include another box's files beneath that directory.
For example, write access to `/work/projects` can include a second box's configuration under `/work/projects/other-box`.
Box protects the configuration and policy that the current run loaded.
It does not automatically discover and protect every other box's files.
A directory name such as `.strands-box` alone provides no protection for another box.
If a workload changes another box's configuration or policy, that box reads the changes on its next run.

Write access that includes another running box's `box_dir` can also expose its broker socket, `run/box.sock`.
Requests through that socket use the receiving box's policy.

If a filesystem grant must enclose another box, add native exclusions through `filesystem.deny`.
Exclude that box's `box_dir` and the directories that hold its configuration and policy.
Apply these exclusions to the agent, each tool, and each local MCP server with the grant.
These exclusions also block connections through the other box's `run/box.sock` path.
On Linux, these directories must exist before startup.

The startup output lists each filesystem grant, including a broad grant that encloses another box's directory.
Inspect these paths for access to other boxes' files.
The output reports the granted access and does not remove another box's files from it.
The workload starts without waiting for you to approve that output.

Restrict file operations through Strands Shell and Monty separately with [policy `forbid` rules](policy.md#common-rules).
Protect each other box's `box_dir` and the directories that hold its configuration and policy.
Cover each directory and its descendants for [`fs:read`, `fs:write`, `fs:delete`, and `fs:move`](policy/actions.md#filesystem).
Also forbid `fs:move` on enclosing directories that could relocate these protected paths.

Within the [hosted filesystem roots](#hosted-filesystem-roots), a `permit` on `fs:read` with no path condition covers reads of another box's `box_dir`, configuration, and policy by Strands Shell and Monty, and a `permit` on `fs:write` with no path condition covers changes to files there.
A `forbid` overrides matching permits. Adding a narrower permit leaves any broader permit active.
A native `filesystem.deny` entry does not restrict these requests through the box's trusted process.

## `file-attributes`

On macOS, a write folder refuses most calls that set a file's times: `utimensat`, which `touch`
calls, and `setattrlist`, which `cp -p` and `rsync -t` use. Only `utimes` works. So `touch`,
`cp -p`, and `rsync -t` fail with `Operation not permitted`. The `file-attributes` switch lets a
write folder set them. This applies to programs that run in a sandbox. The Shell's built-in `touch`
runs outside the sandbox and doesn't need the switch. The key goes at the top of the file, above
the first table:

```toml
file-attributes = true
```

The default is `false`, and the switch applies to the agent, every tool, and every local MCP server
in the box. It has no effect on Linux, which accepts the key. With the switch off, the box renders
no rule for it. A box that sets it stores its record at version 25 or newer, depending on its
[other configured features](native-filesystem-policy.md#stored-configuration-and-rollback).
An older build refuses a version it does not support.

With the switch on, a process in a write folder can set the times of a file there. It can also set
the file's set-user-ID and set-group-ID bits, change its group, store an access control list on it,
and, in a box that runs as root, give it to another user. macOS has no rule that allows the times
and refuses these. See
[file attributes on macOS](security.md#file-attributes-on-macos) for what that means and how to
undo it. Flags such as `uchg`, ownership changes through `chown`, and `chmod` of the set-ID bits stay
refused. A path outside the write folders, and a file the box protects, stay unwritable. `tar -x`
restores times with the switch, but an archive that macOS `tar` made with its default metadata
still fails to restore the owner and the flags. Extract it with `tar -x --no-mac-metadata`.

The box prints one line for each process the switch applies to, in the startup disclosure:
`strands-box: note[B0201]: [agent] file attributes: may set file times, set-user-ID and
set-group-ID bits, the group, the owner, and access control lists on files in its writable grants`.
Linux prints no line.

## `[limits]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `shell.timeout` | positive integer or `false` | `30` | Seconds allowed for one submitted Strands Shell call, including its commands and pipelines. `false` disables the Shell and broker execution deadlines. |
| `shell.max_input` | nonnegative integer | `262144` | Bytes of command text submitted to Strands Shell. `0` disables this limit. |
| `shell.max_output` | nonnegative integer | `1048576` | Bytes in each Shell output buffer, including command substitution. Shell also applies it to each input that a command reads whole, such as a script loaded with `source`, a `python3` or `lua` script, the standard input of `xargs`, the standard input or each file that `jq` reads, each file that `sed -i` edits, and the file of `curl --json @file`. `jq` applies the limit to each file separately, so it can hold more than `max_output` in total. Box applies it to each `curl` response body. `0` disables this limit. |
| `shell.max_stdin` | positive integer | `1048576` | Bytes of standard input that one command run through the `zsh`, `bash`, or `sh` alias receives from outside the Shell. Past it, the rest is discarded and the command gets no end of input, so a command that reads past it fails at the Shell timeout; a command that acts as its input arrives has acted on the first part by then. `0` is a load error. |
| `processes` | positive integer, at most 4194304 | none | Linux only. The most processes and threads the box's workload holds at once. See [Process and memory limits](#process-and-memory-limits). |
| `memory` | positive integer, or string | none | Linux only. The most memory the box's workload uses, in bytes, or as a string such as `"512M"` or `"8G"`. See [Process and memory limits](#process-and-memory-limits). |
| `memory_soft` | string | none | Linux only. Where Linux starts slowing the workload to reclaim memory, as a percent of `memory` from `"1%"` to `"100%"`. Needs `memory`. See [Process and memory limits](#process-and-memory-limits). |
| `cpu` | number | none | Linux only. The most CPU time the box's workload uses, in CPUs, from `0.01` to `4096`, such as `2` or `0.5`. See [Process and memory limits](#process-and-memory-limits). |

To allow ten minutes, add `[limits]` with `shell.timeout = 600`. The equivalent nested table is
`[limits.shell]` with `timeout = 600`. Output leaves the original deadline unchanged.
Set `shell.timeout = false` to disable this limit, or omit the key for the 30-second default.
Connection and write operations retain their transport timeouts.
Configured-command [hard-link scans](#configured-command-integrity) retain their separate
30-second budget per tree, including when `shell.timeout` is `false`.
Timeout values of zero, negative numbers, fractions, strings, `true`, or values too large for the platform's clock
are load errors.

Size limits accept a positive integer byte count or `0` to disable that limit. Negative numbers,
booleans (including `false`), strings, fractions, and values the platform cannot represent are load
errors. Omission preserves each default independently.
For a larger source file, set `[limits.shell] max_output = 4194304` to allow up to 4 MiB.
This also enlarges Shell's output buffers. A larger `max_input` alone does not enlarge source-file reads.
Stdout and stderr captures have separate buffers; `max_output` is not a combined output or
total memory budget. Oversized command text is refused with `input too large`, but the current
Shell implementation bypasses this check for submissions that contain a newline. An oversized
capture can produce incomplete or empty output. An oversized source file fails before execution
with `output size limit exceeded`.
Raising or disabling a size limit allows Shell to hold more data in the box's trusted process;
these settings do not bound the process's total memory use.

`shell.max_stdin` cannot be disabled, because it bounds the standard input that the box's trusted
process holds for a command. Values of zero, negative numbers, fractions, strings, and booleans are
load errors. One connection's commands receive at most `shell.max_stdin` times the most programs a
connection opens. A command that reads its input still holds at most `shell.max_output` bytes of
it in one buffer, so raise `shell.max_output` too when a command such as `x=$(cat)` must keep a
larger input.

Box keeps at most 64 MiB (67108864 bytes) of a tool program's stdout and 64 MiB of its stderr, each
counted on its own. Programs that run at once, such as the stages of a pipeline, each hold up to
this much. A tool program is one that the Shell starts under a `[tool.<name>]` table or an `exec`
entry. Past either limit, Box ends the program, returns none of its output, and fails the command
with status `153` and a [message that names the limit](shell.md#exit-statuses). The box keeps
running. No key changes these limits, and they still apply when `shell.max_output` is `0`. To
produce more output, have the tool write the file itself, with its own output option, instead of
through a pipe or `>`. The tool's `write` list must cover that file. For a pipe between two tools,
put the pipeline in a script and run the script as one tool, so the pipe stays inside its sandbox.

Broker messages remain capped at 1 MiB, including encoding. Streamed stdout and stderr share
an 8 MiB budget for the lifetime of one opened Shell program. These limits still apply when either
Shell setting is increased or set to `0`.
Positional script invocations such as `bash script.sh` retain the alias's separate 64 KiB script limit.

The timeout setting applies to the calls forwarded by `zsh`, `bash`, `sh`, `python3`, and `python`,
including Python called inside the Shell. Python's [own limits](monty.md#limits-and-exit-statuses) also apply, including
with `shell.timeout = false`. Synchronous Python execution can delay timeout reporting.
See [Shell timeouts](shell.md#limitsshelltimeout) for the call scope and
[stored configuration](native-filesystem-policy.md#stored-configuration-and-rollback) for rollback.

### Process and memory limits

`processes`, `memory`, and `cpu` cap the box's workload: the agent, its tools, and its MCP servers,
counted together. They stop a workload from taking down the machine it runs on. With none of them,
the box runs as it would without a cap.

```toml
[limits]
processes = 4096
memory = "8G"
cpu = 4
```

- **`processes`** counts processes and threads. At the cap, the workload's next process or thread
  start fails with `Resource temporarily unavailable` (`EAGAIN`), and nothing is killed. A fork bomb
  stops there, and the rest of the machine keeps working. Box starts each tool and MCP server
  process outside the cap and then moves it in, and Linux lets a process move into a full cgroup,
  so Box checks the count once the process is a member and refuses the start, with the same
  `EAGAIN`, when the cgroup is over its cap. A start being refused counts as a member until it
  exits, so for that moment the workload can hold one process over its cap for each tool start Box
  is refusing, and its own starts can fail sooner. When the run ends, Box prints `warning[B1005]`
  with the cap, how many starts failed, and how many tool starts it refused.
- **`memory`** takes a number of bytes, or a string of digits followed by `K`, `M`, `G`, or `T`,
  each a power of 1024. Swap does not count as room: the workload can't use swap to pass the cap.
  At the cap, the kernel ends the whole workload together, rather than one process it picks. Box
  then prints `error[B1004]` with the cap, and the run's exit status is not success. When Linux ends
  a workload process for memory while the workload is below its cap, because the host or a cgroup
  above the box ran short, `error[B1004]` says so, and raising the cap does not help. Box blames
  the cap only when the cgroup's `memory.events` shows the workload reached it.
- **`memory_soft`** sets a soft limit below `memory`, as a percent of it from `"1%"` to `"100%"`.
  It needs `memory`, and without it nothing slows the workload before the cap. Above it, Linux
  slows the workload to reclaim memory before the cap ends it, and Box prints `warning[B1007]` when
  the run ends. A workload that holds memory it can't give back runs slower there. `"100%"` is the
  same as leaving it out.
- **`cpu`** takes a number of CPUs. The workload's processes together get that much CPU time in each
  100 ms period, and at the cap Linux pauses them until the next period. Nothing is killed. When the
  run ends, Box prints `warning[B1006]` with how often and how long the workload was paused.

What each cap does when the workload reaches it, and how to tell:

| Cap | At the cap | What Box prints | Kernel counter |
|---|---|---|---|
| `processes` | The next process or thread start fails with `EAGAIN`, and Box refuses a tool start. Nothing is killed. | `warning[B1005]` | `pids.events` `max` |
| `memory_soft`, when set | Linux slows the workload to reclaim memory. | `warning[B1007]` | `memory.events` `high` |
| `memory` | Linux ends the whole workload together. | `error[B1004]` | `memory.events` `oom` and `oom_kill` |
| `cpu` | Linux pauses the workload until the next 100 ms period. Nothing is killed. | `warning[B1006]` | `cpu.stat` `nr_throttled` and `throttled_usec` |

Set each cap well above what a normal run uses, so only a runaway reaches it. A coding agent with a
parallel build and a test runner can hold a few thousand threads, and memory the workload caches
from files counts toward `memory`. The trusted process, which runs Strands Shell, Monty, the egress
gateway, and policy, is outside every `[limits]` cap, `cpu` included, so a Monty loop is not
throttled.

Box puts the workload in its own cgroup, a kernel group of processes capped as one. The host needs
cgroup v2, and systemd must delegate a cgroup subtree to the user that runs the box. A desktop
session, a user service, or `systemd-run --user --scope` starts the box in one. An SSH login starts
it outside, in a login session (`user-<uid>.slice/session-<id>.scope`), so before anything
contained starts, the box asks the user's systemd, once, to move its trusted process into a scope of its
own below `user@<uid>.service`, `strands-box-<pid>.scope`, as `systemd-run --user --scope` would.
Rootless Podman moves itself the same way. It asks over the user bus at
`/run/user/<uid>/bus`, a path it takes from its own user id, never from `DBUS_SESSION_BUS_ADDRESS`
or another variable it inherits, and it writes no cap until it reads back from `/proc/self/cgroup`
that it sits in that scope. The workload never reaches that bus: a box with a cap refuses a grant on
`/run/user/<uid>`, and the environment it composes names no bus.

A box with a cap that starts anywhere else outside `user@<uid>.service`, such as from a system
service, a CI runner, or a remote command with no login session, refuses with `error[B0123]`
instead of moving. A service can set network, device, and I/O controls on its cgroup, such as
`IPAddressDeny=` or `DeviceAllow=`, and a box that left that cgroup, egress gateway included, would
no longer be bound by them. Rootless Podman moves out of a service too. Box doesn't, so that adding a
cap never widens what the box can reach. To run such a box, start it below `user@<uid>.service`,
which leaves the service's cgroup by choice. A service sets no `XDG_RUNTIME_DIR`, so name it:

```sh
XDG_RUNTIME_DIR=/run/user/$(id -u) systemd-run --user --scope -- strands-box run --config box.toml
```

The scope is the user's own, so the service's network and device controls don't follow the box
there. To keep them, cap the service instead (`TasksMax=`, `MemoryMax=`, `CPUQuota=`) and leave the
`[limits]` resource keys out.

The move, and `systemd-run --user`, need the user's service manager and a D-Bus user bus
(dbus-broker or dbus-daemon's user session, which most distributions install with systemd) to run.
An SSH login starts them. From a service or a remote command with no login session, they run only
while the user lingers:

```sh
loginctl enable-linger "$USER"
```

At startup the box prints the caps it applied, as
`strands-box: note[B0216]: resource limits for the agent, its tools, and its MCP servers together: processes 4096, memory 8G (cgroup <path>); the trusted process is outside them`.

When a cap is set and the host can't enforce it, the box doesn't start, and `error[B0123]` names the
reason and its fix: no cgroup v2, a launcher outside the delegated subtree that isn't a login
session, a login session with no user manager to move the box out of it, a delegated subtree without the `pids`,
`memory`, or `cpu` controller a cap needs, a read-only cgroup file system as in most containers, or active swap without
swap accounting.

The box's own cgroup sits directly under `user@<uid>.service`, so the workload leaves any cgroup
between the box and that service, and stops counting against a limit set there, such as a
`systemd-run` scope's `MemoryMax=`, `TasksMax=`, or `CPUQuota=`. When the user's systemd moved the
box, it also leaves the login session it started in, and limits set there count the same
way; the scope it moved into is its own, so its limits don't count. The startup note says when the
box was moved, and names each such limit and what the box does with it:

- When the box caps the same resource at or below that limit, the workload counts against its own
  cap, not the launcher's.
- When the box sets no cap for that resource, its own cgroup carries the launcher's limit over, so
  the workload still stops there, with that limit as its own budget apart from the launcher's. systemd gives every scope a process limit by default, so a box
  that caps only memory or CPU keeps that process limit.
- When the box's own cap is larger, it refuses to start with `error[B0124]`, which names the cgroup
  and its limit. It refuses too when it would carry a limit over but `user@<uid>.service` doesn't
  delegate that controller. To keep a cap above the launcher's limit, lift that limit on the scope,
  for example `systemd-run --user --scope -p TasksMax=infinity -- strands-box run --config box.toml`
  for `limits.processes` (`MemoryMax=infinity` for `limits.memory`, `CPUQuota=` for `limits.cpu`).

Box checks `memory.max`, `memory.high`, `memory.swap.max`, `pids.max`, and `cpu.max` there. A
launcher's CPU pinning (`AllowedCPUs=`, `cpuset.cpus`) and I/O
limits (`IOReadBandwidthMax=` and the like, `io.max`) don't follow the workload into the box's
cgroup.

These checks cover the workload. Two of their refusals can surprise:

- systemd gives a service or scope a default `TasksMax=`, often in the thousands, so a box started
  from a user service or under `systemd-run --user --scope` with a larger `limits.processes` refuses
  with `error[B0124]` until the unit or scope sets `TasksMax=infinity`.
- A launcher's soft memory limit (`MemoryHigh=`, `memory.high`) counts too: a box whose `memory` is
  above it refuses, even with no `memory_soft` of its own.

When the user's systemd moved the box, the trusted process leaves the login session it started in
for good, as rootless Podman's process does. The session's limits no longer bound the trusted
process, and any other control an administrator set on the session scope no longer applies to the
box; those set on the user's slice, `user-<uid>.slice`, still do, since the box stays below it. A
moved box can outlive its session, as a command started with `systemd-run --user` can. To keep
every control the session sets, start the box below `user@<uid>.service`, for example as a user
service or under `systemd-run --user --scope`, so it isn't moved.

A box with a cap also refuses a `write` grant that reaches `/sys/fs/cgroup`, and any
grant that reaches the user's runtime directory `/run/user/<uid>`, where the user's service manager
listens, because the workload could move itself out of its cgroup through either. A box run as root
also refuses a grant on the system manager's sockets, `/run/systemd/private` and
`/run/dbus/system_bus_socket`. A grant on another program's socket, such as Docker's, lets the
workload ask that program to start processes outside the cap.

In a container, leave these keys unset and cap the container instead, with its platform's own limits.
On Kubernetes, `resources.limits.memory` on the pod caps memory, and the kubelet's `podPidsLimit`
caps processes for every pod on the node, because a pod can't set its own process limit. With Docker
or Podman, use `--memory` and `--pids-limit`. A container usually mounts the cgroup file system
read-only, so a box with a cap refuses to start there.

On macOS, any of these keys refuses the box at load, because macOS can't cap a whole process tree. A box
that sets any of them stores its record at version 45, and an older build refuses it.

## `[gateway]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `upgrade_http` | string array | empty | Host names whose plain `http://` request to port 80 the gateway decides and sends as `https://` on port 443. A host name alone: no scheme, port, path, `*` wildcard, or IP address, and no name that ends in a number, such as `0x7f.1`. |

```toml
[gateway]
upgrade_http = ["static.rust-lang.org"]
```

The list is for a tool that can't trust the box's CA, such as rustup on macOS. Policy decides an
upgraded request on port 443, as it decides HTTPS to that host, and a credential is never added to
it. A box that sets the list stores its record at version 32, and an older build refuses it.
[Upgrade plain HTTP to HTTPS](egress.md#upgrade-plain-http-to-https) describes the behaviour and
its limits.

## `monty`

`monty` decides what a bare `python3` or `python` in the Shell runs. It is `true` by default: both
names run Monty, Box's built-in Python subset ([Python in a box](monty.md)), even when a
`[tool.python3]` is declared or the host's `PATH` has a Python. Startup names a Python table that
Monty leaves unused.

```toml
monty = false
```

With `false`, Box installs no Monty, and both names resolve like any other program the Shell
starts. A tool whose command file is named `python3` or `python` answers that name, and otherwise
the host's `PATH` decides. Each spawn needs a `shell:spawn` permit, and nothing falls back to Monty.
Startup says which file each name runs, or that neither a tool nor `PATH` has it.

Box treats the Python tool like any other tool. It adds no grants and doesn't inspect the install,
so the tool's table lists what Python reads and writes. Python's own reads and writes take no
`fs:read` or `fs:write` decision: they meet only these lists, which startup prints under
`[tool.python3] runs <file> with no policy decision over these paths`. Policy still decides the
spawn of `python3` itself, and each command the agent's shell runs. A working setup:

```toml
monty = false

[tool.python3]
command = ["/opt/runtime/.venv/bin/python3"]

[tool.python3.filesystem]
read = ["/path/to/project", "/opt/runtime/.venv", "/opt/homebrew/Cellar", "/opt/homebrew/opt"]
write = ["/path/to/project"]
```

```cedar
permit (principal, action == Box::Action::"shell:spawn", resource)
when {
  context.input.program_path == "/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/bin/python3.14" &&
  ["python3", "python"].contains(context.input.program)
};
```

`program_path` is the file the venv's `python3` resolves to, with every link followed. The `read`
list covers the venv, Python's own install, and the libraries its modules load; on macOS with
Homebrew those are under `/opt/homebrew/Cellar`, reached through `/opt/homebrew/opt`. A bare
`python` needs a `[tool.python]` too, and a versioned name such as `python3.14` is a separate
program that needs its own permit.

Keep the venv and Python's install out of every write grant and every `fs:write` rule. A file
written into `site-packages`, such as a `.pth`, runs at every Python start, later also outside the
box. Box refuses a write grant that can change the tool's command or its path
([Configured command integrity](#configured-command-integrity)), but not one that reaches the rest
of the venv. A program the Shell starts receives no standard input yet, so a piped
`printf x | python3 -c '...'` reads an empty stdin. A `python3` that would read its program from
stdin, such as `python3 <<'EOF'` or `printf 'print(1)' | python3`, exits 2 with
`reading a program from stdin is not supported` instead of running an empty program.

A box that sets `monty = false` stores its record at version 37, and an older build refuses it.

## `[experimental-features]`

Native filesystem policy checks require a compatible, signed build and explicit selection:

```toml
[experimental-features]
native-filesystem-policy = true
```

The default is `false`. Unknown feature names are errors.
Signed macOS releases include the adapter, but leave it disabled until you select it.
An unsupported build refuses `true` before the workload starts.
See [native filesystem policy](native-filesystem-policy.md) for build requirements, coverage, and recovery behavior.

On Linux, startup can report `this kernel cannot transfer O_PATH handles; path-only opens are refused`.
`O_PATH` handles identify a file or directory without granting content access.
This warning disables path-only opens. Other supported native operations remain available.
See [Linux coverage and limits](native-filesystem-policy.md#linux-arm64) for the probe and its failure behavior.

`tool-grammars = true` turns on [tool grammars](#toolnamegrammar), which are experimental and off
by default.

`ingress = true` turns on [`[[agent.ingress]]`](#agentingress), which is experimental and off by
default.

`secret-sources = true` has no effect. A [`[secret-source.<scheme>]`](#secret-sourcescheme) table
loads without it, and a configuration from an earlier build, which required the key for a table,
still loads. `secret-sources = false` has no effect in a file with no table, and it is refused
beside a table.

The former `linux-storage-mounts` key is rejected even when its value is `false`.
Remove that key. On Linux, use the per-process `filesystem.receive_mounts` setting described in
[incoming mount declarations](#incoming-mount-declarations).

## `[agent]` and `[tool.<name>]`

Both tables hold one process, in one shape:

| Key | Type | Meaning |
|---|---|---|
| `command` | string array | The first entry is the program; the rest are its fixed leading arguments. Arguments passed to `run` come after them. |
| `workspace` | string | The process's initial working directory. The box enters it; a `filesystem` list grants reach to it. |
| `env` | table | The literal environment. `HOME` and `PATH` default to the operator's own; every other variable is present only when `env` names it. |
| `[<table>.filesystem]` | table | The path lists the process's own system calls reach. Eight for `[agent]`; six for a `[tool.<name>]`, which has no `metadata` or `exec` list. |
| `native-filesystem-policy` | boolean | Optional override of the global experimental setting for this process and its descendants. See [workload selection](native-filesystem-policy.md#select-workloads). |
| `file-watching` | boolean | `false` by default. On macOS, permit FSEvents for this process and its descendants, with the [limitations](#file-watching). Linux ignores this setting. |
| `[tool.<name>.mach]` | table | `[tool.<name>]` only, empty by default. On macOS, the Mach services this tool may register and look up. See [Mach services](#mach-services). Linux ignores this setting. |
| `[tool.<name>.grammar]` | table | Experimental, and `[tool.<name>]` only. The tool grammar for the program this tool runs. See [`[tool.<name>.grammar]`](#toolnamegrammar). |
| `[[agent.ingress]]` | list of tables | `[agent]` only. Where callers reach the agent's servers, one entry per port. See [`[[agent.ingress]]`](#agentingress). |

The box adds the runtime minimum to every process; see
[the runtime minimum](../design/containment.md#the-runtime-minimum).

Every box raises its own open-file limit as far as the system allows, because its egress gateway
holds file descriptors for each connection in flight. The agent, every tool, and every stdio MCP
server start with the open-file limit the box started with.

The program is a full path or a bare name. A bare name uses `env.PATH` when set.
Otherwise, Box uses the operator's `PATH`, or `/usr/bin:/bin` if it is absent. In the Shell, the last
part of a `[tool]`'s program is the name that runs it, before the operator's `PATH`, and `run` prints
``strands-box: note[B0208]: [tool.git]: a bare `git` in the Shell runs <file>`` for each. A name the
Shell implements, such as `stat`, stays the Shell's own, and `run` prints
``strands-box: note[B0208]: [tool.stat]: not used for a bare `stat`, because the Shell implements it; name the program by its path to run the tool``.
See [`PATH` in the Shell reference](shell.md#path). A relative path with more than one
component is refused: ``` `command` element 0 "<program>" is a relative path; write an absolute
path, or a bare name that `env.PATH` resolves```. Scripts on Linux require
[interpreter grants](#script-commands-on-linux). The example's `command` runs
Homebrew's `node`, which loads the preload file and then the CLI's script; the arguments after the
script are the CLI's own.

`workspace` is absolute, and it is optional: when absent, the box uses the directory `run` was
started from. The directory must exist, and it may not be the operator's home. The box enters it.
The process reads nothing in it until a list in `filesystem` names it: the example's `workspace` is
the project, and the `list` entry below is what lets the CLI see the names in it.

`env.PATH` contains full directory paths separated by `:`. Box uses these entries as written, so `~` stays literal.
For example, use `/home/alex/.local/bin:/usr/bin:/bin` instead of `~/.local/bin:/usr/bin:/bin`.

When the box declares a `stdio` MCP server, it also protects directories on the `PATH` of the shell that starts Box.
Keep those directories, their parents, and each link on the way to them outside filesystem write grants, or list the directory itself, not a link to it, in `deny_write` or `deny`.
A `write_file` grant for a file in such a directory is refused too, and the Shell and Monty can't change the directory, whatever policy permits.
For example, a search directory `/work/tools/bin` prevents a write grant for `/work/tools` without `deny_write = ["/work/tools/bin"]`.
Changing `env.PATH` in `box.toml` does not change this protection.
An AWS `credential_process` helper needs no such grant change: Box leaves each directory that a process can write [out of the `PATH` of the helper](./egress.md#credential-sources).

`env` is literal. Four kinds of name have their own rule:

- **Names Box sets itself, which a table cannot claim:** `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`,
  `https_proxy`, `NO_PROXY`, `no_proxy`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
  `NODE_USE_ENV_PROXY`, `CODEX_CA_CERTIFICATE`, `AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
  `GIT_SSL_CAINFO`, `PWD`, `USER`, and every name that starts with `OTEL_EXPORTER_OTLP_`. A
  `[tool.<name>]` or stdio `[mcp.<name>]` table with `contain_egress = false` may set the first
  thirteen, because Box sets none of them there; see
  [a native-egress process keeps its own proxy and trust settings](../design/decisions.md#a-native-egress-process-keeps-its-own-proxy-and-trust-settings).
- **Names the dynamic loader reads, refused:** every name that starts with `LD_` or `DYLD_`. Box's
  own aliases run in the box, so their loader would read the value too. A runtime's own option
  variables, such as `NODE_OPTIONS`, `BASH_ENV`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, and `PYTHONPATH`,
  are the operator's to set, and they reach only the process whose table names them. The `zsh`,
  `bash`, `sh`, `python3`, and `python` aliases run in Box and do not read them, so a shell or
  Python option variable reaches a real interpreter that the table runs or spawns, and not an
  alias call.
- **`HOME`:** an absolute path. It stays the operator's own home unless `[agent] env.HOME` names
  another directory; the example names `strands-home`, so the CLI reads its settings and writes its
  sessions there. A home inside `box_dir` is refused with ``` `env.HOME` is <path>, which lies in
  trusted Box state. The box directory holds `bin`, `run`, `trust`, and `private`, and none of them
  is a home. Name a directory outside it, or omit `env.HOME` for the operator's own home```, and a
  home that encloses `box_dir` is refused with ``` `env.HOME` is <path>, which encloses the box
  directory <path>. A declared home is reachable, so a home above the box directory would put this
  box's own state, and any sibling box's, inside the reachable set. Name a home beside the box
  directory rather than above it, or omit `env.HOME` for the operator's own home```.
- **`TMPDIR`:** an absolute path.

A name Box sets is refused with ``` `env` name "<name>" is set by the box itself, so a table
cannot claim it```. A dynamic-loader name is refused with ``` `env` name "<name>" is read by the
dynamic loader of every program in the box, Box's own aliases included, so a table cannot set
it```.

`TERM` and `COLORTERM` reach the process only when `env` names them, so a program that picks colors
from them renders plain otherwise. The example names `TERM`; an operator who wants a program's
colors writes their own terminal's values for both.

The agent reaches every `[egress.<name>]` route, every `[tool.<name>]`, and every `[mcp.<name>]`
the file declares. A tool or MCP server reaches every
egress route and starts no tool or MCP server of its own. All of them share one egress gateway, so
the box is the credential boundary: a process that must not hold a credential goes in another box.
Each tool and each `stdio` MCP server runs in its own separate sandbox (see
[the sandboxes for tools and local MCP servers](../design/containment.md#the-agents-box-and-leaf-boxes)).

### File watching

`file-watching = true` permits macOS FSEvents for the selected process and its descendants.
Set it on an existing `[agent]`, `[tool.<name>]`, or local stdio `[mcp.<name>]` table.
Each table selects the setting independently; an agent's selection does not enable its tools or MCP servers.
Omission and `false` keep FSEvents unavailable. The setting has no effect on Linux, which accepts the key.

For a Node development server, add the setting to that tool's table:

```toml
[tool.dev]
command = ["node", "/work/project/server.js"]
workspace = "/work/project"
file-watching = true

[tool.dev.filesystem]
read = ["/work/project"]
write = ["/work/project"]
deny = ["/work/project/private"]
```

The process still needs the filesystem grants required by its runtime and application.
**FSEvents can disclose names and event metadata for denied paths.**
This includes removed or renamed paths and some historical events.
A subscription to an accessible ancestor can disclose paths outside the workspace.
FSEvents also discloses the host-wide event count and each volume's history identifier.
Filesystem `deny` entries do not fully filter this event stream.
Direct file-content access and write restrictions still apply, except that a root process can delete any volume's event history.
FSEvents events do not pass through `fs:*` policy decisions, including experimental native filesystem policy checks.

Use this option only when these limitations are acceptable.
Keep it disabled when denied filenames or activity must remain confidential, and use the application's polling mode if available.
Node directory watchers can report `EMFILE` when FSEvents is unavailable; this error does not necessarily mean that file descriptors are exhausted.

On macOS, the startup disclosure names each selected process before the agent starts.
This includes stdio MCP servers that remain unstarted; Box repeats their disclosure when they start.

```text
strands-box: note[B0206]: [tool.dev] file watching: macOS FSEvents may disclose denied names and event metadata, including outside the workspace and from past events, as well as the host-wide event count and each volume's history identifier; file-content and write restrictions still apply, except that a root process can delete any volume's event history
```

A record with any selected process requires version 35.
For rollback, remove the key from every process table, then follow the
[rollback steps](native-filesystem-policy.md#stored-configuration-and-rollback).
Older builds do not recognize the key, even when its value is `false`.

### Mach services

On macOS, a tool or local MCP server's sandbox refuses every Mach service registration and lookup
that Box does not add itself. A program that hands Mach ports between its own processes, such as
Chromium, aborts when that refusal reaches it. The `mach` table names the services one
`[tool.<name>]` or stdio `[mcp.<name>]` may use:

```toml
[mcp.playwright.mach]
register = ["org.chromium.Chromium.MachPortRendezvousServer.*"]
lookup   = ["org.chromium.Chromium.MachPortRendezvousServer.*"]
```

| Key | Type | Meaning |
|---|---|---|
| `register` | string array | Services the process may register, so other processes can look them up. |
| `lookup` | string array | Services the process may look up. |

An entry with a trailing `*` matches every name that starts with the rest of it; any other entry
matches one exact name. A grant reaches only the table that names it and that table's descendants;
`[agent]` refuses the table with ``invalid `[agent]` table: `mach` is refused on `[agent]`: ...``, and so does a remote `http` `[mcp.<name>]`. Linux accepts the table and
ignores it.

Box refuses an entry that is a bare `*`, holds a `*` anywhere but the end, or holds a character
other than an ASCII letter, a digit, `.`, `-`, or `_`. It refuses a prefix with fewer than two
segments before the `*`, such as `org.*`. It also refuses any entry that could match a
`com.apple.` service, in any letter case, because Apple's services can reach the clipboard or the
keychain, or open apps outside the box. Each refusal names the table and the entry:
``invalid `[tool.<name>]` table: `mach`: containment config validation failed: Mach service "<entry>" is refused: <reason>``.

A granted lookup reaches whichever process registered that name, inside the box or not, and no
policy decision covers the messages it sends. A granted register lets the process take any name it
matches before a host process does, so a host program that uses the same names, such as a browser
outside the box, can fail to start while the box runs. Name only the services the program itself
uses, and keep each `register` entry as narrow as the program allows.

On macOS, the startup disclosure lists each table's names before the agent starts. A stdio MCP server
that has not started yet gets the same list.

```text
strands-box: note[B0215]: [mcp.playwright] Mach services:
  register    org.chromium.Chromium.MachPortRendezvousServer.*
  lookup      org.chromium.Chromium.MachPortRendezvousServer.*
```

A record with any `mach` table requires version 44. For rollback, remove the table from every
process, then follow the
[rollback steps](native-filesystem-policy.md#stored-configuration-and-rollback).

### Executable memory

On Linux, every process in a box can write code into memory and run it. A JIT runtime such as Node,
Java, or Bun needs this, and so does Python `ctypes` when libffi writes a callback into memory. There
is no setting. macOS has no such restriction.

**A process can run any bytes it writes into memory**, not only the programs its grants let it
start. `memfd_create`, `pkey_mprotect`, descriptor `execveat`, and the `noexec` mounts stay refused,
so the kernel never maps or starts a file outside the process's `exec` grants. But a runtime that
calls native code, such as Python through `ctypes`, can copy a readable program into memory and run
it. For such a runtime, a `read` grant on a program works like an `exec` grant. The system-call
filter, filesystem grants, and network policy still apply to that code.

### Script commands on Linux

On Linux, a script in `command[0]` requires existing filesystem grants for every program in its
`#!` interpreter chain. Missing coverage prevents the process from starting.
The refusal identifies the canonical interpreter path to grant. This path can differ from the spelling in the script.

| Declared process | Required interpreter coverage in its own `filesystem` table |
|---|---|
| `[agent]` | `exec`, naming each interpreter file or a directory that covers it. |
| `[tool.<name>]` or local `[mcp.<name>]` | `read` or `read_file`. Existing writable grants also count where they permit execution and satisfy the [Linux read-write requirement](#direct-access-by-operating-system). |

Tool and local-server tables do not accept an `exec` list. System paths have no exemption.
`#!/usr/bin/env python3` requires coverage for both `env` and the selected `python3`.
If either program is itself a script, its interpreter also requires coverage. Denials and protected paths still restrict access.

These fragments assume `/opt/check/check.sh` starts with `#!/usr/bin/dash`, and `/usr/bin/dash` is
an executable regular file. Use the canonical path when the interpreter is a symbolic link.
An agent script uses:

```toml
[agent]
command = ["/opt/check/check.sh"]

[agent.filesystem]
exec = ["/usr/bin/dash"]
```

A declared tool script uses:

```toml
[tool.check]
command = ["/opt/check/check.sh"]

[tool.check.filesystem]
read_file = ["/usr/bin/dash"]
```

Apply the same interpreter grants under `[mcp.<name>.filesystem]` for a local server.
A tool interpreter granted through `read` or `read_file` can still need separate read grants for
non-system libraries. Interpreter discovery does not automatically grant those libraries.

<a id="libraries-another-table-can-write"></a>

A process also needs read grants for a library that another table can write, such as a tool's
library folder inside an `[agent.filesystem]` `write` entry. Box reads a program's library list on
its own only while no table's `write` or `write_file` entry reaches the program, a library, or a
link on the way to one. Otherwise the process fails with `dependencies lack read access`: the
agent at startup, and a tool or a local server when it starts. A library that has a second hard
link counts as reached by any table's `write` directory on the same filesystem. The message names each library and
lists the other tables' write grants. Add the named files to `read_file` in the affected table, or
keep its libraries outside every table's write entries or inside a directory that table lists in
`deny_write`.

Alternatively, put the native interpreter in `command[0]` and grant read access to the script:

```toml
[agent]
command = ["/usr/bin/dash", "/opt/check/check.sh"]

[agent.filesystem]
read_file = ["/opt/check/check.sh"]
```

The command has an implicit executable grant. The script is an argument that the interpreter reads.
Other files the program needs still require their own coverage.

Box checks the original grants before preserving any additional path spelling needed to start the script.
Preserving a spelling adds no authority over a different file.
On macOS, Box grants a declared command's interpreter chain automatically.
A workload-selected program without a tool table requires its interpreter chain to have existing `exec` coverage on either platform.

A script that a process writes or downloads at run time, such as a `#!/bin/sh` command in
`node_modules/.bin`, names its interpreter by the host's spelling. On a Linux host where `/bin`,
`/sbin`, `/lib`, `/lib32`, `/lib64` or `/libx32` is a link into `/usr`, as on Debian, Ubuntu,
Fedora and Amazon Linux, each sandbox has the same link at its top level. With
`read_file = ["/usr/bin/sh"]`, `/bin/sh` then resolves to the granted file, and the script starts.
A link reaches only what the sandbox already shows, so it grants nothing. A grant or deny written
with the link's name, such as `/bin/bash`, applies to the same file, at `/usr/bin/bash`.

### Redirected input and output

You can redirect the agent's standard input, output, and error to files:

```sh
strands-box run --config box.toml < task.md >> run.log 2>&1
```

The agent needs no grant for these files, and it can't open them. Box reads and writes them itself
and gives the agent a pipe for each one, so the agent can read what `task.md` holds and add to
`run.log`, and can't change `task.md` or read earlier lines of `run.log`. A terminal, a pipe, or
`/dev/null` goes to the agent as it is.

A program that expects a file on these streams sees a pipe instead:

- It can't seek in the stream, map it into memory, or read its size. A program that needs one of
  those needs the file's path and a grant for it.
- Its input ends where the file ended when Box reached it. It doesn't see lines added later.
- When its output can't be written, such as on a full disk, it gets a broken pipe rather than the
  disk's error. Box prints `error[B1008]` with that error. It prints the same code when it can't read
  the input file. If the agent still exits with status 0, the run exits with status 1.
- On macOS, a Node.js program that calls `process.exit()` right after it writes more than 64 KiB can
  lose the rest, and still exit with status 0. The same happens with `| cat`. A program that sets
  `process.exitCode` and lets Node.js finish writes everything.

`2>&1` keeps the order of the two streams. Box writes a line to the file once it is complete, so runs
that append to one file at the same time don't split each other's lines. It writes out an unfinished
line after half a second, or at 1 MiB. The rest of that line comes later, and another run's text can
land in between.

Box reads ahead of the agent, and when the run ends it leaves the input where the agent stopped
reading. So `while read -r task; do strands-box run ...; done < tasks.txt` runs once for each line.
A command that reads the same input while the box still runs can miss some of it. When a loop starts
its boxes in the background with `&`, give each one its own input, such as `< /dev/null`.

Everything the agent wrote before it ended is in the file when `run` exits. On macOS, a process that
left the agent's process group can outlive the run, and what it writes later isn't copied. If Box
itself is killed with `SIGKILL`, the last output can be lost.

A directory can't be a standard stream. `run` refuses it with `error[B0125]` before it creates
`box_dir`.

## `[[agent.ingress]]`

Each entry is one listener: the box listens on `listen` and relays each caller's TCP connection to
the port the agent's server listens on. Add an entry for each port the agent serves, such as one for
HTTP and one for MCP. An agent may declare up to five entries. The agent's code does not change,
and the agent gains no reach. Ingress is experimental, so `[experimental-features]` must set
`ingress = true`.

```toml
[experimental-features]
ingress = true

[[agent.ingress]]
listen        = "0.0.0.0:8080"
workload_port = 8081

[[agent.ingress]]
listen        = "0.0.0.0:8000"
workload_port = 8001
```

| Key | Type | Meaning |
|---|---|---|
| `listen` | string | The IP address and port the box binds for callers, such as `"0.0.0.0:8080"`. Required in each entry. |
| `workload_port` | integer | The port the agent's server listens on in its sandbox. Required in each entry. |

The agent listens on `workload_port` on `127.0.0.1` or `0.0.0.0`, because the relay connects to
`127.0.0.1` only. An agent that listens on `::1` alone gets no callers, and the box logs that nothing
accepts on its port. On Linux the agent's sandbox creates no IPv6 socket, so an agent that binds
`::1` fails to start.

- The box binds every `listen` before the agent starts, so a port in use refuses the run.
- Each entry needs its own `listen` port and its own `workload_port`.
- On macOS, no `listen` port may equal any entry's `workload_port`, and the box refuses to start
  when another process already listens on a `workload_port`.
- On macOS, the agent may listen only on its `workload_port`s, on any address of the Mac. A local
  process can also connect to those ports directly, and the network can when the agent listens on
  `0.0.0.0`.
- No policy decision covers a caller. `listen` decides who can reach the agent.
- `ingress` is refused on a `[tool.<name>]` and on an `[mcp.<name>]`.
- Without `ingress = true`, `[[agent.ingress]]` is refused: ``invalid `[agent]` table: `ingress` is
  experimental: set `ingress = true` in `[experimental-features]` to load it``.

At startup the box prints each listener:

```text
strands-box: note[B0701]: [ingress] 0.0.0.0:8080 is relayed to the agent's port 8081, at most 640 callers at once
strands-box: note[B0701]: [ingress] 0.0.0.0:8000 is relayed to the agent's port 8001, at most 640 callers at once
```

On Linux, the box starts no listener's relay until the agent's sandbox reports that it is ready, and
a caller that arrives earlier waits in the listen queue. A sandbox that does not report ready within
60 seconds refuses the run.

The box holds at most an eighth of [its own raised open-file limit](#agent-and-toolname) in callers
at once, split evenly across the listeners. A further caller waits until one closes. When nothing
accepts on `workload_port`, the box closes each caller and prints one line until a caller is served
again.

## `[agent.filesystem]` and `[tool.<name>.filesystem]`

Each list, and what one entry in it grants. `[agent.filesystem]` takes all nine;
`[tool.<name>.filesystem]` takes seven. A `metadata` or `exec` list there is refused by name at
load. [A tool's sandbox](../design/containment.md#a-tools-leaf-box) states what a tool reaches in
their place.

Every process's writable grants must exclude the installed Box programs, their hard-link names,
mounted aliases, and enclosing directories.
[Installation integrity](#installation-integrity) describes the checks and refusals.

| List | What each entry grants |
|---|---|
| `read` | Read the path. A directory entry covers everything below it. |
| `write` | Write the path. On macOS, add `read` to permit reads, and a sandboxed program that sets a file's times needs [`file-attributes`](#file-attributes). Linux requires explicit read access across the entire write scope. |
| `read_file` | Read one exact file. The entry names a file. |
| `write_file` | Write one exact file. Linux requires explicit read access to that file. The entry names an existing file. |
| `list` | List the directory without content access on macOS. Linux refuses this list. |
| `metadata` | Inspect file properties below a directory without content access on macOS. Linux omits this grant without an error. **`[agent.filesystem]` only.** |
| `exec` | Run the path. A file entry names an executable; a directory entry covers the binaries below it. On Linux, the agent can also read the contents of each file the entry covers, except a path in `deny`; macOS exposes only file properties. **`[agent.filesystem]` only.** |
| `deny` | Refuse the path, even when another list grants it. Linux requires the target to exist. |
| `deny_write` | Refuse every write below an existing directory inside a `write` directory. Reads and `exec` grants there still apply. The box stores its record at version 38. The agent, a tool, and a local MCP server take it. |

On Linux, a `deny` entry covers the file or the directory that is at the path when the sandbox starts. Two things follow:

- Box refuses a `deny` entry whose path does not exist. A `deny` entry of a [`[secret-source.<scheme>]`](#what-box-protects) table differs: Box skips an absent path there and names it on stderr.
- Keep each denied path, and each directory above it, in place while the box runs. A program outside the box can put a new file at the path of a denied file: it renames a new file over the denied file, as an editor does when it saves, or it removes the file, or moves it away, and creates it again. A sandbox that already runs can then read the new file. The same holds when a denied directory, or a directory between the grant and a denied path, is moved away and made again. A file that is changed in place stays denied. To deny a file that a program replaces, put the file in a directory of its own below the grant, and deny that directory. A file that is replaced inside a denied directory stays hidden. Box refuses a grant that is wholly inside a `deny` entry, so do not deny the granted directory itself. When the file must stay where it is, grant the files and the directories beside it, and not the directory that holds it. A sandbox does not see a file that no grant reaches.

To deny a file that does not exist yet, or one that a program replaces, use a policy rule with [native filesystem policy](native-filesystem-policy.md#can-i-deny-a-file-that-does-not-exist-when-the-box-starts).

On macOS and Linux, Box refuses a later start of a program whose table has a `deny` path that was replaced during the run. That program is a tool, a local MCP server, or a program with no tool table that the Shell starts under an `exec` entry of `[agent.filesystem]`. The refusal says `was replaced since the run judged it`, or `cannot be read` when the path was removed. Box compares the device and the inode number of the path with those that it judged when the box started, and refuses each such start while they differ. A filesystem can give the inode number of the original to a later file, and Box then does not refuse the start. On ext4, a file that is removed and created again can get that number at once. So start the box again after a denied path was replaced. A file that is replaced inside a denied directory causes no refusal, because the directory stays the same. Box does not check a sandbox that already runs, so a process in the agent's sandbox reads the new file with no refusal and no line on stderr.

Use `deny_write` for a directory that the agent runs code from, such as a Python virtual
environment in a writable project. Create and fill the directory before the box starts. The agent
can then run its programs but cannot change them:

```toml
[agent.filesystem]
read = ["/work/project"]
write = ["/work/project"]
exec = ["/work/project/.venv"]
deny_write = ["/work/project/.venv"]
```

The agent cannot create, change, rename, link, or remove anything below the directory. Like the other lists, `deny_write` governs the agent's own processes. A Shell or Python request through Box is decided by policy, so pair the entry with the `forbid` rules below. A file below the directory that also has a hard link in a writable directory can still be changed through that link. Install with copies, such as `UV_LINK_MODE=copy`, or keep the installer's cache outside every write grant. The box does not
warn that a program below a `deny_write` directory is writable. The startup disclosure lists each
entry as `deny_write  <path>  (read-only)`. A `[tool.<name>] command` below a `deny_write`
directory is still refused, as every tool command inside a write grant is. The program of a local
MCP server is [accepted there](#configured-command-integrity).

These rules keep Strands Shell and Monty from changing the directory of the example. The second rule
names each directory above it. A request that moves one takes the protected directory along, and the
agent can then make a new directory at the old path.

```text
@id("keep_venv")
forbid (principal, action in [Box::Action::"fs:write", Box::Action::"fs:delete", Box::Action::"fs:move"], resource)
when { context.input.path == "/work/project/.venv" || context.input.path like "/work/project/.venv/*" };

@id("keep_venv_in_place")
forbid (principal, action == Box::Action::"fs:move", resource)
when { context.input.path == "/work/project" || context.input.path == "/work" };
```

A tool or a local MCP server that writes the directory's parent can still change the directory
unless its own `[tool.<name>.filesystem]` or `[mcp.<name>.filesystem]` also lists it in
`deny_write`. A tool's leaf box keeps the protection with broad exec: it can run programs from the
directory but cannot change them.

On macOS, opting into [file watching](#file-watching) permits an event stream that can
disclose denied names and activity despite these direct-access restrictions.
A root process can also delete any volume's event history.

On Linux, root and non-root launches support directory writes with explicit read and write grants.
Permitted file creation retains the launcher's underlying file identity.
Existing-file write grants permit writes to their named files.
Private `/tmp` storage remains writable and separate from the surrounding OS.

These filesystem lists govern sandbox access.
Shell and Python requests through Box use separate policy and reach checks in the box's trusted process.
Permitted file creation retains that process's file identity.

On Linux, write access permits ordinary file writes. Permission changes, including executable-bit
changes, require a requested mode without set-user-ID or set-group-ID bits. Changing a file's
owner or group, or requesting either special bit during creation, remains forbidden. These requests fail with `EPERM` (operation not permitted).
Opening an existing file without creation flags does not use its supplied creation mode.
Existing shared-group directories retain Linux's normal group inheritance for new subdirectories.
A permission change also fails if its requested mode keeps a set-user-ID or set-group-ID bit
that the file or directory already has. The request must clear both bits to succeed.
This includes directories that inherited their group bit: GNU `chmod g+w` and even
`chmod 755` preserve that bit and fail. A refused request leaves the existing permissions unchanged.

### Box refuses a fixed list of credential stores

Box refuses a list entry that encloses a credential store, and the box does not start. The stores
are a fixed list, such as `~/.aws` and `~/.ssh`. [The floors](../design/containment.md#the-floors)
describe the check and link to the whole list. Each entry of the list is one exact path, so the
same kind of file in another folder is not on it. A read or write entry that names a store itself,
or a path inside it, is accepted, and Box reports it at startup.

Box does not know where every program keeps its sensitive files, and the list does not grow for
each tool. A grant on a folder reaches every file in it, including a sensitive file that a program
keeps there, and Box accepts it. The grants you write are yours to check:

- Look at what a folder holds before you grant it.
- Grant the subfolders that the program needs, not their parent. The
  [cargo example](tool-grammars.md#step-5-allow-a-push-only-after-the-tests-pass) grants two
  folders inside `~/.cargo` for this reason.
- With the `box` CLI, use the shipped pack for a tool where there is one. For a tool with no pack,
  [write one](../cli/packs.md#keep-a-tools-own-files-from-the-agent).

### Incoming mount declarations

On Linux, `receive_mounts` in `[agent.filesystem]`, `[tool.<name>.filesystem]`, or a local
`[mcp.<name>.filesystem]` selects directories where that process receives filesystems attached
by the surrounding host. Box establishes each connection before the process starts. Later mounts
arrive through Linux mount propagation; Box does not poll for them or run a background mount helper.
This setting does not create storage, start a filesystem service, or wait for remote files to download.

Each process selects its own directories. Tools and local servers do not inherit the agent's
entries. An empty or omitted array keeps ordinary, private mount behavior. Linux requires no
experimental feature flag. On macOS, any `receive_mounts` key rejects configuration loading,
including `receive_mounts = []`; omit the key to start Box.

Agent selections also extend [hosted filesystem access](#hosted-filesystem-roots). Native grants
and hosted policy permissions remain separate.

Selection adds no native grant or hosted policy permission. The agent must separately grant the
whole directory read, write, and execution access. Tools and local servers need whole-directory read and write grants;
their existing execution rules already permit code in those grants. A covering parent grant works;
child and exact-file grants do not. For an existing connected mount at `/mnt/data`, add:

```toml
[agent.filesystem]
read = ["/mnt/data"]
write = ["/mnt/data"]
exec = ["/mnt/data"]
receive_mounts = ["/mnt/data"]
```

The process still needs the grants required by its application and runtime. Before launch, each
selected directory must exist as a dedicated mount point with an upstream propagation connection.
A shared parent alone does not satisfy Box's check. The trusted host or storage provider prepares
this mount connection; Box prepares the receiving side inside the sandbox. Box refuses process
startup if the connection or approved directory identity cannot be verified.

**Select a directory only when the process may read, write, and execute throughout it.** Box rejects
selections that intersect `deny`, `deny_write`, its state directory, or loaded configuration and
policy sources. Existing command and installed-program protections still apply. These checks also
reject restrictions on absent descendants that later mounts could introduce. A nonempty selection
cannot be combined with [native filesystem policy checks](native-filesystem-policy.md).

Existing source read-only and execution restrictions remain effective. Future mounts keep the
trusted publisher's options and contents. Box does not add read-only, `noexec`, `nosuid`, or `nodev`
options to those arrivals. These options respectively block writes, executable mappings, privilege
gains through executable attributes, and device-node use. Keep publishing under trusted control.
Box prints the selected paths and this whole-directory permission contract at startup, including
local servers that start on demand.

Paths must be absolute and literal, other than `/`. They cannot be home-relative, contain patterns,
control characters, or `..`. Within one process, selections cannot repeat or contain one another:
`/mnt/data` and `/mnt/data/child` conflict. Different processes may select the same directory.

### Hosted filesystem roots

Strands Shell and Monty, the hosted Python interpreter, can access the operator home, agent home,
and workspace under policy. On Linux, the agent's approved `receive_mounts` directories also join
this set, using their canonical paths: the paths after symbolic links are resolved. Tool and local
server selections add no hosted roots. Ordinary native grants do not expand this set.

Every hosted file operation still needs a policy permit and must pass Box's protected-state,
configured-command, and file-identity checks. Selecting a directory supplies no policy permission.

Use the canonical path for a received mount in hosted commands and policy rules. For example,
if `/data` is a symbolic link to `/mnt/storage`, the native mount selection may name `/data`,
but hosted commands must use `/mnt/storage`. A policy rule for `/data/*` does not restrict
`/mnt/storage/*`.

If the agent's configured home is a symbolic link, use the configured name in Shell commands
and Python scripts. Box checks file rules against the home it resolved at startup. The target
name can reach the same host files only if a hosted root also covers that name, such as the
operator's home or the workspace. For files under the operator's home, policy sees `~/<relative path>`.

Assume the agent selects `/mnt/storage`, the mounted filesystem contains `input.txt`, and policy
permits the commands and reads. Inside the agent, run these commands from its workspace to read
the same host file through Shell and Monty:

```sh
sh -c 'cat /mnt/storage/input.txt'
python3 -c 'from pathlib import Path; print(Path("/mnt/storage/input.txt").read_text())'
```

An alias outside the hosted roots does not expose that host file. Monty refuses the path. Shell
treats it as an in-memory path: an operation can fail or affect only that command's temporary
filesystem. Use the canonical path to access the mounted storage.

### Direct access by operating system

The read and write lists state separate permissions. These rules also apply to local servers
under `[mcp.<name>.filesystem]`.

| Requested access | Settings | macOS | Linux |
|---|---|---|---|
| Read-only | `read` or `read_file` | Supported | Supported |
| Write-only | `write` or `write_file`, without covering read access | Supported | Startup refuses the configuration before any workload runs |
| Read-write | Explicit read and write grants | Supported | Supported |
| Read directory with writable child | Parent in `read`, child in `write` or `write_file` | Supported | Supported |
| Write directory with only a readable child | Parent in `write`, child in `read` or `read_file` | Supported | Startup refuses the uncovered write-only scope |

Linux writable mounts also allow reads. Box requires an explicit read grant that covers each
entire write grant. An exact-file read covers only that file. A directory read covers that
directory and its descendants. Execute grants do not satisfy this requirement.

For Linux read-write access, put a directory in both `read` and `write`. For one file, use
`read_file` and `write_file`. To retain read-only access, remove the write grant.

An agent's read grant on a recognized Linux loader directory also permits shared-library loading.
If overlapping writes make that directory writable, startup refuses it without a directory `exec` grant.
This includes writes granted through another spelling or an ancestor directory.
Remove the write access, or explicitly grant execution where the existing path protections permit it.
An `exec` entry for one file does not authorize the whole directory.
Ordinary read-write data directories and the broader execution mode for tools remain unchanged.

Startup output states `read-only`, `write-only`, or `read-write` for each content-access grant.
For partial overlaps, the parent entry also identifies the overlapping grants that allow both.
Denials and protected paths still restrict access. Duplicate or nested grants of the same
operation still cause startup refusal.

The example uses four lists. `read` covers the CLI's install tree and `strands-home`, `read_file`
names the preload file and Homebrew's OpenSSL settings, `write` covers `strands-home`, and `list`
names the project. `strands-home` is in both `read` and `write` to request read-write access explicitly.
On macOS, the project is in `list` alone, so the CLI sees its names while policy decides each file its shell opens.
Linux refuses this example's `list` entry. See the [platform comparison](../design/platform-differences.md).

Each entry is absolute, or is `~` or starts with `~/`. An entry carries no pattern, no control
character, and no `..` component. A directory entry that encloses this box's `box.toml` and
`policy.dw` grants everything below it except the directory that holds those two files.

**An entry names the file the kernel checks**, so an entry that is itself a symbolic link is refused,
and the refusal names what the link points at. Whether a path such as `/bin/sh` is a link depends
on the surrounding OS, so the same `exec = ["/bin/sh"]` entry loads under one and is refused under
another. Write the target the refusal names.

A `read` or `read_file` entry is the one exception: it may name a symbolic link to a file, such as
`/usr/bin/cc`. A program often runs a helper by that name, so the name has to be there too.

- The grant is the file the link resolves to, checked like any other entry.
- The box shows that file at the link's name as well, read-only.
- The link must sit in its own real folder. A link reached through a linked folder is refused.
- Two links to one file, such as `/usr/bin/cc` and `/usr/bin/gcc` on Ubuntu, are two entries. A
  link beside a `read` folder that holds its file is kept too, because the link's name is outside
  that folder. A link listed next to its own file is refused as granted twice.
- A link inside a credential store, such as `~/.ssh/config`, is refused. Name the file itself.
- The links in between, such as `/etc/alternatives/cc`, and the folders that hold them are not
  granted. On macOS, a program can still test that the folder of each link exists.
- A link to a directory, and a link in `write`, `write_file`, `exec`, `list` or `metadata`, is still
  refused.
- The disclosure shows the entry as `read_file   /usr/bin/cc -> /usr/bin/gcc`.

**No policy decision covers a filesystem list**, so `run` discloses each entry on stderr before the
workload starts, under
`strands-box: note[B0201]: [agent] runs <program> with no policy decision over these paths:`.
Getting started shows the example's disclosure. A credential store, such as `~/.aws` or `~/.ssh`, is
disclosed by name as well, as `strands-box: note[B0202]: [tool.<name>]: exposes ~/.ssh (read)` for a
tool granted the operator's SSH directory.

On Linux, preserved interpreter spellings appear in a separate section before the runtime minimum:

```text
strands-box: note[B0201]: [tool.check] interpreter aliases for configured access:
  alias       /bin/sh -> /usr/bin/dash  (interpreter spelling)
```

The arrow maps the script's spelling to the file its configured grants already authorize.
The section appears only when Box preserves an interpreter spelling.
[Message codes](message-codes.md) explains the code in each line of the disclosure, such as `B0201`.

With no `filesystem` table, the process reaches its `command` and the runtime minimum. The
command's own exec grant is implicit: a process may always run its `command`, and the startup
disclosure shows that grant as `exec <command> (command, implicit)`. So removing a directory from
`exec` does not refuse the process's own command. The controls on a host binary are the
`shell:spawn` permit and the `[tool.<name>]` table; [shell policy](./shell-policy.md)
states how a rule spells `program_path`.

### What is refused

Every refusal below names the table and the entry, as ``` `[agent]` filesystem entry "<entry>" is
refused: <reason>```. `<path>` stands for the path the message names, and `filesystem.read` for
whichever list holds the entry. Shape refusals happen at parse; existence and identity refusals
happen after the box directory is created and before the workload starts.

| Entry | Refusal |
|---|---|
| A relative path | ``` `filesystem.read` path "<entry>" must be absolute or start with `~/`, so a checked-in configuration holds in every clone``` |
| A pattern or a control character | ``` `filesystem.read` path "<entry>" must be exact and contain no pattern or control character``` |
| A `..` component | ``` `filesystem.read` path "<entry>" carries `..`; name the path it means``` |
| The same path twice in one list | ``` `filesystem.read` path <path> is duplicated``` |
| A path that does not exist | `<path> is not there: No such file or directory (os error 2). A grant on a path that does not exist grants nothing and says so nowhere` |
| A symbolic link, except a link to a file in `read` or `read_file` | `<path> is a symbolic link to <target>. A grant carries the identity the kernel checks, so a link renders a rule that matches nothing; name <target> instead` |
| A spelling the kernel resolves elsewhere | `<path> is not the path the kernel checks, which is <path>. A grant carries the identity it acts on, so name that path instead` |
| A directory in `read_file` or `write_file` | ``<path> is a directory; `read_file` names one file, and a tree belongs in `read` `` |
| A file in `list` | ``<path> is a file, and `list` enumerates a directory tree`` |
| A file in `metadata` | ``<path> is a file, and a file's metadata comes with the `read_file` or `exec` grant that names it`` |
| A file in `exec` that is not executable | `<path> is not an executable regular file` |
| Two grants of one operation that name one path, or that nest | ``<path> lies inside <path>, granted by `read`. The union is the wider grant, so the narrower one enforces nothing it appears to`` |
| A grant wholly inside a `deny` entry or the directory that holds `box.toml` and `policy.dw` | `<path> is at or inside <path>, which no grant reaches. The grant would render and reach nothing, so it is refused rather than left enforcing nothing` |
| A writable grant that reaches the policy file without subtracting it | ``` `write` reaches this box's policy file, <path>. A grant may enclose it only when it is subtracted, and nothing subtracts it here``` |
| A writable grant that reaches a file or directory that `SSL_CERT_FILE` or `SSL_CERT_DIR` names for `box run` | ``` `write` reaches <path>, which `SSL_CERT_FILE` or `SSL_CERT_DIR` names, and the egress gateway trusts every root certificate there. Remove the write, subtract the path with `deny`, or run without that variable``` See [networks that re-sign TLS](./egress.md#networks-that-re-sign-tls). |
| A writable grant that reaches a directory on the operator's `PATH`, when the box declares a `stdio` MCP server | ``` `write` lets a process change <path>, which is on the search path, so the process chooses which program this box finds there by name: ...``` (excerpt). Leave the directory out of `PATH`, or keep it outside write grants. Under a `write` grant, `deny_write` keeps it too. List the folder that the message names, such as all of `.venv`. |
| A writable grant that covers the program of a `stdio` MCP server, the place where a missing one would appear, or a symbolic link on the way to it | ``this write grant can change [mcp.<name>] command <command> or its path, at <path>`` (excerpt). Keep `<path>` outside write grants. Under a `write` grant, `deny_write` of the same table keeps it too, when it lists an existing folder that holds `<path>`. List the folder that the message names, such as all of `.venv` or `node_modules`. A `command` that is the full path of a program outside those grants also works. |
| A writable grant that covers a file that the `credential_process` of an AWS profile names, the interpreter in its `#!` line, the place where a missing one would appear, or a symbolic link on the way to one | ``this write grant can change <path>, and the `credential_process` helper of AWS profile "<profile>"`` (excerpt). Keep `<path>` outside write grants. `deny_write` and `deny` don't help here, because the helper runs outside every sandbox. See [credential sources](./egress.md#credential-sources). |
| A writable grant can change an installed Box program, a hard-link name, or an enclosing directory | `this write grant can change trusted Box executable <path> or its path. Keep the Box installation outside every process's write grants` |
| With `[limits]` `processes`, `memory`, or `cpu` set, on Linux: a `write` grant that reaches `/sys/fs/cgroup`, or any grant that reaches `/run/user/<uid>` (for root, also `/run/systemd/private` or `/run/dbus/system_bus_socket`) | ``` it can write the cgroup file system at /sys/fs/cgroup, so the workload could move itself out of the cgroup that `[limits]` caps. Remove the grant, or remove `limits.processes`, `limits.memory`, and `limits.cpu` ```, or ``` it reaches /run/user/1000, where a service manager listens that starts programs outside the box's cgroup, so the workload could move itself out of the cgroup that `[limits]` caps. ... ``` (excerpts). See [process and memory limits](#process-and-memory-limits). |
| A system directory or a credential store the box always refuses | `<path> is refused beneath every grant: <reason>` |
| A path in `[enrichment] root`, or a folder grant other than `metadata` that holds it | ``grant is too broad to be authorized: <path> (the grant would expose `[enrichment] root`, the folder of the enrichment helpers)``. Keep each grant outside `root`. See [`[enrichment.<name>]`](#enrichmentname). |
| A path that a [`[secret-source.<scheme>]`](#what-box-protects) table lists in `reads` or `deny`, a path inside it, or a folder that holds it | ``this grant reaches <path>, which the secret source `<scheme>` keeps from each workload (its `reads` entry "<entry>"). Keep each grant outside the paths that a secret source names in `reads` and `deny` `` |

Create the path first, or name the existing directory above it. A `[tool.<name>] command` that names
a file the workload has not built yet is not refused: Box
[leaves that tool out](#a-tool-whose-program-is-not-installed) for the whole run, so build the file
before `run`. In the example, the CLI install,
`strands-home`, the preload file, and the project all exist before the first `run`, because the
tutorial's earlier steps made them.

On Linux, `filesystem grant object changed while loading config` means a granted path selected a different object during that launch's preparation.
If Box reports `became a link while the path was looked up`, a file or directory in the resolved path became a symbolic link during preparation. In either case, let the filesystem update finish, then retry the launch.

**A `write` grant alone is not runnable.** The agent's sandbox refuses to map code from a writable
grant. When the agent's `command` or one of its interpreters lies inside a writable grant, the
startup disclosure carries a warning:
`strands-box: warning[B0212]: [agent] command <path> lies inside the writable grant <path>, so the
process can replace the program it runs`. An `exec` entry that overlaps a `write` entry gets the same
warning:
`strands-box: warning[B0212]: [agent] <path> is both writable and executable: the write grant <path>
reaches it, so the workload can replace a program it is authorized to run`.

<a id="linux-writable-libraries"></a>

On Linux, an agent also needs an explicit `exec` grant for an automatically discovered writable loader or shared library.
Otherwise, startup fails with `writable dependency <path> needed by <program> has no explicit execution grant`.
A `read` or `read_file` entry does not resolve this error.
Remove write access to the library, or grant execution if the agent should run code it can change.

The same check covers writable symbolic-link paths and hard-link aliases.
Immutable hard-linked libraries retain automatic execution access when Box can verify their ownership, permissions, and mount boundaries.
A read-only file that the workload owns remains writable for this check because its owner can change its permissions.
Ordinary local mounts can retain this exception when their ownership rules agree.
Remapped ownership, nested mounts, unrecognized filesystem types, and inconclusive checks can still require explicit execution permission.
Tools and local MCP servers retain their broader execution permission for their own filesystem grants.
Their filesystem tables reject `exec`; only `[agent.filesystem]` accepts that list.

<a id="dependency-must-be-a-library"></a>

Box grants an automatically discovered dependency only when the file is a shared library.
Linux accepts a 64-bit little-endian ELF shared object, and macOS accepts a 64-bit Mach-O dynamic library.
A position-independent executable such as `/usr/bin/git` is not a shared library.
For any other file, the process is refused with `<program> needs <path>, which is not a shared library` on Linux
or `<program> loads <path>, which is not a shared library` on macOS.
A `read` or `read_file` entry does not resolve this error.
On a library chain that a table can write, `dependencies lack read access` is reported first;
check that each file it names is a library before granting it.
Correct the program's library list or its search path.

## `[tool.<name>]` selection

A tool table applies when a program the agent's shell starts begins with the tool's `command`: the
same program, then the same fixed arguments. Box resolves each configured tool program before the
workload starts and keeps that file identity for the run. The longest matching prefix wins.
Every declared tool is selectable, unless Box leaves it out, and a program under one of the agent's
own `exec` entries needs no table of its own.

### A tool whose program is not installed

When a tool's program is not installed, Box leaves that tool out and the box still starts. The
program is not installed when:

- nothing with a bare name's spelling exists in any directory on the tool's search path, or
- nothing exists at an absolute path.

A search-path entry that is a file, or that Box cannot search, holds nothing.

A symbolic link to a file that doesn't exist counts as nothing. A symbolic link that loops does not
count as nothing, so Box refuses to start.

`run` prints one line for each tool it leaves out, before the workload starts:

```text
strands-box: note[B0207]: [tool.tsx] left out: tsx not found
```

A left-out tool gets no filesystem grants, and Box does not check its lists. It runs nothing for
the agent. Its grammar stays, so a policy that names its actions still loads. A grammar decides
spawns by program name, so it still decides another `[tool]` or stdio `[mcp.<name>]` with the same
program name. The startup line for that table says so:

```text
strands-box: note[B0208]: [tool.system_git]: a spawn of `git` is decided by its tool grammar, and no `shell:spawn` rule applies to it
```

The set of tools is fixed when the run starts. A program installed
during the run, or a file that appears later at the tool's path, does not run with the tool's
grants.

Box still refuses to start when the program exists and fails a check: it is not executable, it is
not a regular file, or a write grant reaches it. A bare name counts as existing when any directory
on the search path holds something with that name. Box also refuses a program that holds `${`,
because a program is never expanded, and a `command` argument that names no value Box can expand in
`${NAME}`. So a typo in a `command` path does not stop the box; check the `left out` lines.

The example box declares no tool, so a program its shell names is a `shell:spawn` decision with no
table behind it, and the example policy permits none. A git tool for the CLI's shell, with git from
`brew install git`, needs `read` on the Homebrew trees git loads from, and `read` and `write` on
the project:

```toml
[tool.git]
command = ["/opt/homebrew/bin/git"]
env     = { PATH = "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM = "1", GIT_CONFIG_GLOBAL = "/dev/null" }

[tool.git.filesystem]
read  = [
  "/opt/homebrew/Cellar", "/opt/homebrew/opt", "/opt/homebrew/etc", "/opt/homebrew/bin",
  "~/box-tutorial/my-project",
]
write = ["~/box-tutorial/my-project"]
```

A `shell:spawn` permit that admits `git` goes with the table, which by itself starts nothing.

A list entry that names a credential store gives the selected tool the operator's long-lived
credential bytes. To give a tool a secret, bind it with an `[egress.<name>] secret.ref`, and keep a
tool's `env` for non-secret literals.

### Configured command integrity

Box checks grants in `[agent]`, every `[tool.<name>]` it does not
[leave out](#a-tool-whose-program-is-not-installed), and every local `[mcp.<name>]` table against
those programs. The program of each [`[secret-source.<scheme>]`](#secret-sourcescheme) table gets
the same checks. The write-grant refusal names that table. The hard-link refusals and the
refusals through Strands Shell and Monty say `configured tool command` for it too. The hard-link
checks also cover each file of an
[AWS `credential_process` helper](./egress.md#credential-sources), with the same text.

The program of each local `[mcp.<name>]` table gets the write-grant, Strands Shell, and Monty checks,
with these differences:

- The write-grant check covers each symbolic link on the way to the program. For a bare name it
  covers each place that Box searches, up to the first program that can run.
- A `write` grant can hold the program and those links when `deny_write` or `deny` of the same table
  names an existing directory that holds them.
- A program that is missing doesn't stop the box. The checks cover the place where it would appear,
  unless a [tool grammar](tool-grammars.md#which-program-files-a-grammar-binds) has its name: the
  server then starts only the grammar's own program. A process that can write there can still swap
  the file between that check and the start.
- Box doesn't search for hard links of the program. It compares the program's file identity at a
  start only when a tool grammar has its name, so you can update another server while the box runs.
  Update it inside its folder. On Linux, `deny_write` doesn't keep a folder that is removed and made
  again during the run, so the agent can write the new one.
- Box checks the first element of `command` only, not what that program loads: a script that a later
  element names, the interpreter in a `#!` line, a module, or a package that `npx` finds.
  [Keep the server's code from the agent](mcp.md#keep-the-servers-code-from-the-agent) with
  `deny_write`, or with a `workspace` of the server's own.

| Condition | Refusal text | Next action |
|---|---|---|
| A command path exists but is not an executable regular file. | `executable is not an executable regular file` | Correct the file's mode or the command's path. |
| A writable grant can overwrite the command or replace its path, including a symbolic-link route or enclosing directory. | `this write grant can change` the command `or its path` | Keep configured tools outside every process's write grants. |
| A writable directory contains another name for an operator-writable configured command. | `this write grant contains a hard link to a configured tool command` | Narrow the writable directory to exclude the command's hard-link names. |
| Box cannot finish scanning a writable directory for configured-command hard links. | `cannot be inspected for configured command hard links` | Restore access to the directory, or narrow the writable grant. |
| The command's file identity changes during the run. A command with more than one hard link also counts as changed when its link count, owner, group, or mode changes. | `changed after this run loaded it` | Update the program between runs. |
| A change through Strands Shell or Monty reaches a configured command or its ancestor. | `is a configured tool command or its ancestor, which this run does not allow to change` | Select a path outside the configured command and its enclosing directories. |
| A directory change through Strands Shell or Monty reaches a hard-link alias for a configured command. | `contains a hard link to a configured tool command, so this mutation is not allowed` | Select a directory that excludes the command's hard-link names. |
| Box cannot finish a directory scan for a change through Strands Shell or Monty. | `cannot finish checking for configured tool command hard links`, followed by the scan failure | Correct the reported access or inspection-limit problem, or select a smaller directory that Box can fully inspect. |

Box accepts a command with more than one hard link when ownership and access checks rule out
writes by the operator through every name. The file belongs to another account, such as `root`,
has no group or other write permission, and no access-control entry lets the operator write it.
Most system programs are like this, such as `/usr/bin/git` on macOS and `/usr/bin/perl` on Ubuntu.

On macOS and Linux, a command with multiple hard links can remain writable by the operator. A startup scan
must find none of its names in the declared writable directories of the agent, tools, or local
MCP servers. The scan includes subdirectories excluded by `deny`. Each tree has a 30-second
inspection budget and a depth limit of 128 directory levels. Box refuses an incomplete scan.
It checks elapsed time between filesystem calls and before accepting a completed scan.
This budget cannot interrupt a blocked filesystem call, and separate trees receive separate
budgets. The command and its paths must still pass the writable-grant checks.

On Linux, Box can skip this scan for a configured program when it counts every hard-link name
in the program's own directory and verifies the mount layout for the directory being checked.
The program and both directories must share one ext4, XFS, or tmpfs mount that exposes
the filesystem's root (`/`). No other mount may share its device or mount point, or sit at or
below the program's directory or the checked path. Box reads the mount table before and after
counting and requires both results to match.

Box repeats this check for each writable directory and each directory changed through Strands
Shell or Monty. Files and missing paths use the existing identity checks without this optional
mount inspection. Each optional inspection has a separate 30-second budget, checked between
filesystem calls; it cannot interrupt a blocked call. Directory targets use the recursive scan
and its limits on macOS. Linux also uses that scan if any condition is unmet, an inspection
error occurs, or the budget expires.

During the run, Strands Shell and Monty refuse changes to these programs and their enclosing paths,
even when policy permits the operation. For operator-writable programs with multiple hard links,
directory changes require a complete scan that finds none of their names, unless the Linux
checks allow Box to skip it. The same inspection limits apply. Reads still require the
applicable policy permission.
Build output covered by the agent's own grants remains writable when no tool table names it.
On Linux, native programs can create hard links within one writable mount.
Links across separate writable grants fail, even when their directories share a filesystem.

To update a configured tool, end the current run. Update the program from the surrounding OS.
Start a new run to resolve and validate the updated program.

[Tool grammars](#toolnamegrammar) do not require a single hard link. They bind the executable file
and the called name; other names follow the [`shell:spawn`](shell.md#shellspawn) rules.

### Installation integrity

Before the workload starts, Box checks its installed executable, containment launcher, and socket-alias image against every process's writable grants.
The socket-alias image routes shell and Python commands to Box's policy checks.
The check covers `[agent]`, every `[tool.<name>]`, and every local `[mcp.<name>]` table.

For the macOS package layout, Box protects an executable regular file named `box` beside `Box.app` as the package launcher.
A standalone application bundle does not require that wrapper. A nearby directory, symbolic link, or non-executable file named `box` does not prevent startup.
Operator-created launch scripts and additional symbolic-link names are outside this installation inventory.
Keep those launch paths and their containing directories outside workload write grants.

Box accepts hard links only when it finds every name in the installation directory or its immediate
`deps` directory. This includes Cargo's build layout. Before each contained launch, Box checks the
original file identities and hard-link counts.
Linux also checks the files through existing mounts. If permission checks hide a possible alias, Box protects that path without inspecting its identity.
A Linux namespace mount keeps a reference to an isolated operating-system resource, such as a network environment.
During installation validation, Box accepts valid namespace mount records, including those created by Docker, when their device numbers differ from every protected Box executable.
Invalid namespace records and other mount-table roots that are not filesystem paths still fail installation validation.
Unrelated grants remain usable. On macOS, Box checks verified Data-volume spellings.
A writable grant must exclude these aliases and their enclosing directories.

| Condition | Refusal text | Next action |
|---|---|---|
| Box cannot account for every hard-link name. | `has hard links outside the installation inventory. Install an independent copy` | Install independent copies of the Box programs. |
| Linux cannot read or finish a stable inventory of mounted aliases. | `cannot inventory mounted executable aliases: <reason>` | Restore access to the process mount table, resolve other inspection errors, then retry after mount changes finish. |
| A recorded file name points to another file, or the hard-link count changes during the run. | `changed after this run loaded it. Stop Box before updating its installation` | End the run before installation updates. |

Strands Shell and Monty also refuse changes to these files and their enclosing paths, even when
policy permits the operation. Reads still require the applicable policy permission.

End every active run before installation updates. Update the installation from the surrounding OS.
Start a new run to validate the updated files.

## `[tool.<name>.grammar]`

This table holds the tool grammar for the program its `[tool]` runs, and it loads only when
`[experimental-features] tool-grammars = true`. The feature is experimental. A spawn of the
program is decided as a grammar action in place of `shell:spawn`, as
[`shell:spawn`](shell.md#shellspawn) states. [Tool grammars](tool-grammars.md) shows how to write
one and the rules that use it. `run` prints one line for each `[tool]` and stdio `[mcp.<name>]`
whose program a grammar decides, so you can move its `shell:spawn` rules. A `shell:spawn` rule
still decides each other name of that program file, such as `make` through macOS `/usr/bin/git`,
except in the cases that [`shell:spawn`](shell.md#shellspawn) refuses:

```text
strands-box: note[B0208]: [tool.git]: a spawn of `git` is decided by its tool grammar, and no `shell:spawn` rule applies to it
```

A copy of that program at another path is a different file, and `shell:spawn` still decides it.
Keep `shell:spawn` permits narrow, or a copy gets past a forbid on the grammar's actions.

Each of these is refused at startup, before any box state exists:

- A grammar while `tool-grammars` is off: ``invalid `[tool.git]` table: `grammar` is
  experimental: set `tool-grammars = true` in `[experimental-features]` to load it``.
- A grammar on `[agent]`: ``invalid `[agent]` table: `grammar` is refused on `[agent]`: ...``. A
  grammar on `[mcp.<name>]` is an unknown field there.
- Two grammars with one `program`: ``tool grammar refused: `tool.brew_git.grammar` and
  `tool.git.grammar` both have `program = "git"`; keep one grammar for each program``.
- Two grammars with one `name`: ``tool grammar refused: `tool.git.grammar` and `tool.hub.grammar`
  both have `name = "git"`; give each grammar its own name``.
- A grammar that breaks a rule of the grammar format. Each refusal names the key, as a path in
  `box.toml`: ``tool grammar refused: `tool.git.grammar.shell.push.usage` has a `[` with no `]` ``.
- A policy that names a `Tool::` action that no grammar declares: ``policy file ... will not load:
  policy references unknown action: ... unrecognized action `Tool::git::Action::"push"` ...``.
- An `[mcp.Tool]` table while `tool-grammars` is on, because `Tool` is the namespace of every
  grammar action: ``invalid MCP server "Tool": `Tool` is the namespace of every tool grammar action
  while `tool-grammars` is on; give the server another name``.

A grammar binds under its `program`, the name the agent types, so `program` may differ from the
last part of `command[0]`. Box CLI writes `npm` as the file its link leads to, such as
`.../npm/bin/npm-cli.js`, and `program = "npm"` still binds under `npm`. When the last part of
`command[0]` is the `program`, Box accepts the grammar. Otherwise, after it opens each tool's
program file and before the workload starts, Box finds `program` on the `PATH` that `run` was
started with, which is the `PATH` the Shell searches. It refuses the grammar unless that file is the
one `command[0]` names, such as `[tool.gh] command = ["gh"]` with `program = "git"`:
``invalid `[tool.gh]` table: `tool.gh.grammar.program` is "git", and `PATH` finds /usr/bin/git, but
`command` runs /usr/bin/gh; ...``. When `PATH` finds nothing by that name, the message says
`PATH` finds no program by that name.

An older build refuses a box that uses a grammar, so before you go back to one, turn
`tool-grammars` off, remove every `grammar` table, and start the box once with this build.

## `[egress.<name>]`

Each table binds one secret to a set of destinations, and its name is the operator's own label.
The example's `[egress.model]` binds `AWS_BEARER_TOKEN_BEDROCK` to the Bedrock endpoint, and `run`
reads the key from its own environment. The agent, every tool or MCP server in the box, and the
Shell get a placeholder in that variable, and the gateway swaps the key in on each request to the
destination.
A binding attaches a credential to a request the policy already permitted, and grants no network
reach of its own: the example policy's `net:connect` and `http:request` rules are what let the
requests out. The current reference for this table is
[`egress.md`](./egress.md).

| Key | Type | Meaning |
|---|---|---|
| `destinations` | string array | A host, `host:port`, a path prefix or `/*` suffix, or a `*.` wildcard. A pattern that matches every host is refused, and two entries may not overlap. A wildcard on a secret that signs AWS requests warns, and signs for no API Gateway or EC2 host it doesn't name: see [Destinations](egress.md#destinations). |
| `protocol` | string | `http`, the default and the only accepted value. |
| `secret.ref` | string | `env://NAME` for a variable on the operator's side, `aws://PROFILE` to SigV4-sign as a named profile (resolved through the AWS SDK), a bare `aws://` to sign with the AWS SDK default credential provider chain (the host's ambient identity), `credsd://NAME` for a credential that the credsd daemon serves, or a reference in a scheme that a [`[secret-source.<scheme>]`](#secret-sourcescheme) table declares, such as `op://Personal/GitHub/token`. Required. A literal value, or any other scheme, is refused. |
| `secret.type` | string | For a `credsd://` reference only: `aws`, which signs each request with SigV4, or `token`, which attaches the credential's access token at the placement below, behind a placeholder. Without the key the route signs as `aws`, and the box warns when it starts. Refused with any other scheme. See [Credential sources](egress.md#credential-sources). |
| `secret.env` | string or string array | The variable that holds the placeholder in the workload, or a list of variables that each hold the same placeholder. Required with a reference in a declared scheme. Optional with `env://NAME`, where one name must equal `NAME` and a list must include it, and with a credsd token. Refused with `aws://` and a credsd AWS route. |
| `secret.required` | boolean | `true` refuses a request to the destinations that carries no placeholder; `false` sends it on without this credential. A request with another value where the placeholder goes is refused either way. Valid only for a credential with a placeholder, and not beside `inject = "always"`. |
| `credential.<id>` | table | One credential of a route that attaches several, under an id of letters, digits, `_`, and `-`. Each takes the `secret.*` keys above. An entry uses `secret` or a `credential` table, never both. See [several credentials on one route](egress.md#several-credentials-on-one-route). |
| `secret.placement` | string | `header` (default), `basic_auth`, or `query_param`. |
| `secret.header` | string | The header the secret lands in. Defaults to `Authorization`. |
| `secret.prefix` | string | Text before the secret in the header value. Defaults to `Bearer ` on `Authorization`, and empty elsewhere. |
| `secret.param` | string | The query-parameter name. Required by, and only valid for, `placement = "query_param"`. |
| `secret.inject` | string | `phantom` (default) or `always`. `phantom` attaches the real secret only to a request that presents the box's placeholder, and rejects any other. `always` attaches the real secret to every request to the destinations, with or without a placeholder, and the decision record carries an advisory note. Valid only for an `env://` route, a route in a declared scheme, or a credsd token. |
| `secret.phantom_prefix` | string | The literal prefix of the minted placeholder, before its random suffix. Defaults to `strands_box_`. Set it, such as `sk-ant-`, so a harness that checks its key format accepts the placeholder. At most 64 characters from `A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`. Valid only for an `env://` route, a route in a declared scheme, or a credsd token. |

The example takes every default: the key lands in the `Authorization` header with a `Bearer `
prefix, and only a request that carries the placeholder gets it.

A destination host, and a backend `url` host, must be a spelling that a connection can match. The
loader removes a trailing dot, so `api.example.com.` loads as `api.example.com`. It refuses a host
with an empty label, a character other than an ASCII letter, a digit, `.`, `-`, or `_`, a label over
63 bytes, or a name over 253 bytes. It also refuses a name that ends in a number, such as `10.5` or
`0x7f.1`, because a resolver reads it as an IPv4 address; write the address as four decimal
numbers, such as `10.0.0.5`. The message names the host as written: `` destination host "10.5" is
not the spelling the gateway matches a connection against: <reason> ``. A backend `url` host may not
be a host that another entry re-routes, or a remote MCP server's host. See
[destinations](egress.md#destinations).

An entry needs a `secret` or a backend. One with neither is refused: `an entry with no secret
declares only a destination, which policy already decides; give it a secret, add a backend, or set
protocol = "mcp" for a remote MCP server`. `protocol` on this table takes `http` alone; declare a
remote MCP server as `[mcp.<name>]` with `type = "http"`, which the next section describes.

An `aws://` route signs inside the box, so it takes no `header`, `prefix`, `placement`, `param`,
`inject`, or `phantom_prefix`. Setting one is refused when the configuration loads. A bare `aws://`
(no profile) signs with the host's ambient identity;
[Credential sources](egress.md#credential-sources) describes the default chain, the profiles it does
not resolve (AWS SSO), the warning and when it prints, and the writable-`~/.aws` rule.

An entry re-routes to a backend with one `[[egress.<name>.backends]]` table, holding a `url`
(`scheme://host[:port][/prefix]`, `https` or `http`) and an optional `auth`, which is the backend's own
credential: an `env://` token, a token in a declared scheme, or an `aws://` profile SigV4-signed
over the backend host (with an
explicit `auth.aws.service` and `auth.aws.region`, since a gateway host carries no derivable scope).
An `auth` takes no `env` key, because the workload holds no placeholder for it.
The backend `url`'s path prefix joins in front of the agent's request path. An entry may keep its own
`env://` `secret` beside a backend, phantom-only: the box provisions the placeholder and strips it,
never injecting the real destination credential, so the named variable need not be set. The loader
refuses more than one backend, a destination that is not one exact host, a host with a backend that
another entry also names (on any port), a `url` with a query,
fragment, or a non-`http(s)` scheme, a `credsd://` `auth`, an `aws://` `auth` without a valid
`auth.aws.service`/`auth.aws.region` (each non-empty and only lowercase `[a-z0-9-]`, or those keys on
a non-`aws://` auth), a signed (`aws://` or `credsd://`) destination `secret`, a credsd token
destination `secret`, a destination `secret` in a declared scheme, a destination `secret`
beside an `http` backend, a destination `secret.inject` beside a backend (the re-routed secret is
phantom-only, so `inject` has no effect), and an `auth` on an `http` backend.
[The egress table](egress.md#backends) describes the backend, and
[egress design](../design/egress.md) describes how the box dials it.

The credentials of one route attach at different headers or query parameters, at most one of them
signs, and none attaches at a header that the signature writes. Each variable holds the placeholder
of one credential, and a route with a backend takes no `credential` table, `secret.env` list, or
`required`. A `box.toml` that holds a `credential` table, a `secret.env` list, or `required` stores
its record at a version that an older Box refuses; without them the record is the one an older Box
reads.

One placeholder variable holds one secret. Two entries that place a placeholder in one variable
must name the same reference, and an `env://NAME` entry counts under `NAME`. Otherwise the load is
refused, and the message names both tables: `` `[egress.b]` and `[egress.a]` both hold a
placeholder in the variable TOKEN, and they name different secrets; one placeholder variable holds
one secret, so give one of them another variable``. An `aws://` route fills `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` with its own placeholders, so beside one, no other route can hold a
placeholder in either variable. The own `secret` of an entry with a backend is not such a route,
because Box strips that placeholder.

## `[secret-source.<scheme>]`

Each table declares one host program that reads a secret, and the table's name is the scheme of
the references that the program serves. Box runs the program itself, outside every sandbox, with
your rights. A route, a remote MCP server, a backend `auth`, or a telemetry target then names a
secret in that scheme, and the workload gets a placeholder.

```toml
[secret-source.op]
protocol        = "box.secret-source.v1"
command         = ["/opt/homebrew/bin/op", "read", "op://{ref}"]
pass-env        = ["OP_ACCOUNT", "TMPDIR"]
pass-secret-env = ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*"]
reads           = ["~/.config/op"]

[egress.github]
destinations = ["api.github.com"]
secret.ref   = "op://Personal/GitHub/token"
secret.env   = "GH_TOKEN"
```

| Key | Type | Meaning |
|---|---|---|
| `protocol` | string | The version of the contract between Box and the program. Required, and `box.secret-source.v1` is the only value. |
| `command` | string array | The program, then its arguments. Required. The program is an absolute path. One argument or more holds `{ref}`, which stands for the text after `<scheme>://` in a reference, without `#FIELD`. |
| `output` | string | How Box reads the program's stdout: `text` (default) or `json`, where stdout is one JSON string. |
| `pass-env` | string array | Plain settings from your environment that the program receives when they are set, such as `AWS_REGION`. An entry that ends with `*` names each variable with that prefix. |
| `pass-secret-env` | string array | Credentials from your environment that the program receives when they are set, such as `OP_SERVICE_ACCOUNT_TOKEN`. An entry that ends with `*` names each variable with that prefix. No `env://` or `secret://` reference can read one of these variables. |
| `reads` | string array | The paths that the program reads, such as its configuration directory. Each is absolute, is `~`, or begins with `~/`. No grant can reach them, and each sandbox denies them. On Linux, a sandbox denies a path only when it exists as the box starts, and Box names each other entry on stderr. See [what Box protects](#what-box-protects). |
| `deny` | string array | Other paths to the vault, such as the directory of an authentication socket. Each is absolute, is `~`, or begins with `~/`. No grant can reach them, and each sandbox denies them. On Linux, a sandbox denies a path only when it exists as the box starts, and Box names each other entry on stderr. |

The scheme is a lowercase letter, then lowercase letters, digits, `+`, `.`, or `-`. A table can
declare `op`, and no table can declare a scheme that Box reserves: `env`, `file`, `aws`, `credsd`,
`secret`, `cmd`, `oauth2`, `aws-signed`, and `strip-phantom`.

A reference in a declared scheme can end with `#FIELD`, such as
`aws-secretsmanager://box/telemetry#OTLP_KEY`, to name one field of a secret that is a JSON object.

Each of these is refused when the configuration loads:

- A table beside `secret-sources = false` in [`[experimental-features]`](#experimental-features):
  ``invalid `[secret-source.op]` table: `secret-sources = false` in `[experimental-features]` does
  not stop a secret source: remove this table to stop the source, or remove the key``.
- A reserved scheme, an absent `protocol`, another `protocol`, an empty `command`, a program that
  is not an absolute path, a `command` with no `{ref}` in its arguments, an `output` other than
  `text` or `json`, and an unknown key.
- A `pass-env` or `pass-secret-env` entry that is empty, is `*`, is `PATH` or `HOME`, holds `=`, or
  holds a `*` before its end. The program always gets your `HOME` and a fixed `PATH`.
- A `reads` or `deny` entry that is not absolute, is not `~`, and does not begin with `~/`.
- A `reads` or `deny` entry that holds `..`, a control character, a second `/` after `~`, or one
  of the characters `*`, `?`, `[`, `]`, `{`, and `}`: ``invalid `[secret-source.op]` table:
  `reads` entry "~/.config/op*" is not a path that Box can protect; Box reads no pattern, so
  write each path without `*`, `?`, `[`, `]`, `{`, or `}` ``. Each entry names one path. This
  check doesn't need the path to exist.
- A reference in a scheme that no table declares: ``secret scheme "op" has no `[secret-source.op]`
  table``.
- A reference in a scheme that a table can declare, with nothing after `://`, such as `op://`. A
  route, a remote MCP server, and a backend `auth` get ``credential locator "op://" is invalid``,
  and a telemetry target gets ``names no scheme this box reads``. Name the secret after `://`.
- A route or a remote MCP server in a declared scheme with no `secret.env`.
- An `env://NAME` or `secret://NAME` reference whose `NAME` a `pass-secret-env` entry names, on a
  route, a remote MCP server, a backend `auth`, or a telemetry target: ``the variable
  OP_SERVICE_ACCOUNT_TOKEN is a credential of the secret source `op` (its `pass-secret-env` names
  it), so no env:// or secret:// reference can read it``.
  A bare `aws://` route is not such a reference. It signs with the AWS identity of your
  environment, even when a `pass-secret-env` list names the AWS keys. So a request that policy
  permits to that route's destinations is signed as the identity that reads the vault.

A box that declares a source stores its record at version 39, and so does a box with a
`secret.env` key. A build that knows no secret source refuses that record. The record that this
build stores also holds `secret-sources = true`, whatever `box.toml` holds, so an earlier build
that required that key can read the record. That build still requires the key in `box.toml`.

### How a run reads the secrets

When the box starts, it checks the program file of each table and prints one line for each on
stderr:

```text
strands-box: note[B0203]: [secret-source.op]: reads each op:// secret with /opt/homebrew/bin/op, which runs outside every sandbox
```

Box then runs the program once for each secret that the configuration names, before the workload
starts. Two references that differ only in `#FIELD` name one secret, so they share one run. Box
reads the secrets of telemetry targets first and opens its records. Then it reads the others. It
keeps each secret in memory for the run and writes none to disk. It reads no secret again during
the run, so a secret that changes in the vault takes effect at the next start.

The program gets no stdin. Its environment is your `HOME`, the `PATH` `/usr/bin:/bin`,
`PYTHONNOUSERSITE=1`, and each variable that `pass-env` and `pass-secret-env` name. It must exit with
status 0 within 30 seconds and print at most 1 MiB. Box removes one trailing newline from what it
prints.

With `PYTHONNOUSERSITE=1`, a program in Python doesn't load the packages that `pip install --user` put
under your home, because a workload can have a write grant there. If the program needs such a package, it
stops with `ModuleNotFoundError`. Install the program in a virtual environment outside every write
grant, and name the script in that environment. A script whose `#!` line starts Python with `-E` ignores
the variable and still loads those packages.

A program that keeps a file under your temporary folder needs `TMPDIR` in `pass-env`, because it
gets no other variable. The example passes it for `op`, which keeps the session of
`eval "$(op signin)"` in `$TMPDIR/com.agilebits.op.<uid>`. Without `TMPDIR`, `op` says that no
session is active. That folder is not in the `reads` of the example, so a workload with a grant on
your temporary folder can reach it. To close that, add the full path of the folder to `deny`.

`policy generate-schema` reads the secret of a remote MCP server in the same way. It checks the
program files and prints the lines when a server names a secret in a declared scheme. When the file
declares a stdio MCP server, it checks them too, with no line. It does both before it starts a stdio
MCP server.

Each of these stops the box before the workload starts:

- The program file is missing or is not an executable file: ``invalid `[secret-source.op]` table:
  its program cannot run: executable is not an executable regular file: /opt/homebrew/bin/op``.
- The program returns no secret: it exits with another status, runs too long, or prints a value
  that Box can't use. Box prints two lines. The first holds the reason and the last words of the
  program on its stderr. The second names the entry that holds the reference:

  ```text
  strands-box: error[B0113]: [egress.github] secret.ref: credential error: the secret source "op" ("/opt/homebrew/bin/op") for op://[REDACTED] exited unsuccessfully (exit status: 1): [ERROR] "GitHub" isn't an item in the "Personal" vault
  strands-box: error[B0104]: `[egress.github] secret.ref` names a secret that the secret source `op` (/opt/homebrew/bin/op) did not return, so the box does not start
  ```

  Sign in to the vault or correct the reference, then start the box again.
- A write grant covers the program, a symbolic link on the way to it, or a folder that holds
  one of them: ``this write grant can change
  [secret-source.op] command /opt/homebrew/Caskroom/1password-cli/2.42.0/op or its path. Keep the
  program of each secret source outside every process's write grants``. Narrow the grant.
- A write grant covers a file that a later element of `command` names, the interpreter in a `#!` line of
  the program or of such a file, or a symbolic link on the way to one: ``this write grant can change
  /Users/me/tools/vault.sh, and the `command` of [secret-source.op] uses it outside every sandbox``. Move the file or narrow the grant. `deny_write` and `deny` don't help here.
- A `reads` or `deny` entry passes through symbolic links that don't end, or through a folder
  that Box can't search: ``invalid
  `[secret-source.op]` table: `deny` entry "~/.op/socket" cannot be inspected: the path passes
  through too many symbolic links``.
- A write grant covers the folder that holds a symbolic link on the way to a `reads` or `deny`
  path, such as `~/dotfiles` when `~/.aws` names `~/dotfiles/aws`: ``this write grant can change
  /Users/me/dotfiles/aws, a symbolic link on the way to /Users/me/keys/aws, which the secret
  source `aws-secretsmanager` keeps from each workload (its `reads` entry "~/.aws"). Keep each
  write grant outside the folders that hold a link on the way to a path that a secret source
  names in `reads` and `deny` ``. Narrow the grant.
- A grant reaches a `reads` or `deny` path: ``this grant reaches /Users/me/.aws, which the secret
  source `aws-secretsmanager` keeps from each workload (its `reads` entry "~/.aws"). Keep each
  grant outside the paths that a secret source names in `reads` and `deny` ``. Remove the grant.
- On Linux, a `reads` or `deny` entry names a socket or another path that is not a folder or a regular file: ``invalid `[secret-source.op]` table: `deny` entry "~/.op/agent.sock" names /home/me/.op/agent.sock, which is not a folder or a regular file. On Linux, Box protects only a folder or a regular file: name the folder that holds it, or remove the entry``. Name the folder that holds the socket. Don't make a folder at the path of a socket, because the vault's app can't make its socket there.
- A reference that the program can't take: the text after `<scheme>://` starts with `-`, names
  no secret, or ends with an empty `#FIELD`. Box starts no program for it.
- A secret that is a JSON object, on a reference with no `#FIELD`. Name one field.
- The program path names another file than the one Box checked when the run started: ``did not
  start: its program file changed after the box checked it``. Start the box again.

### What Box protects

A workload must not go around Box to the vault. So Box protects the files and the paths that the
table names, in `[agent]`, each `[tool.<name>]` table that the run does not
[leave out](#a-tool-whose-program-is-not-installed), and each local `[mcp.<name>]` table. It
checks each one before it starts a program for the first time, in `box run` and in
`policy generate-schema`, so a box that fails a check never runs the program.
When a remote MCP server names a secret in a declared scheme, `policy generate-schema` leaves no tool
out, so it checks each `[tool.<name>]` table.

**The program file.** Box keeps the program file away from the workload as it does for a
[configured tool program](#configured-command-integrity). The program file is element 0 of
`command`. A write grant can't cover that path, the file that it resolves to, a symbolic link on
the way, or a folder that holds one of them. The Shell and Monty can't change them.

**The arguments.** Box keeps each file that a later element of `command` names from the workload too, such as the script in `command = ["/bin/sh", "/Users/me/tools/vault.sh", "{ref}"]`. It counts each path in an element, also after an `=` or an option, below `~/` or `$HOME/`, and inside a longer text, such as the script in `sh -c 'exec /Users/me/tools/vault.sh "$1"'`, whether the file exists or not. For a folder, it counts each file inside too. Box starts the program with no shell, so write a full path where the program doesn't read `~/` itself. Each path in the `#!` line of the program or of such a file counts, such as the interpreter, and so does each link on the way. `deny_write` and `deny` don't lift the refusal, because the program runs outside every sandbox. Box doesn't know about another hard link of a script, or a file that the program loads or starts by itself, such as a library, a module, a settings file, or the Python that a script from pip names in its second line. It also doesn't know a path that holds `{ref}`, a wildcard, or a variable, except for `$HOME` and `${HOME}`, a path that starts with `~user`, a quoted path with a space inside `"$(...)"` or after a comment that holds an apostrophe, or a relative path in a longer text, as after `cd ~` or `env -C`. On Linux, it doesn't know a path with a space in a `#!` line. Keep each of those outside every write grant yourself, or list it in `reads`.

**The `reads` and `deny` paths.** No grant can reach one of these paths. Box refuses a
filesystem entry in any list except `deny` and `deny_write` that names the path, a path inside
it, or a folder that holds it. That includes a credential store that a grant can otherwise name
exactly: with `reads = ["~/.aws"]`, a tool can't take `read = ["~/.aws"]`. A `deny_write` entry
at such a path grants nothing, and Box refuses the `write` entry that it needs around it. Each
sandbox also denies these
paths, as it denies an entry of its own `deny` list. An entry that is a symbolic link protects the link and the path that it names. On macOS, a path that is absent when the box starts stays closed if it appears later. That includes a path behind a link, such as a socket that an app makes when it starts. On Linux, a sandbox gets an empty, read-only folder or an empty file in place of each path that exists when the box starts. Box skips an entry whose path doesn't exist then, or whose symbolic link names a target that doesn't exist: the box starts, and no sandbox denies that path in this run. No grant can reach it, as on macOS. Box prints one line for the entry after the line of its source:

```text
strands-box: note[B0203]: [secret-source.op]: `reads` entry "~/.op" names /home/me/.op, which does not exist when the box starts, so no sandbox denies it in this run
```

So one table can name each place that a vault can have, and a box starts on a machine that has only some of them. `policy generate-schema` prints the same line when a remote MCP server names a secret in that scheme. Read these lines when you write a table: on Linux a path with a typing error doesn't stop the box, and the line is how you see it.
No write grant can reach the folder that holds a symbolic link on the way to the path, because a
change to the link writes that folder. This protection is for the sandboxes. Strands Shell and
Monty run outside every sandbox, and the first limit below is about them.

**The `pass-secret-env` variables.** Box gives your value of each of these variables to the program, and to no workload. The environment of a workload holds what the `env` of its table states and what Box adds. But for `HOME` and `PATH`, nothing comes from your shell. No `env://` or `secret://` reference can read one of these variables, so no route and no telemetry target can send the credential out. An entry that ends with `*` covers each of your variables with that prefix. A `pass-env` variable has no such rule.

These limits remain:

- Strands Shell and Monty don't protect a `reads` or `deny` path, or a symbolic link on the way to one. Policy alone decides a read or a change there. A rule that permits `fs:read` on such a path lets the workload read the vault's files through the Shell or Python. A rule that permits `fs:write`, `fs:delete`, or `fs:move` there lets it change them, and a changed settings file can change what the program of the source runs. So give each `fs:*` permit a path condition that holds no path of the vault, and add a `forbid` for those paths:

  ```cedar
  @id("vault_files")
  forbid (
    principal,
    action in [
      Box::Action::"fs:read", Box::Action::"fs:write",
      Box::Action::"fs:delete", Box::Action::"fs:move"
    ],
    resource
  )
  when { context.input.path == "~/.config/op" || context.input.path like "~/.config/op/*" };
  ```

  The rule names the path and each path inside it. It compares each letter exactly, so it doesn't match another case of a name. The path conditions of your `fs:*` permits protect the vault, and this rule is a second check. From Strands Shell, [policy reads a path](policy/actions.md#filesystem) with each symbolic link resolved. So when the path is a symbolic link or passes through one, write the rule for the path that it resolves to, and for each link on the way. The rule doesn't match a move or a deletion of a folder above the path or above a link on the way, so don't permit those on your home, on `~/.config`, or on a folder that holds such a link. No check beneath policy refuses these paths in the Shell or Monty. The [limits page](../design/limitations.md#a-secret-source-runs-outside-every-sandbox) says more.
- Box doesn't compare the `env` or the `command` of a table with your values of the `pass-secret-env` variables. A workload holds one of those values only when you write the value in a table of `box.toml` or type it after `box run`. Don't do either. A workload can use the same name for a value of its own, such as the placeholder of a signed `aws://` route in `AWS_ACCESS_KEY_ID`.
- Each check covers one box. Keep each program and each `reads` path outside every folder that
  any other box can write.
- On Linux, no sandbox denies a `reads` or `deny` path that is made after the box starts, until the next start. No grant reaches such a path, so a sandbox can see it only inside a system folder that Box adds to each sandbox itself. One exception: Box makes the sandboxes after it reads the secrets. So each sandbox denies a path that appears during that read, such as a folder that the program of the source makes on its first run, though the line says that no sandbox denies it. A path that goes away during that read gets no line, and no sandbox denies it. Start the vault's app before the box, or name a folder that exists.
- On Linux, keep each `reads` and `deny` path in place while the box runs. If one goes away, a tool or a stdio MCP server whose program is a script doesn't start until the path is back: ``interpreter /bin/bash cannot resolve denied path /home/me/.config/op``. Box adds a few system folders to each sandbox itself, and the startup lines list them under `runtime minimum, added by Core`. If a protected path inside one of those folders goes away and comes back, a sandbox that already runs can read the new path. The agent can also read a protected file through `/etc/localtime` when that name is a link to the file. A tool can read one the same way through a linked file that [Box adds for TLS](./egress.md), and only that one file.

## `[mcp.<name>]`

Each table declares one MCP server. `type` selects the transport. A `stdio` server is a local
program that the box starts in its own separate sandbox. It starts only when a `shell:spawn` permit
covers its `command`; [MCP policy](./mcp-policy.md) lists the fields that decision
carries. When no permit covers it, the open fails with `MCP server "<name>" may not start:
<decision>` and the server does not run. An `http` server is a remote
server the workload reaches through the egress gateway. Each request is an `mcp:call` decision, and a rule
reads the table's name as `context.input.server`. The current reference for this table is
[`mcp.md`](./mcp.md). The box adds the runtime minimum to the server's process; see
[the runtime minimum](../design/containment.md#the-runtime-minimum).

The example box declares no MCP server. To give the Strands CLI one, declare it here, and add it
under `mcpServers` in the file the CLI reads through its `--mcp-config` option. Use the executable's
filename and the same arguments, in the same order. The box places an alias with that filename on
the agent's `PATH`, so when the CLI starts `mcp-server-fetch`, the box runs this table's `command`
in a separate sandbox:

```toml
[mcp.fetch]
type    = "stdio"
command = ["mcp-server-fetch"]

[mcp.fetch.filesystem]
read = ["~/.local/share/uv/tools/mcp-server-fetch", "~/.local/share/uv/python"]
```

| Key | Type | Meaning |
|---|---|---|
| `type` | string | `stdio` or `http`. |
| `command` | string array | For `stdio`: a bare program name or absolute executable path, followed by its arguments. The executable's filename names the alias in the box's `bin/`. The harness runs that alias with the arguments. Two tables can share an alias when their arguments distinguish them. See [executable paths](mcp.md#select-an-executable-by-path). |
| `workspace` | string | For `stdio`: the server's initial working directory. It grants nothing. |
| `env` | table | For `stdio`: the literal environment the server receives. `HOME` and `PATH` default to the operator's own, as for `[agent]`. |
| `filesystem` | table | For `stdio`: the six lists the server's own syscalls reach, the same six a `[tool.<name>.filesystem]` takes; a `metadata` or `exec` list is refused by name. An absent table grants nothing, so the server's sandbox has the runtime minimum and the reach that [a local MCP server's sandbox](../design/containment.md#local-mcp-servers) states. |
| `argument_wildcards` | bool | For `stdio`: `false` by default. `true` lets this server's whole-argument `*` entries match and forward caller-supplied values. See [argument wildcards](mcp.md#argument-wildcards). |
| `network.contain_egress` | bool | For `stdio`: `true` by default. `false` gives this one server direct network access, with no gateway, no policy decision per request, and no credential injection. On Linux, the server then also reads the host's resolver files; see [network](mcp.md#network). |
| `native-filesystem-policy` | boolean | For `stdio`: override the global experimental filesystem policy setting. Remote `http` entries refuse this field. See [workload selection](native-filesystem-policy.md#select-workloads). |
| `file-watching` | boolean | For `stdio`: `false` by default. Permit macOS FSEvents with the [limitations](#file-watching). Linux ignores this setting. Remote `http` entries refuse this field. |
| `mach` | table | For `stdio`: empty by default. The macOS Mach services the server may register and look up. See [Mach services](#mach-services). Linux ignores this setting. Remote `http` entries refuse this field. |
| `destinations` | string array | For `http`: the hosts the server answers on. |
| `secret.ref` | string | For `http`: the credential the gateway attaches on the way out. |
| `secret.type` | string | For `http`, with a `credsd://` reference: `aws` or `token`, as on [`[egress.<name>]`](#egressname). |
| `secret.env` | string or string array | For `http`: the variable, or the list of variables, that holds the placeholder in the workload. Required with a reference in a [declared scheme](#secret-sourcescheme). |
| `secret.required` | boolean | For `http`: as on [`[egress.<name>]`](#egressname). |
| `credential.<id>` | table | For `http`: one credential of a server that takes several, as on [`[egress.<name>]`](#egressname). |
| `backends` | table array | For `http`: a backend to re-route the server's requests to, at most one. The same shape and rules as an `[egress.<name>]` backend; a `stdio` table refuses it. See [Backends](mcp.md#backends). |

Without native filesystem mediation, no `fs:*` decision covers a `stdio` server's direct file operations.
The experiment checks selected operations while retaining the server's filesystem grants.
The startup report lists the agent's
and each tool's grants, and a `stdio` server's grants are in its table alone, so read the table
before you let the server start. See [the security page](./security.md) for what `box.toml` grants
directly.

## `[telemetry.<label>]`

Each table declares one export target. The label is your own, and a refusal names it. The example
box declares none, so its decisions go to the default record file under `box_dir`, which getting
started reads with `jq`.

| Key | Type | Meaning |
|---|---|---|
| `kind` | string | `file`, `otlp`, or a vendor: `langfuse`, `langsmith`, `cloudwatch_logs`, or `cloudwatch_traces`. Required. |
| `destination` | string | For `file`, an absolute or `~/`-relative path. Inside this box's `box_dir` it must lie under `private/`; outside the box any path is accepted. For `otlp`, the collector endpoint. For `langfuse` and `langsmith`, the base address, which defaults to the vendor's cloud. A CloudWatch kind takes `region` instead, and refuses `destination`. |
| `include` | string array | Which records reach this target: `deny`, `permit`, `trace`, `logs`, `metrics`, or `mcp_tool_calls`. `trace` names the agent's own spans and the box's control-plane records. `logs` includes unmatched MCP routing diagnostics. `mcp_tool_calls` names each MCP tool call's arguments and output in clear text, and how it ended. **Absent means every signal except `mcp_tool_calls`**, which a target receives only when it names it. An empty list is refused, and so is a repeated word. |
| `accepts` | string array | For `otlp`: which OTLP payloads the endpoint takes, from `traces`, `logs`, and `metrics`. Absent means all three. The box sends no batch of a payload the list leaves out. |
| `headers` | table | For `otlp`: fixed headers sent on every request. A header that carries a credential or a signature is refused here. |
| `secret.ref` | string | `env://NAME`, `secret://NAME`, `aws://PROFILE`, `credsd://NAME`, or a reference in a [declared scheme](#secret-sourcescheme). `aws://` and `credsd://` sign each request with SigV4. A literal value is refused. The box attaches this secret itself, so the target takes no `secret.env`. |
| `secret.placement` | string | For `otlp`: `header` (default) or `basic_auth`. `basic_auth` sends a `user:password` secret as `Authorization: Basic`. |
| `secret.header` | string | For `otlp`: the header the secret lands in. Defaults to `Authorization`. |
| `secret.prefix` | string | For `otlp`: text before the secret in the header. Defaults to `Bearer ` on `Authorization`, and empty elsewhere. |
| `project` | string | For `langsmith`: the project the spans go to. |
| `region` | string | For a CloudWatch kind: the AWS region, such as `us-west-2`. Required. |
| `log_group`, `log_stream` | string | For `cloudwatch_logs`: where the log records go. Both are required. For `cloudwatch_traces`: the log group and stream the spans go to. Write both or neither. Absent, CloudWatch puts the spans in its default `aws/spans` log group. |

A vendor kind sets the vendor's path, headers, payloads, and credential placement itself. Write
only what is yours:

```toml
[telemetry.langfuse]
kind = "langfuse"
destination = "https://us.cloud.langfuse.com"
secret.ref = "env://LANGFUSE_AUTH"            # public-key:secret-key

[telemetry.langsmith]
kind = "langsmith"
project = "my-project"
secret.ref = "env://LANGSMITH_API_KEY"

[telemetry.cloudwatch_logs]
kind = "cloudwatch_logs"
region = "us-west-2"
log_group = "my-group"
log_stream = "my-stream"
secret.ref = "aws://my-profile"

[telemetry.cloudwatch_traces]
kind = "cloudwatch_traces"
region = "us-west-2"
secret.ref = "aws://my-profile"
```

| Kind | Sends | Credential |
|---|---|---|
| `langfuse` | spans, to `<destination>/api/public/otel`, with `x-langfuse-ingestion-version: 4` | Basic auth, from a `public-key:secret-key` secret |
| `langsmith` | spans, to `<destination>/otel`, with `Langsmith-Project` when `project` is set | `x-api-key` |
| `cloudwatch_logs` | log records, to `https://logs.<region>.amazonaws.com`, with `x-aws-log-group` and `x-aws-log-stream` | SigV4 for `logs`, from `aws://` or `credsd://` |
| `cloudwatch_traces` | spans, to `https://xray.<region>.amazonaws.com`, with `x-aws-log-group` and `x-aws-log-stream` when `log_group` and `log_stream` are set | SigV4 for `xray`, from `aws://` or `credsd://` |

A `langfuse` or `langsmith` target also takes a reference in a
[declared scheme](#secret-sourcescheme), such as
`secret.ref = "aws-secretsmanager://box/telemetry#LANGSMITH_API_KEY"`. A CloudWatch kind takes only
`aws://` or `credsd://`.

A vendor kind refuses each key it sets itself: `headers`, `accepts`, `secret.header`,
`secret.prefix`, and `secret.placement`. The message is ``a `<kind>` target sets `<key>` itself, so
leave it out``. A key that belongs to another kind is refused with
`` `<key>` does not apply to a `<kind>` target ``. Box stores each vendor target as the `otlp`
target it stands for. For a vendor Box does not know, write `kind = "otlp"` with `accepts`,
`headers`, and `secret` yourself.

A secret needs an `https://` destination unless the destination is loopback. Box checks each
`aws://` and `credsd://` telemetry credential before the workload starts. A profile that can't
sign, a daemon that doesn't answer, or a credential the daemon doesn't list stops the run.

When the run ends, Box prints one stderr line if an export to a configured target failed, or if the
final export did not finish in time. Set `STRANDS_BOX_TELEMETRY_DEBUG` to any non-empty value in the
environment of `strands-box run` to also print each failed export as it happens, with its full cause
and the start of the endpoint's answer, with each credential Box attached redacted.

A file destination inside the box directory and outside `private/` is refused: `"<path>" is inside
the box directory <path> but outside its private tree, where a process could truncate it; name a
destination under `private/`, or outside the box, or declare no target and take the default`. An
empty `include` is refused with `the target names no signal, so nothing would reach it; write one or
more of: deny, permit, trace, logs, metrics, mcp_tool_calls`, and a repeated word with `the target
names deny twice`.

A box with no `[telemetry]` table writes its default file with every signal except `mcp_tool_calls`.
See [a tool call](telemetry.md#a-tool-call).

<a id="logs-and-metrics-are-unconditional"></a>

### Agent logs and metrics are unconditional

Every target receives the agent's log records and metrics. `include = ["deny"]` delivers the
refusals, the agent's log records, and the agent's metrics. `accepts` is the exception: an endpoint
that takes only `traces`, such as a `langfuse` target, is sent no log or metric batch. At startup,
`strands-box: note[B0218]` names each endpoint that receives the agent's spans, log records, or
metrics, and which of them it receives.

`logs` also selects the box's unmatched MCP routing diagnostics. A target with an explicit
`include` list receives these diagnostics only when the list names `logs`.

### Agent spans, logs, and metrics need the agent's exporter

A target receives an agent span, log record, or metric only when the agent exports it. These three
`env` variables turn the OpenTelemetry exporters on. The example writes `env` as an inline table;
they go in it, or in an `[agent.env]` table, which is the same key:

```toml
[agent.env]
OTEL_TRACES_EXPORTER = "otlp"
OTEL_LOGS_EXPORTER = "otlp"
OTEL_METRICS_EXPORTER = "otlp"
```

The box sets `OTEL_EXPORTER_OTLP_ENDPOINT` to its own loopback receiver, and the OpenTelemetry SDK
appends `/v1/traces`, `/v1/logs`, or `/v1/metrics`. The box owns every `OTEL_EXPORTER_OTLP_*` name, so
`[agent.env]` may not set one. A switch left at `none` means that signal never arrives, whatever
`include` says.

Each decision exports one span of kind INTERNAL and one log record that share a trace ID and a span
ID. When the request carries a `traceparent`, the span joins that trace; otherwise it is a root span.
Each `run` adds `strands.box.run.id` to its own records and to the agent resources it relays.

### Which trace variables the box reads

The box reads `TRACEPARENT` and `TRACESTATE` from the shell or Python child's own environment, because
every harness spells those two the same way. The box reads no other variable, and it names no
harness. So a shell or Python decision reports no conversation identifier. Correlate one by
`strands.box.run.id`, or by the trace ID when the agent sets `TRACEPARENT`.

An MCP frame carries `params._meta.threadId` or `sessionId`, and an HTTP egress request carries a
`thread-id` or `session-id` header. Both lanes still report a conversation, because each reads the
identifier from its own request.

A conversation identifier is a correlation hint and never an authorization. A workload can set the
value, so no decision depends on one.

Policy spans mark the decision instant; their start and end times are equal. Normal denials have
UNSET status. Evaluator faults have ERROR status. A policy target receives both `/v1/logs` and
`/v1/traces`. Use the OTLP base URL in `destination`, and select `resourceLogs` or `resourceSpans`
when reading a file target. The scope for policy decisions is `strands-box.policy`.

Select decisions by the `strands-box.policy` scope, or by `strands.box.source == "box"`. The agent's
own log records share the `resourceLogs` key, and severity numbers do not separate the two.

### What a decision carries

A value never carries the policy engine's own spelling: read `fs:read`, not `Box::Action::"fs:read"`.
Each log record's `event_name` field is `strands.box.policy.decision`.

| Group | Keys |
|---|---|
| The decision | `strands.box.policy.action`, `.resource`, `.verdict`, `.cause`, `.reason`, `.principal`, and `error.type` on an evaluator fault |
| The governing rule | `strands.box.policy.rule` (your `@id`, else the rule reached), `strands.box.policy.description` (your `@description`), `strands.box.policy.category`, plus `strands.box.policy.determining.ids` for audit |
| Correlation | `strands.box.request.id` (egress only), `jsonrpc.request.id` (an MCP request), and `strands.box.trace.parent_span_id`, `.parent_sampled`, `.state` on the log record |
| What it was about | `server.address` and `server.port` on a `net:*` decision, `http.request.method` on a request, `file.path` on `fs:*` |

The shipped example under [`examples/strands-box/strands-sdk-agent/`](../../examples/strands-box/strands-sdk-agent/README.md)
writes a `@description` on its rules. It runs a Strands Agents SDK agent written in Python, which is
a different workload from the Strands CLI on this page.

The record omits `url.full` and `process.command_line`.

## `[enrichment.<name>]`

Each table declares one enrichment helper: a host program that Box asks about the DNS name of a host
the workload connects to, before policy decides the connection, about the body of an HTTP request
the workload sends, before policy decides the request, or about the body of an HTTP response,
before the workload receives it. The answer reaches the rule as `context.input.enrichment.<name>`,
a record with `answered` and one Bool for each label the table names, and the policy decides. The
table itself permits and refuses nothing. [Ask an enrichment helper about each
host](egress.md#ask-an-enrichment-helper-about-each-host) states when Box asks and how long it keeps
an answer, and [rules on an enrichment answer](policy.md#rules-on-an-enrichment-answer) shows the
rules.

The `[enrichment]` table holds one key of its own, `root`, beside its `[enrichment.<name>]` tables:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `root` | string | required with a table | The folder that holds each helper's program and what the helper runs on. An absolute path written without `.`, `..`, a repeated or trailing `/`, or a pattern, and not `/`. Required when the file declares an `[enrichment.<name>]` table, and refused when it declares none. |

The program of each table, the first element of its `command`, must lie beneath `root`, as `root`
is written or as it resolves. The file refuses a program outside `root` when it loads, with
`` names the program "<program>", which is outside `[enrichment] root` <root>; install the helper in that folder, where no workload reaches it ``.
A path in `reads` can lie inside `root` or outside it. A program in `root` can be a link to a
file outside it: Box keeps that file from the workload as it does a secret source's program, but
the files beside it are not under `root`, so name the ones the helper runs on in `reads`.

When the run starts, and again for each process it starts, Box resolves `root`. It refuses a
`root` that it cannot resolve, that is not a folder, that resolves to another path, because a link
lies on the way to it, that is the operator's home or a folder that holds it, or that overlaps the
box directory or Box's own state. Write `root` as it resolves: on macOS, a folder in `/var` or
`/tmp` is written from `/private`.

Box keeps the whole of `root` from every workload, as it keeps the box directory. Strands Shell,
Monty, and the sandbox of each process refuse every read, write, and run of a path in it, whatever
the policy permits. At startup, Box refuses a grant of the agent, a tool, or an MCP server that
reaches into `root`, as written or as it resolves, and a folder grant other than `metadata` that
holds `root`, with ``grant is too broad to be authorized: <path> (the grant would expose `[enrichment] root`, the folder of the enrichment helpers)``.

Box keeps only `root` and each path in `reads` from the workload. It cannot protect anything a
helper relies on outside them. So keep the helper's program, its environments, models, data,
settings, and sockets in `root`, and keep everything else it relies on out of every agent, tool,
and MCP grant. That part is your configuration.

`<name>` is a lowercase letter, then at most 31 lowercase letters, digits, or `_`, so a rule reads
it with no quoting. It cannot be one of the words `true`, `false`, `if`, `then`, `else`, `in`, `is`,
`like`, or `has`, nor `root`, the key that names the helpers' folder.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `protocol` | string | required | `"box.enrichment.v1"`, the version of the [helper protocol](#the-helper-protocol). |
| `command` | string array | required | The helper's absolute path, beneath `[enrichment] root`, then its arguments, with no control character. Box searches no `PATH` for it. |
| `subject` | string or string array | required | `"host"`: Box asks about the DNS name of each host the workload connects to, on `net:connect`. `"body"`: Box asks about the body of each HTTP request the workload sends, on `http:request`. `"response"`: Box asks about the body of each HTTP response, and history records the answer on `http:request::response`. `["body", "response"]` asks about both with one helper. `"host"` cannot be listed with another subject, and a list names each subject once. |
| `max-body-bytes` | integer | `65536` | Only with a `"body"` or `"response"` subject: the largest body Box sends the helper, from 1 to 16777216 (16 MiB). Box never sends part of a body: a larger body reads unanswered. |
| `skip-hosts` | array of strings | `[]` | Only with a `"body"` or `"response"` subject: DNS names, such as the model's own host, whose request and response bodies Box never asks the helper about nor holds. A request body to such a host reads unanswered with `how = "skipped"`; a response from it carries no answer from this table, and none at all when every response table skips the host. Each entry is a DNS name, named once. Matching ignores case and a trailing dot. |
| `labels` | string array | required | The labels the helper may give: from 1 to 8, each one a lowercase letter then at most 31 lowercase letters, digits, or `_`, named once. A label cannot be `answered` or a Cedar reserved word, such as `if` or `in`. Each label becomes one Bool that a rule reads as `context.input.enrichment.<name>.<label>`. Box drops every other label, so no other label reaches policy, and the policy load refuses, as `B0103`, a rule on a label that `labels` does not name or on an entry that no table declares; see [troubleshooting load failures](policy.md#troubleshooting-load-failures). |
| `min-confidence` | string | `"low"` | `low`, `medium`, or `high`: the least confidence of a label that reaches policy. Box drops a label the helper is less sure of. |
| `timeout` | string | `"500ms"` | How long Box waits for one answer. A whole number followed by `ms`, `s`, `m`, or `h`, from `1ms` to `30s`; a bare number, such as `500`, is refused. A helper that does not answer in time leaves the host unanswered. |
| `start-timeout` | string | `"10s"` | How long Box waits for the helper to say it is ready, from `1ms` to `10m`, written as `timeout` is. |
| `max-age` | string | `"1h"` | The longest Box keeps an answer, from `1s` to `1h`, written as `timeout` is. Box keeps an answer for the time the helper states, and never longer than `max-age`. |
| `pass-env` | string array | none | The names of variables in the environment of `strands-box` that the helper also receives. It cannot name `PATH`, `HOME`, or a variable that makes a program load code: any variable that starts with `LD_`, `DYLD_`, or `PYTHON`, and `NODE_OPTIONS`, `NODE_PATH`, `BASH_ENV`, `ENV`, `PERL5LIB`, `PERL5OPT`, `RUBYOPT`, `RUBYLIB`, `GEM_PATH`, `CLASSPATH`, `JAVA_TOOL_OPTIONS`, or `_JAVA_OPTIONS`. |
| `reads` | string array | none | Absolute paths that the helper reads, such as its own configuration. Box refuses a grant that reaches one, as it does for a [secret source's `reads`](#secret-sourcescheme). |

```toml
[enrichment]
root = "/opt/box-helpers"

[enrichment.threat]
protocol = "box.enrichment.v1"
command = ["/opt/box-helpers/threat/threat-helper", "--list", "/opt/box-helpers/threat/names.txt"]
subject = "host"
labels = ["malware", "phishing"]
min-confidence = "high"
timeout = "500ms"
reads = ["/etc/threat-intel"]
```

The file refuses a table that breaks a rule of this table, or holds a key it does not take, when it
loads, before any box state exists, and the refusal names the table and the key.

The helper runs outside every sandbox, as the operator. It starts with an empty environment except
`PATH=/usr/bin:/bin`, `PYTHONNOUSERSITE=1`, the operator's `HOME`, and each `pass-env` variable, in
the directory `/`. As with a secret source, a helper in Python therefore doesn't load the packages
that `pip install --user` put under your home; see [a secret source's environment](#secret-sourcescheme). Box
refuses the loader variables in the `pass-env` row, but checks no value: what a passed variable
holds, and every file it names, is yours to keep out of the workload's reach. Box
checks the program as it checks a [secret source's program](#secret-sourcescheme): it must be a
regular file that the workload and its tools cannot write, and Box protects every symbolic link on
the route to it. It keeps the files that the helper's `command` runs from the workload as it does
for a secret source: each file that a later element names, each interpreter in a `#!` line, and
each link on the way, with the same limits; see [the arguments](#what-box-protects). It refuses a
grant that reaches a path in `reads`. `deny_write` and `deny` don't lift these refusals, because
the helper runs outside every sandbox. Box makes these checks, and the checks of `root`, for every
table, before it stores the box record, whether or not a rule reads the table. A helper that asks a
local service, such as a model server, should reach it on a Unix socket in `root` or under a path in `reads`, not on a loopback TCP port
with no authentication, because any local process can connect to that port or take it first,
including a tool whose `network` table sets `contain_egress = false`.

Box starts the helper of a table that a rule reads once, before the workload starts, and stops it
when the run ends. A helper that exits or stops answering is started again in the background, at
most four starts in one run, and each question asked while it is down reads unanswered at once, so
no connection waits for a restart. A helper that does not start leaves its entry unanswered, and the
run goes on. From each process it starts, Box copies at most 64 lines of the helper's stderr to its
own, each line at most 1 KiB, after `[enrichment.<name>] helper: `. Each of these prints a `B0217` line, and so does the first answer
that gives a label Box drops, once for each label and for at most 16 labels of one entry in a run.

Before the workload starts, Box prints one line on stderr for each table. For a table that a rule
reads:

```text
strands-box: note[B0217]: [enrichment.threat] sends /opt/box-helpers/threat/threat-helper the DNS name of each host the workload connects to, before policy decides the connection; the helper runs outside every sandbox.
```

For a body table that a rule reads:

```text
strands-box: note[B0217]: [enrichment.pii] sends /opt/box-helpers/pii/pii-helper the body of each HTTP request the workload sends, of at most 65536 bytes, before policy decides the request; the helper runs outside every sandbox.
```

For a response table that a `when temporal` rule reads from a response:

```text
strands-box: note[B0217]: [enrichment.pii] sends /opt/box-helpers/pii/pii-helper the body of each HTTP response of at most 65536 bytes, before the workload receives it, holding the response until the helper answers; the helper runs outside every sandbox.
```

For a response table that only a rule on the request reads, Box holds no response:

```text
strands-box: note[B0217]: [enrichment.pii] reads no response: no `when temporal` rule reads it from a response, so Box holds no response for it and sends it none.
```

A table with `subject = ["body", "response"]` prints a line for each subject. A table with `skip-hosts` names
its hosts in each line, such as `sends /opt/box-helpers/pii/pii-helper the body of each HTTP request the
workload sends except to model.example, of at most 65536 bytes`.

For a table that no rule reads:

```text
strands-box: note[B0217]: [enrichment.threat] is unused: no rule reads it, so Box starts no helper for it and sends it nothing.
```

When Box cannot tell which requests the rules decide alike whatever a helper answers, it prints
this line as it installs the policy, and sends every DNS name and every body to each helper a rule
reads:

```text
strands-box: note[B0217]: Box cannot tell which requests the installed rules decide alike whatever an enrichment helper answers, so it asks each helper a rule reads about every DNS name the workload connects to and every body it sends.
```

### The helper protocol

Box and the helper exchange one JSON object per line: Box writes to the helper's stdin, and the
helper answers on its stdout. A line the helper writes holds at most 64 KiB. A line Box writes
has no such limit: a body question is as long as its body in base64, about four thirds of
`max-body-bytes`, so a helper reads it with no line limit of its own.

1. Box writes the handshake: `{"protocol":"box.enrichment.v1","entry":"threat","subjects":["host"],"labels":["malware","phishing"]}`.
   `subjects` lists the table's subjects, such as `["body","response"]`.
2. The helper answers `{"protocol":"box.enrichment.v1","ready":true}` within `start-timeout`.
3. For each question, Box writes `{"id":1,"host":"evil.example"}`. The helper answers with the same
   `id`, in any order: `{"id":1,"labels":[{"label":"malware","confidence":"HIGH"}],"ttl_seconds":300}`.
   `confidence` is `HIGH`, `MEDIUM`, or `LOW`. With no `ttl_seconds`, Box keeps no answer. An answer
   of `{"id":1,"error":"..."}` leaves the host unanswered.
   A body question carries the whole body in standard base64 and nothing else:
   `{"id":2,"body_base64":"eyJzc24iOi4uLn0="}`. Box sends no host, method, path, query, or header.
   A request body and a response body are asked the same way. The helper answers it as it answers
   a host. Box keeps no answer about a body, whatever its `ttl_seconds`, so it asks about each body
   anew. A request or response with no body is asked about too, as `{"id":3,"body_base64":""}`,
   so a helper should answer an empty body at once.
4. When the run ends, Box closes the helper's stdin, waits two seconds, and then stops each process
   left in the helper's process group, so a worker the helper started stops with it. A process that
   left the group can outlive the run.

A line that is not JSON, a line without an `id` or with an `id` that is not a whole number, and a
line that is too long end the helper: Box stops it, every waiting question reads unanswered, and Box
starts it again in the background. Any other answer Box cannot read reads as an error for its own
question alone, and Box keeps no answer about that host: an answer with neither `labels` nor
`error`, a `labels` that is not a list, and a label without a `label` or whose `confidence` is not
`HIGH`, `MEDIUM`, or `LOW`.

A helper that reads questions and answers none also ends: when five questions in a row time out,
and some question has waited, for five timeouts in all, since its last answer line, Box stops it
and starts it again in the background, within the same four starts. Time when no question waits
does not count, so a helper that sat idle is not stopped for one burst of slow answers. A late
answer between timeouts keeps it running.

## Errors

A refusal of the file's shape happens at parse, before any box state exists: an unknown key, an
absent or invalid `name`, an absent or relative `box_dir`, an empty or relative `command` program, a
relative `workspace`, an `env` name the box owns, a relative `env.HOME` or `env.TMPDIR`, a patterned
or relative `filesystem` path, a `filesystem` path carrying `..`, a duplicated `filesystem` path, an
overlapping or all-hosts egress destination, a secretless egress entry, a literal egress secret,
each [`[secret-source.<scheme>]`](#secret-sourcescheme) refusal,
each [`[tool.<name>.grammar]`](#toolnamegrammar) refusal,
each [`[enrichment.<name>]`](#enrichmentname) refusal and each refusal of `[enrichment] root` as the file loads, an `ingress` outside `[agent]`, an
`[[agent.ingress]]` while `ingress` is off in `[experimental-features]`, more than
five `[[agent.ingress]]` entries, an `[[agent.ingress]] listen` that is not an IP address and port, a
port of 0, two entries with one `listen` port or one `workload_port`, and on macOS a `listen` port
equal to any entry's `workload_port`.
An invalid `limits.shell.timeout`, `limits.shell.max_input`, `limits.shell.max_output`, `limits.shell.max_stdin`, `limits.processes`, `limits.memory`, `limits.memory_soft`, or `limits.cpu` is also a parse error, and so is `limits.memory_soft` without `limits.memory`, and any of `limits.processes`, `limits.memory`, `limits.memory_soft`, and `limits.cpu` on macOS.

[Incoming mount declarations](#incoming-mount-declarations) also fail before Box creates state:
invalid or overlapping `receive_mounts` paths, or a nonempty array combined with native filesystem
policy for that process. On macOS, any `receive_mounts` key is rejected, including
`receive_mounts = []`. Directory identity, permissions, and mount connections are checked later,
before the selected process runs; those failures do not promise that Box state remains uncreated.
The removed `[experimental-features] linux-storage-mounts` key is an error regardless of its value.

A `box_dir` whose parent does not exist is refused before anything is created. Every other refusal
that needs the surrounding OS happens after `run` has created `box_dir`, and before the workload
starts: a `workspace` that does not exist, an `env.HOME` inside or enclosing `box_dir`, a telemetry
file destination inside the box directory and outside `private/`, a `filesystem` entry whose path
does not exist or is a symbolic link, a `deny_write` entry that is not a directory inside a `write`
directory, an `[[agent.ingress]] listen` address that cannot be bound, a `[limits]` cap the host
cannot enforce, and on macOS a
`workload_port` that another process already listens on. A `[tool.<name>]` whose program is not
installed is [left out](#a-tool-whose-program-is-not-installed) rather than refused. The
box directory stays behind. It is empty when the refusal came before the record was written, and it
holds the record when the refusal came after. The next `run` against it judges the file again and
reports the same refusal until the file is fixed.

A stored record whose version is not the one this build writes is refused by its version. Remove
that box's `box_dir`, and the next `run` writes a new record into a fresh one.

## See also

- [`getting-started.md`](./getting-started.md): the tutorial that builds the example box on this
  page.
- [`egress.md`](./egress.md): the `[egress.<name>]` table in full.
- [`mcp.md`](./mcp.md): the `[mcp.<name>]` table in full.
- [`policy.md`](./policy.md): the policy the file points at.
- [`security.md`](./security.md): what `box.toml` grants directly, and what you own.
