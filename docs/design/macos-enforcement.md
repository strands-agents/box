# How Box enforces sandbox restrictions on macOS

Box uses Seatbelt, macOS's process sandbox, to restrict the files, programs, and network connections an agent can access. Box sets those restrictions before the agent starts. This page explains how they work, why external tools receive different restrictions, and where the protection ends.

The default behavior below excludes [experimental native filesystem policy](../user/native-filesystem-policy.md).
That feature adds Dogwood checks for selected operations when the operator explicitly enables it.

## See a sandbox restriction in action

Consider a project with two existing files: `allowed.txt` and `blocked.txt`. The first contains `Hello from the allowed file.` The operator grants read access only to `allowed.txt` through `[agent.filesystem].read_file` in `box.toml`. A filesystem grant names a path and its permitted access. No other grant covers either file.

A small program takes the place of the agent and asks macOS to read both files. Its output is:

```text
allowed.txt: Hello from the allowed file.
blocked.txt: read refused
```

The second file still exists. Seatbelt refuses the program's attempt to read it. The program prints `read refused`; that text is its own report, not a standard macOS error message.

Dogwood, Box's policy engine, does not check these individual file reads. The filesystem grant lets the program read the first file itself.

The agent can also ask Strands Shell, Box's built-in shell interpreter, to read a file on its behalf. Strands Shell checks policy before reading it. Seatbelt enforces the agent's own reads, and policy decides each read that Strands Shell makes for the agent. See [where policy sits](policy.md#where-policy-sits).

## What Seatbelt does

A Seatbelt **profile** is a set of rules that Seatbelt applies to a process. A rule identifies an operation, such as reading file contents, and the resources on which it is permitted.

Box generates a profile from the process's configuration and the system access it needs to run. The profile starts with a default refusal and adds rules for permitted operations. It also blocks changes to files Box protects, including its active policy files.

The program continues to make system calls, which the operating system's kernel handles. Seatbelt restricts resource access in that path. Box does not need to replace every file operation with a policy-engine request.

The restrictions [last for the process's lifetime](decisions.md#containment-ends-with-the-contained-process). Programs it starts [inherit the restrictions](decisions.md#children-inherit-the-boundary), including when a child replaces itself with another program. Starting a new shell does not give that shell unrestricted access.

## How Box applies the restrictions

Box reads the process settings in `box.toml` and combines them with the required system access. It determines the restrictions before the program starts and [keeps them unchanged for that run](decisions.md#containment-is-fixed-and-built-without-running-a-program).

Box then starts a small launcher, `strands-box-contain-trampoline`. This launcher [applies the restrictions before starting the configured program](decisions.md#one-trampoline-spawns-every-contained-process). On macOS, it applies the generated profile through `sandbox_init()`, the system function for applying a sandbox to the calling process.

```mermaid
flowchart TD
    config["Process settings in box.toml"]
    box["Box builds the process restrictions"]
    launcher["Launcher applies the Seatbelt profile"]
    program["Configured program starts under those restrictions"]
    children["Programs it starts inherit the restrictions"]
    config -->|"filesystem grants and process settings"| box
    box -->|"starts a separate process"| launcher
    launcher -->|"only after successful application"| program
    program -->|"starts child processes"| children
```

If applying the restrictions fails, [Box refuses to start the program](decisions.md#every-failed-or-unsupported-apply-refuses-the-workload).

Strands Shell, the Python interpreter Monty, and the egress gateway run in the box's trusted process, outside the agent's sandbox. The egress gateway checks and forwards outbound network requests. These components enforce policy on requests they handle. A policy permit for one of them does not expand the agent's own filesystem grants.

## What the sandbox permits

### Files and directories

File access has several separate parts. Knowing that a file exists, listing its directory, and reading its contents are different operations.

| Access | What it permits | Configuration example |
|---|---|---|
| Read one file | Read that file's contents and information about it. | `read_file` names the file. |
| Read a directory tree | Read files beneath that directory. | `read` names the directory. |
| Write files | Modify the named file or files beneath the named directory. On macOS, this does not also grant read access. | `write` names a directory or file. |
| List directories | Enumerate directory entries without granting file-content reads. | `list` names a directory tree. |
| Inspect file information | Query metadata, such as existence and attributes, without reading file contents. | The agent's `metadata` list names a directory tree. |

A refused path under the operator's home answers `EPERM`, whether it exists or not. The folders that mark a repository, `.git` and `.hg`, answer `ENOENT` everywhere on the disk that no grant covers, also whether they exist or not. Inside a grant they answer as they are, and in a credential store or under a `deny` entry they keep `EPERM`. A program that looks for its repository asks for them in each folder above the project, and many stop at any error but `ENOENT`. No other name can answer so: Node's recursive `mkdir` never returns when `~/.npm` answers that it is not there and `~` answers that it is. On Linux every ungranted path is absent.

Setting `workspace` chooses the program's initial working directory. Setting `HOME` chooses its home directory. Neither setting grants access to the contents of that directory.

The process also needs system libraries and other runtime files. Box adds a [minimum set of system paths](decisions.md#the-runtime-minimum-is-two-sets-and-the-agent-takes-the-smaller-one) to the filesystem grants configured by the operator. The agent and external tools receive different sets, and [`os-paths.macos.json`](../../crates/containment/src/containment-data/os-paths.macos.json) lists both.

### Network connections and local services

For a process that uses the gateway, Box permits connections to specified local ports, including the gateway and telemetry receiver. The telemetry receiver collects application logs, metrics, and traces.

For gateway traffic, Seatbelt controls whether the process can connect to Box's local gateway port. Dogwood decides whether the gateway may connect to the destination and forward the request.

MCP means Model Context Protocol. Box's broker receives the agent's requests and routes them to
Strands Shell, Monty, or a configured MCP server. Box permits the agent to contact the broker through a local socket, which connects processes on the same machine.

A local MCP server can have `[mcp.<name>.network].contain_egress = false`. This selects [native egress](decisions.md#native-egress-is-an-operator-declared-leaf-escape), which bypasses the gateway and its network policy checks. A declared tool can have the same `[tool.<name>.network].contain_egress = false`. The agent's declaration refuses it.

A native-egress profile also allows `(allow mach-lookup (global-name "com.apple.trustd.agent"))` and `(allow mach-lookup (global-name "com.apple.SecurityServer"))`, the services Apple's certificate check asks. Box sets no CA file for that program. A gateway profile and the agent get neither service. `SecurityServer` also serves the keychain: a login-keychain generic password stayed unreadable with both services allowed, because the profile refuses the keychain files. Data-protection and iCloud keychain items were not tested, and their service, `secd`, stays denied. See [a native-egress process keeps its own proxy and trust settings](decisions.md#a-native-egress-process-keeps-its-own-proxy-and-trust-settings).

<a id="how-a-leaf-boxs-profile-differs"></a>
### How the profile for a tool or local MCP server differs

The sandbox for a tool or a local MCP server is wider than the agent's sandbox. [A tool's
sandbox](containment.md#a-tools-leaf-box) explains why, and what the two sandboxes share. On macOS,
each difference is one change to that sandbox's Seatbelt profile:

| Difference | What that profile adds |
|---|---|
| Runs any helper program | `(allow process-exec*)`, where the agent's profile has one `process-exec` literal per `exec` entry. |
| Loads what it builds | An `(allow file-map-executable ...)` over that sandbox's own writable grants, after the write cell's deny. |
| Sees what exists across the home | `(allow file-test-existence ...)` and `(allow file-read-metadata ...)` over the operator home, then denies of both over the box directory and the credential stores. |
| Reads startup network settings | `(allow sysctl-read (sysctl-name-prefix "net."))` and `(allow system-socket (socket-domain AF_ROUTE))`. |
| Reads the macOS version | `(allow sysctl-read (sysctl-name "kern.osproductversion"))`. |

Chromium's browser process stops at startup without the last row. It reads the macOS version and
the physical memory size, and stops when either read fails. Both are public facts about the host.
Both profiles already read the memory size, because a runtime can size its heap from it and stop
when the read fails.
Chromium also publishes a Mach rendezvous service that its child processes look up. No profile
grants that by default: the tool or MCP server that runs Chromium names its prefix in its
[`mach` table](containment.md#mach-services-on-macos), and the docs there state what a register
grant reaches. Playwright's headless shell was measured on macOS 27.0.1.
`only_a_leaf_with_runtime_services_reads_the_os_version`,
`both_boxes_read_the_memory_size_and_only_a_leaf_reads_the_os_version`, and
`a_leaf_without_a_mach_table_publishes_no_chromium_name` hold the rules.

Both profiles carry
`(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))`, the account lookup a workload can need at startup.
[`crates/containment/README.md`](../../crates/containment/README.md#macos-profile) lists every rule
the profile grants.

<a id="how-a-run-ends-every-program-it-started"></a>
## How a run ends every program it started

At the end of a run, Box kills the process group of the agent, and of each tool and local MCP server
that still runs. A program can leave that group. `setsid`, a daemon's second fork, and
`detached: true` in Node and Bun each start a program in a session of its own, and a kill of the
group misses it. On Linux such a program ends with the box's process namespace. macOS has no
process namespace, so without another way to find it, the program would keep its sandbox's grants
after the run, such as write access to the project.

No profile of Box lets a process leave it, and each program that the process starts inherits it. So
every profile of one run carries the same mark, a rule for a name that Box draws anew for each run:

```scheme
(allow mach-lookup (global-name "strands-box-<32 hex digits>"))
```

No program serves the name, so the rule grants nothing. At the end of the run, after the process
groups are gone and before the egress gateway waits for its open requests, Box asks the kernel two
questions about each process that started after Box itself: may it look up the mark with `-not` added,
and may it look up the mark?

| A process | The mark and `-not` | The mark | Box |
| --- | --- | --- | --- |
| in a sandbox of this run | refused | allowed | kills it |
| in any other sandbox, another box's included | refused | refused | leaves it |
| in no sandbox, or in one that allows every name | allowed | allowed | leaves it |

Every program of the run starts after Box, whoever starts it. macOS gives each new process the next
larger number, and an exec keeps the number: `forkproc` in `bsd/kern/kern_fork.c` of XNU, Apple's
published kernel source. So Box passes over each process with a smaller number than its own, and no
answer about one can end it.

The order matters, because a process can change its sandbox between two questions. With the mark first,
a program that enters a sandbox of its own there would answer as one of this run. A helper that another
app starts outside its sandbox would answer the first question from inside that sandbox and the second
one from outside. So Box asks for the `-not` name once more after the mark, and such a helper may look
it up by then. The process's version number doesn't show the change in time: macOS changes the sandbox
first and the version after.

A PID can also pass to another program. So Box sends the signal with `proc_signal_with_audittoken`,
which names a process by its PID and its version, and the kernel sends nothing when either one is out
of date. Box then asks again at its next look. A program can fork while Box looks, so Box looks again
until eight looks in a row find nothing. A look passes over each PID that an earlier one found to be
another program's. Box forgets those PIDs at the first look in a row that finds nothing, and not again
in that row. So it can still miss a program that forks without a pause and gets such a PID after that.
When Box had to end a program this way, it names the program in `B1009`. When processes remain after
about two seconds, the run ends with `B1010`, which names them and their PIDs.

`policy generate-schema` draws a mark for the sandboxes of its MCP servers, and ends what they left
behind in the same way, after the last server stops.

Five limits apply:

- Box asks through `sandbox_check`, which macOS's sandbox library exports and Apple doesn't
  document. Each launch asks it about itself before its program starts, and Box asks about the agent
  from outside when the agent starts. A macOS where the mark doesn't work stops the run there, and one
  that doesn't tell a process's version number refuses the start. An
  answer that isn't yes or no ends the run with `B1010`.
- When a signal that Box doesn't handle, such as `SIGKILL`, ends `strands-box run` itself, nothing ends
  a program that left its process group. It keeps its sandbox until it exits. `SIGINT`, `SIGTERM`,
  `SIGHUP`, and `SIGQUIT` don't cut the end of the programs short: Box holds them back until the
  programs are gone, for about four seconds at most. `policy generate-schema` holds back no signal.
- Box waits two seconds of those four for the Shell calls and MCP servers to stop, and then kills what
  is left. A Shell call inside a long Python or Lua script stops only when it gives control back, but
  Box starts no tool and no MCP server for it once the agent's process group is gone. A start that was
  under way then can take more than those two seconds, and its program carries no mark until it is in
  its sandbox. Box looks for that one later in the shutdown, unless a signal ends Box first.
- A tool's program that left its process group ends with the run, not with the tool. On Linux it
  ends with the tool.
- Box reads the processes of the whole Mac to find its own. It reads no name, argument, or
  environment of a process that isn't in this run.

`each_program_that_left_the_group_ends_with_its_own_run` and
`a_program_that_forks_forever_ends_with_its_run` hold the rule on the real kernel, and the
`box_process_cleanup` suite holds it for a box's agent, tool, and local MCP server, and when the
operator sends the signal again and again.

## Limits and necessary exceptions

A program may need libraries or local services that its sandbox does not permit. A new program or macOS version can change those needs.

### File timestamps may not be preserved

In tested macOS configurations, tools could write file contents but could not restore file timestamps. This affected timestamp-preserving copies, archive extraction, synchronization, and source-package installation.

An operation can report success with incorrect timestamps. It can also fail after writing some output. Check both file contents and timestamps when preservation matters.

The opt-in top-level [`file-attributes`](../user/config.md#file-attributes) key restores timestamps in write folders.
[Its residual risk](../user/security.md#file-attributes-on-macos) is that `setattrlist` can also set the set-user-ID bit, group, owner, and an access control list. Without this setting, the timestamp failures described above remain.

Tests on macOS 27.0.1 with Box revision `08bc940b` produced these results without the setting. The setting uses the broader write rule measured in that investigation. It permits the change of group ownership the investigation found and the other changes listed above. See the [timestamp compatibility investigation](https://github.com/strands-agents/box/issues/89) for follow-up.

### An older OpenMP runtime stops at start

OpenMP's runtime, libomp, records each process that loads it in a small object named `__KMP_REGISTERED_LIB_<pid>`. The macOS profile allows no POSIX shared memory, so whether a program starts depends on the libomp it bundles:

| libomp from | In a box on macOS |
|---|---|
| LLVM 12 to 15 | Stops at start with `OMP: Error #179: Function Can't open SHM2 failed:` and `OMP: System error #1: Operation not permitted`. torch 2.6.0 bundles one. |
| LLVM 16 and 17 | Tries a file in `/tmp` next. Box refuses any grant to write `/tmp`, so the runtime should stop with `Can't open TEMP`. This is read from LLVM's source, not measured. |
| LLVM 18 and later | Starts. On macOS it skips shared memory and falls back to a file in `/tmp` or an environment variable. torch 2.7.0 bundles LLVM 20's runtime, and torch 2.7 and 2.11 were measured starting in a box. |

Use torch 2.7.0 or later, or build the program against libomp from LLVM 18 or later. Otherwise, run it outside the box. In the [#379](https://github.com/strands-agents/box/issues/379) report, torch 2.6.0 also printed four `Error in cpuinfo: sysctlbyname(...) failed` lines, for `hw.physicalcpu_max`, `hw.logicalcpu_max`, `hw.packages`, and `hw.cacheconfig`. They don't stop it.

Box doesn't allow the object, because Seatbelt can't tie the name to the box's own processes. A rule that matched it would let a workload create, read, overwrite, or delete the object of any process its macOS user runs, including one that hasn't started yet, and the object stays after the box exits. In [#533](https://github.com/strands-agents/box/pull/533), objects planted from a box made later host processes that load torch 2.6 stop with `OMP: Error #15`. The same rule would let two boxes pass data through one object. #379 tracks the old runtime.

### What the sandbox does not provide

Allowed writes change real files, and the sandbox does not undo them when the program exits. Process restrictions also do not set resource budgets or make an allowed script safe.

[Limits of Box's protection](limitations.md) explains these risks, the components Box relies on, and the protections that require controls outside Box.

## Understanding a refused operation

Start with the operation that failed and the process that performed it. The same filename can appear in a native agent read, a Strands Shell request, or an external tool's operation.

| Symptom | What to check |
|---|---|
| The program never starts | Read Box's startup error. Distinguish profile application from a failure to launch the configured program. |
| A native file read fails | Check the reading process's filesystem grants and the file's actual path. A policy permit for Strands Shell does not grant a native read. |
| A file is visible but cannot be read | Check whether the process has metadata or directory-listing access without content-read access. |
| An external tool cannot use a file | Check that tool's configuration. Its access can differ from the agent's. |
| A network request fails | Check whether the sandbox permits the connection. For gateway traffic, check the client's proxy configuration and the gateway's policy decision. |

An application error by itself does not identify which check refused the operation. Preserve the error and Box's startup output before changing grants. [If something goes wrong](../user/getting-started.md#if-something-goes-wrong) explains how to keep the errors.

Box reports agent and declared-tool grants at startup, including added system paths. It does not include local MCP server grants in that report; inspect the server's configuration separately.

## Reading a profile rule

Seatbelt profiles use Sandbox Profile Language, or SBPL, a language based on Scheme. Operators configure Box through `box.toml`, and Box generates the profile.

This illustrative excerpt permits reads of one named file:

```scheme
(version 1)
(deny default)
(allow file-read* (literal "/Users/example/project/allowed.txt"))
```

`literal` matches that exact path. `file-read*` covers file-read operations, including contents and metadata. A directory-tree rule uses `subpath` to match a path and its descendants.

This is not a complete Box profile. A running program also needs execution rules, runtime access, and the other restrictions described above. Use the excerpt to understand the rule, not as a configuration to install.

For Box's request-level checks, read [Policy](policy.md). For installation and agent configuration, read [Getting started](../user/getting-started.md).
