# How Box contains a process

A box includes the agent's sandbox, a sandbox for each tool or local MCP server, and the trusted
process that runs outside them. The operating system enforces each sandbox's restrictions on system
calls. This page explains those restrictions, how Box builds the sandbox grants, and how the agent's
sandbox differs from a tool's or server's sandbox. It also describes the operations that happen
outside operating system enforcement.

On macOS, Seatbelt enforces each sandbox. [macOS enforcement](macos-enforcement.md) explains that
mechanism.

> Platform scope. Unless a section explicitly states Linux behavior, this page describes operating
> system enforcement and guarantees on macOS.

Linux ARM64 and x86-64 startup require no environment opt-in. The Linux namespace
launcher applies the sandbox restrictions before the workload starts. Configuration
validation and the required operating system permissions still apply.

## Two kinds of enforcement

Box restricts the agent in two ways, and they cover different paths to a resource:

- Operating system enforcement bounds the system calls a process makes itself.
- Policy decides each request the agent sends to Box.

| | Operating system enforcement | Policy |
|---|---|---|
| What it covers | A process's own system calls, such as opening a file. | Requests the agent sends to Box: a Strands Shell command, a Monty script, an MCP tool call, and every outbound network request. |
| Who enforces it | The operating system's kernel. | A component in Box's trusted process, which asks the Dogwood policy engine. |
| Where it comes from | `box.toml` and the system paths a process needs to run. | `policy.dw`. |
| When it's decided | Once, before the process starts. | On every request. |

The agent's sandbox has aliases named `zsh`, `bash`, `sh`, `python3`, and `python`, plus one for
each program used to start a declared MCP server. An alias forwards a request over a local socket to
the broker in Box's trusted process. The broker sends it to Strands Shell, the shell interpreter;
Monty, the Python interpreter; or the MCP server. The alias itself authorizes nothing. Outbound
network traffic takes its own route, through the egress gateway.

The agent can therefore reach the same file through two routes. Suppose `hello.txt` in the workspace
contains `Hello, Box!`, and policy permits Strands Shell to read it:

```mermaid
%%{init: {"theme":"base","fontFamily":"Arial, sans-serif","themeVariables":{"fontFamily":"Arial, sans-serif","fontSize":"18px","primaryTextColor":"#172C38","lineColor":"#657887","clusterBkg":"#F6F8FA","clusterBorder":"#D5DEE5","edgeLabelBackground":"#FFFFFF"},"flowchart":{"htmlLabels":false,"curve":"linear","nodeSpacing":30,"rankSpacing":42,"padding":20,"wrappingWidth":230},"themeCSS":".nodeLabel, .edgeLabel, .cluster-label, text { font-family: Arial, sans-serif !important; }"}}%%
flowchart TB
    subgraph direct["Agent reads hello.txt itself"]
        direction LR
        native["Own system call"]
        os["Operating system enforcement<br/>Agent filesystem grants<br/>from box.toml"]
        refused["Refused<br/>No file contents returned"]
        native_result["Returns: Hello, Box!"]
        native -->|"file read"| os
        os -->|"No read grant"| refused
        os -->|"Read grant"| native_result
    end

    subgraph mediated["Agent asks Box to read hello.txt"]
        direction LR
        alias["Shell alias"]
        box["Broker routes to Strands Shell"]
        policy["Policy<br/>Dogwood decides fs:read"]
        result["Strands Shell reads the file<br/>Returns: Hello, Box!"]
        alias -->|"local socket"| box
        box -->|"request file read"| policy
        policy -->|"permit"| result
    end

    direct ~~~ mediated

    classDef actor fill:#FFFFFF,stroke:#9CAEBB,color:#172C38,stroke-width:1.5px,rx:8,ry:8;
    classDef enforcement fill:#EAF1FA,stroke:#406895,color:#183957,stroke-width:2px,rx:8,ry:8;
    classDef denied fill:#FCEEEB,stroke:#B64B39,color:#832D20,stroke-width:2px,rx:8,ry:8;
    classDef allowed fill:#E9F5EF,stroke:#38826A,color:#1E604B,stroke-width:2px,rx:8,ry:8;
    class native,alias,box actor;
    class os,policy enforcement;
    class refused denied;
    class native_result,result allowed;
```
 In the top row, only the agent's grants decide. In the bottom row, only the `fs:read` decision
does.

A policy permit doesn't let the agent read the file with its own system call. A `forbid` doesn't
take away a filesystem grant either, because no policy decision covers that access. Policy stays the
only authorizer, and operating system enforcement stays beneath it. See [the sandbox applies its
grants and evaluates no policy](decisions.md#containment-evaluates-no-policy).

A harness's built-in file tools need direct grants because they make their own system calls. Without
direct grants, an unmodified harness can't edit a file. See [direct reach is declared and
disclosed](decisions.md#direct-filesystem-reach-is-declared-and-disclosed).

## What a box guarantees

A box makes five guarantees:

- Before a process starts, Box reads `box.toml`, adds the system paths the process needs, and writes
  one set of sandbox grants. It runs no program to do this, and the grants never change while the
  box runs. See [fixed and built without running a
  program](decisions.md#containment-is-fixed-and-built-without-running-a-program).
- The launcher, `strands-box-contain-trampoline`, applies the sandbox to itself and then starts the
  configured program. See [one trampoline spawns every contained
  process](decisions.md#one-trampoline-spawns-every-contained-process). If that step fails or Box
  cannot confirm that the sandbox attached, the program doesn't start. There's no weaker fallback
  and no uncontained mode. See [every failed apply refuses the
  workload](decisions.md#every-failed-or-unsupported-apply-refuses-the-workload).
- A configuration starts with no filesystem grants and no network. A field the operator leaves out
  keeps the closed value. See [an omitted field keeps the closed
  default](decisions.md#the-closed-choice-is-the-default).
- Every descendant of a contained process inherits its sandbox restrictions. Replacing the program
  with another one preserves those restrictions. Nothing widens a box after it applies. See
  [children inherit the boundary](decisions.md#children-inherit-the-boundary).
  On Linux x86-64, Box permits both `fork` and `clone` for child-process creation.
  A child created with `fork` inherits the parent's syscall filters and namespaces,
  which define its isolated view of the system.
- The sandbox protects the operator's files, credentials, and network from what runs inside. It
  doesn't make the box's own contents confidential, and it doesn't govern code the agent writes and
  gets run somewhere else. See [the sandbox protects the surrounding
  system](decisions.md#box-protects-the-machine-not-the-box).

## Where a box's reach comes from

Box works out a box's reach in four steps:

1. Read the process specification from `box.toml`.
2. Add the runtime minimum, the system paths a process needs to start.
3. Add grants for the process's role as an agent, tool, or local MCP server. [The next
   section](#the-agents-box-and-leaf-boxes) describes these grants.
4. Apply the deny-only checks that refuse paths regardless of the preceding grants.

### The process specification

`[agent]` and each `[tool.<name>]` hold the same four fields, and a stdio `[mcp.<name>]` entry holds
the same four plus `network`. One translator turns each of them into a set of sandbox grants. See
[one process specification and one translator](decisions.md#one-process-spec-and-one-translator).

- `command` names the program and its fixed leading arguments.
- `workspace` names the starting directory. The process can enter it but cannot read it until a
  filesystem list grants that access.
- `env` supplies the process's environment variables. Only `HOME` and `PATH` come from the host OS's
  shell, unless `env` overrides them. Box adds its own names, including the proxy and certificate
  variables. `HOME` is the operator's own home unless `env.HOME` names another directory, and a home
  grants nothing either. See [`HOME` is the operator's own
  home](decisions.md#home-is-the-operators-and-the-workspace-is-entered). [`env`](../user/config.md)
  refuses four kinds of entry. A library caller can check one entry with `check_workload_env(name,
  value)`. It uses the same checks as `box.toml` loading, except that it cannot reject a `HOME` in
  or above `box_dir` without knowing `box_dir`. The error's `kind()` returns an `EnvRefusal`.
  `InvalidName` means the name is invalid. `SetByBox` identifies a name Box supplies. `LoadsCode`
  identifies a dynamic-loader variable whose name starts with `LD_` or `DYLD_`. Box rejects
  both families, so `LD_BIND_NOW` gets `LoadsCode` even though that variable need not load code. `NotAbsolute` identifies a relative `HOME` or `TMPDIR`. Callers can use these kinds to drop
  Box-supplied names and reject names that load code without copying Box's lists. This check does
  not cover a credential's `env://` name, for which Box also refuses `HOME` and `PATH`.
  `reserved_env(name)` returns the kind of a name Box reserves, as a `ReservedEnv`, or `None` for a
  name it leaves to the operator. `GatewayProxy` is a proxy name and `GatewayCaFile` a CA file name.
  Box sets both only in a process whose egress goes through the gateway, so a table with
  `contain_egress = false` may set them, and it needs a `read_file` entry for a CA file. `SetByBox`
  is `PWD`, `USER`, or an OTLP exporter name, which Box sets in every process. `LoadsCode` is a name
  that loads code before a program's first line, which a credential cannot take.

- `filesystem` lists name paths and their access modes. The agent takes nine: `read`, `write`,
  `read_file`, `write_file`, `list`, `metadata`, `exec`, `deny`, and `deny_write`. A tool and a
  local MCP server take the same
  lists without `metadata` and `exec`. A directory entry covers its tree, and a file
  entry is exact. `write` doesn't imply `read`.

On Linux, the trusted process prepares filesystem grants for each new sandbox launch.
It resolves permitted links first, then opens the resolved path without following links in any component. It keeps open references to the objects it approved and sends their recorded identities to the launcher.
The launcher reopens each grant's path and refuses a different object before applying the sandbox.

This check covers the handoff for one launch. It compares object identity, not file contents.
A replacement directory can be selected when grants are prepared for a later launch.
Configured tool commands and denied paths retain their separate identity checks.

### Script interpreter grants on Linux

Box reads a declared script's `#!` line before building its sandbox. It follows the named
interpreter and repeats when that interpreter is itself a script. For `env`, it follows both `env`
and the command that `env` selects.

On Linux, discovery checks each interpreter against the process's original filesystem grants. An
agent needs existing `exec` coverage. A declared tool or local server can use its own `read` or
`read_file` coverage, because those grants permit execution in its sandbox. Existing writable grants
also count where they permit execution and have the required read coverage. Tool and local-server
tables still refuse an `exec` list. A missing grant prevents launch, including when the interpreter
is under a system path.

Each check uses the file identity resolved from the script's path spelling. Explicit denials,
protected paths, and Box state remain outside the accepted grants. Discovery cannot use a grant
added for an earlier interpreter to authorize a later interpreter. A required spelling can expose
the same authorized file inside the sandbox without adding authority over another file.

A script a process creates at run time gets no discovery, and names its interpreter by the host's
spelling, such as `#!/bin/sh`. The Linux view copies each host link from a top-level name into
`/usr`, such as `/bin -> usr/bin`, and mounts every path written through such a link at its `/usr`
name, so a grant, loader bind, or refusal of `/bin/bash` sits at `/usr/bin/bash`. The kernel
then finds a granted `/usr/bin/sh` under `/bin/sh`. A link resolves only to paths the view binds,
so it adds no reach (`a_bin_sh_script_runs_through_the_hosts_bin_link`).

The Linux view also links `/dev/fd`, `/dev/stdin`, `/dev/stdout`, and `/dev/stderr` into the
view's own `/proc/self/fd`, as a host `/dev` does. Bash process substitution and tools that open a
stream by name need them. A refusal of `/dev` takes the place of all four links, and the workload
still starts. Each link names only the opening process's own descriptors, which `/proc/self/fd`
already reaches, so the links add no reach. Reopening a descriptor through a link gets what the file's permissions and mount allow, not
the descriptor's mode, so it cannot add write access to a read-only grant. A regular file the
launcher passed as standard input, output, or error is not behind a grant, so the workload can
reopen it for reading or writing: opening `/dev/stdout` truncates a file that output was redirected
to, and `/dev/stdin` can append to an input file, as `/proc/self/fd/0` to `2` already allow. Under
[native filesystem policy](../user/native-filesystem-policy.md), the broker resolves each forwarded
path without following magic links, so an open forwarded through one of these links still fails.

Box discovers shared-library dependencies from executable-file grants that existed before it
inspected the script. Preserving an interpreter's spelling adds no new source for dependency
discovery. A declared tool's readable interpreter can therefore need separate read grants for
non-system libraries. Interpreter admission alone does not guarantee that the program can start or
finish its work.

On macOS, Box grants a declared command's interpreter chain automatically. See [one exec rule per
grant](decisions.md#the-agent-gets-one-exec-rule-per-grant). On either platform, a workload-selected
program without a declared tool table needs existing `exec` coverage for its interpreter chain. The
[configuration reference](../user/config.md#script-commands-on-linux) shows interpreter grants and
the alternative of running a native interpreter with a readable script argument.

### The runtime minimum

Box adds the system paths a process needs to start. It uses an agent set and a toolchain set, and on
Linux a third set that holds resolver files. The agent set contains the null device, time zone data,
and system libraries. The toolchain set adds what a compiler or version control tool reads, such as
locale data, linker caches, and the certificate authority bundle. The agent gets only the agent set,
and a tool or a local MCP server gets the agent and toolchain sets. See [the runtime minimum is
three sets](decisions.md#the-runtime-minimum-is-two-sets-and-the-agent-takes-the-smaller-one). On
Linux, a tool or a local MCP server with `contain_egress = false` also gets the third set:
`/etc/resolv.conf`, `/etc/hosts`, and `/etc/nsswitch.conf`, the files the C library reads to resolve
a host name. That process connects from the surrounding OS's network namespace, so the C library
finds the same name servers and host names as a process outside the box. A process that uses the
gateway gets none of the three, because the gateway resolves names for it. On macOS, the same
process asks the system resolver through the `mDNSResponder` socket. A path the surrounding OS does
not have is left out. Each platform's paths are listed in
[`os-paths.macos.json`](../../crates/containment/src/containment-data/os-paths.macos.json) and
[`os-paths.linux.json`](../../crates/containment/src/containment-data/os-paths.linux.json).

### The floors

Box refuses some grants whatever the configuration says. See [the deny-only
floors](decisions.md#the-deny-only-floors-run-beneath-every-backend). The floors include:

- Box refuses a grant that encloses a credential store such as `~/.aws`, `~/.ssh`, a keychain, or a
  browser profile, and the box does not start. An operator can grant read or write access by naming
  the store itself or a path inside it. Box reports that grant at startup. See [one forbidden-path
  list](decisions.md#one-forbidden-path-list-and-each-row-states-its-rule). The stores are the
  fixed list named below. Box does not know every sensitive file that a program keeps, so a grant
  on a folder that holds one is accepted, and the operator is responsible for it
  ([the fixed list](../user/config.md#box-refuses-a-fixed-list-of-credential-stores)).
- Box refuses grants over the whole filesystem, every home, or system trees such as `/System` and
  `/etc`. It also refuses grants that reach the password database, `sudo` configuration, or machine
  keychains.
- An `exec` grant cannot name a setuid or setgid program.
- Grants cannot expose the box directory, which holds Box's own state.
- Grants cannot allow writes to the `box.toml` or policy loaded for this run, and their directories
  are cut out of any wider tree a grant names. Without this, a tool the agent runs could rewrite the
  policy for the next run. See [direct reach is declared and
  disclosed](decisions.md#direct-filesystem-reach-is-declared-and-disclosed).
- Box refuses direct writable grants that can overwrite a configured command or replace its path,
  including its symbolic-link route and enclosing directories. The check covers the agent, every
  tool, and every local MCP server. The program of a declared secret source gets the same check.
- Grants cannot reach a path that a declared secret source lists in `reads` or `deny`: the path,
  a path inside it, or a directory that holds it. A write grant also cannot reach the directory
  that holds a symbolic link on the way to one. Each sandbox also denies those paths. A
  credential store in those lists loses its exact-name exception.
- Box refuses writable grants that can change its executable, containment launcher, socket-alias
  image, or the macOS package launcher when present. This includes hard-link names, mounted aliases,
  and enclosing directories. The check covers every process's grants. See [installation
  integrity](binaries.md#trampoline---strands-box-contain-trampoline).

The credential store and system tree paths are listed in
[`forbidden-paths.json`](../../crates/containment/src/containment-data/forbidden-paths.json), one
list for every platform. The other floors depend on the run.

A library caller can check a path with `check_read_grant`. It uses the same function that checks a
`read` entry in `box.toml`. It refuses an absent path, a symbolic link to a directory or through a
linked folder, a noncanonical spelling, or
a path rejected by a deny-only check. It reports that a credential-store path needs an explicit
grant. The caller receives the decision without the underlying list, whose rows contain a class and
an `exact` or `overlap` rule.

The refusal's `kind()` returns a `GrantRefusal`: `NotAbsolute`, `Absent`, `Link`, `NotCanonical`,
`Forbidden`, or `Other`. `Forbidden` includes the class of the row that refused the path, such as
`SystemTree` for `/usr`. The credential-store check runs before the rows. A path enclosing a
credential store without naming it therefore returns `Other`, as do `/`, `/Users`, and the
operator's home. A read grant never returns `Forbidden` with `WholeFilesystem` or `CredentialStore`.
Callers can distinguish a `SystemTree` refusal without copying the rows.

### File attributes in a macOS write folder

A macOS write folder permits six operations: content writes, creation, unlinking, extended
attributes, mode changes, and time changes. `utimes` and `futimes` use the time operation.
`utimensat`, which `touch` uses, and `setattrlist` instead check the whole write family, so a write
folder refuses them. Ordinary writes do not need changes to flags, ownership, or access control
lists, and the folder withholds those operations.

The `file-attributes` switch grants the whole write family for the folder. It then denies the four
members the folder withholds: flags, owner, access control list, and Finder information. The set-ID
operation and mounts are outside that family, so the grant does not cover them. `chmod` still cannot
set a set-ID bit. The switch also preserves the folder's unlink and create denials and its refusal
of executable mappings. The protection rules render after the grant, so every protection and refusal
still takes precedence.

However, `setattrlist` changes times, mode, group, owner, and access control lists through the same
family check. No rule distinguishes those changes. The switch therefore lets `touch` work, but also
lets `setattrlist` change a set-user-ID bit, group, or access control list. It can change the owner
as far as the ownership check permits. The separate `chflags`, `chown`, `acl_set_file`, and Finder
information operations remain refused. [File attributes on
macOS](../user/security.md#file-attributes-on-macos) explains the operator's residual risk, and [the
decision](decisions.md#a-write-root-sets-file-attributes-only-when-selected) records the reason for
the switch.

Linux renders nothing for this switch.

### File watching on macOS

FSEvents is unavailable unless the operator selects `file-watching` for that process.
The selection adds one Mach lookup grant for `com.apple.FSEvents`.
It changes no direct filesystem grant and adds no other service lookup.
The agent, each tool, and each local MCP server select it independently.
Descendants running within that sandbox receive the same service access.
Linux ignores this selection.

We make this access [an explicit process choice](decisions.md#file-watching-requires-explicit-acceptance-of-metadata-disclosure)
because permitting the service does not constrain its subscriptions to declared filesystem grants.
FSEvents can disclose denied names and event metadata for removed or renamed paths and some historical paths.
An ancestor subscription can extend that disclosure outside the workspace.
FSEvents also discloses the host-wide event count and each volume's history identifier.
The event stream bypasses `fs:*` policy decisions, including experimental native filesystem mediation.
Direct content and write checks still apply, except that a root process can delete any volume's event history.
They do not provide filename or activity confidentiality through this service.
The [configuration reference](../user/config.md#file-watching) gives the option and its startup disclosure.

### Mach services on macOS

A tool or local MCP server's profile allows no Mach registration and no lookup beyond the services
Box adds itself. A `[tool.<name>.mach]` or `[mcp.<name>.mach]` table adds one
`(allow mach-register ...)` or `(allow mach-lookup ...)` rule per entry, with a `global-name`
filter for an exact name or a `global-name-prefix` filter for an entry ending in `*`. It changes no
filesystem, network, or other service rule, and the agent's profile never carries one.

The grant is per process because a service name is a channel out of the sandbox: a lookup reaches
whoever registered the name, inside the box or not, and policy does not judge the messages. A
register reaches the operator's whole bootstrap namespace. A process holding a prefix grant can take
every name under it before a host program does, and so stop that program starting while the box
runs; launchd limits how many names one process holds, not which ones. The
containment crate validates each name when the grant is built and again when the trampoline loads
the config. It refuses a bare `*`, a prefix of fewer than two segments, any character outside
`[A-Za-z0-9._-]`, and any entry that could match a `com.apple.` name, in any letter case. Apple's
services reach the clipboard, the keychain, and app launch. Linux ignores the table.
The [configuration reference](../user/config.md#mach-services) gives the table and its startup disclosure.

### Linux root sandbox launches

Linux accepts sandbox directory write grants from root and non-root launchers.
Each write grant requires covering read access and passes the protected-path checks.
Box clears every capability set before the workload starts and retains the filesystem and syscall restrictions.
Existing-file write grants permit writes to their named files, and `/tmp` provides private writable storage.

A Linux sandbox workload keeps the launcher's underlying file identity after Box removes its capabilities.
A root launch can create root-owned files and symbolic links inside explicitly granted directories.
The sandbox grants bound the workload's own filesystem access.
They do not bound a separate program that later acts on those entries with its own authority.
[A direct write grant can alter inputs another process reads](decisions.md#a-direct-grant-replaces-the-policy-decision).

*Figure 1: Root-owned output and filesystem reach. A root workload can write to a directory with
covering read and write grants. Its sandbox still refuses access to a file that no grant exposes.
A separate program outside Box uses its own permissions when it reads the output or accesses other files.*

![Inside the surrounding operating system, a Linux sandbox contains a root workload with cleared capabilities. A write grant connects the workload to root-owned output in a directory with read and write grants. A separate program outside Box later reads that output. A red dashed path shows refused workload reads and writes to a file outside its grants. A separate path lets the other program access that file only if its own permissions allow it.](images/linux-root-write-grants.png)

[Editable diagram source](images/linux-root-write-grants.drawio).

Shell and Python filesystem requests run in the box's trusted process under policy and reach checks.
Permitted file creation retains that process's file identity.
Those checks govern the requested operation, not later actions by a separate program.

macOS also retains root file creation inside granted directories.
Seatbelt path denials govern the sandboxed process's own access.

### Linux incoming mounts

Box launches build a private filesystem view except at explicitly selected
`filesystem.receive_mounts` directories. At those directories, Box establishes a one-way receiving
connection before the process starts. Linux propagates later mounts directly; no background watcher,
copy of file contents, or Runtime readiness handshake is involved. See
[the configuration reference](../user/config.md#incoming-mount-declarations) for the permission contract.

The Linux mount planner receives each selected storage directory through `ContainmentConfig`. Each directory must already be a dedicated mount point with an upstream
connection. This implementation pins and verifies each selected mount by its own mount ID.
A shared parent alone cannot satisfy that check. This is a planner requirement, not a Linux
limitation on receiving mounts beneath an ordinary directory. The internal planner requires
covering writable and executable grants and rejects intersecting protected paths; these checks
do not replace Core's per-process permission checks.

During setup, this path keeps sources attached, binds the selected subtrees into the sandbox,
and makes unrelated mounts private. A bind makes the same filesystem visible at another path;
it does not copy file contents. Source identity and child-mount checks reject a changed source
or an incomplete bind. An unbindable child, which Linux omits from recursive binds, causes
startup refusal. A source that changes during setup can require a startup retry. Checks after
the root switch verify that each selected directory remains connected and unrelated paths do not.

Setup preserves existing source restrictions within selected storage. Ordinary parent and
sibling grants must still provide their requested permissions; Box refuses startup if they
cannot. Shared mount-table parsing and descriptor-based mount identity checks support both
ordinary grants and selected storage.

Future mounts retain the trusted publisher's
options and contents: Box does not add read-only, `noexec`, `nosuid`, or `nodev` restrictions to
those arrivals. These options respectively block writes, executable file mappings, privilege
gains through executable file attributes, and device-node use. Core's per-process checks
are described below. Omitting the selection leaves ordinary launches unchanged.

### Core validation of incoming mount selections

Core checks the directories in one process's `filesystem.receive_mounts`
selection. It runs during run-wide judgment and again when translating an agent, configured tool,
or local MCP server's launch. The agent must grant the whole directory read, write, and execute
access. A tool or local MCP server must grant read and write access; its existing execution rules
already cover those grants. A covering parent grant is sufficient. Child and exact-file grants are not.
Provider read-only or execution restrictions do not reduce these configuration requirements.

The checker rejects overlapping selections and any intersection with a denied path, a write-protected
path, Box's state directory, or loaded authority sources. Restrictions on absent descendants also
cause rejection. Existing configured-command and installed-program protections still run. The
native filesystem policy cannot be combined with a nonempty selection. No mount feature flag is
required on Linux. macOS rejects declarations through its existing configuration checks.

Each selected directory stays open while the checker compares permissions and protected paths.
Coverage and identity comparisons follow parent directories from this open object, rather than
reopening the selected pathname. Path comparisons also preserve restrictions on future descendants.
These checks visit permission paths and their ancestors; they do not list all storage contents.
Existing command-alias scans retain their separate behavior.

The translated boundary passes each already-open directory to
`ContainmentConfig::receive_mounts_from`. This method records its canonical path and mandatory object
identity separately from access grants. Core retains the open object through launch; the serialized
configuration cannot silently adopt another directory at the same pathname. The existing opened
configuration file and digest bind the handoff to the bytes Core prepared.

The trampoline loads the configuration and checks each identity again. The Linux planner checks
the selected directory against the lowered grants, then captures the corresponding mount in its
current namespace. It retains the existing mount-ID and connection checks before and after setup.
The setup process releases its pins through the existing cleanup before workload execution; the
workload gains no source descriptor. Core retains its own approved objects through launch. A failed
check prevents that process from running.

The startup disclosure names each selected path and its whole-directory permission contract.
On-demand local MCP servers are disclosed before the agent starts and again when the server starts.

### Linux filesystem metadata

After execution, Linux workloads can use `statfs` to identify the filesystem behind an absolute path in their sandbox view.
The result preserves the filesystem type, block and fragment sizes, maximum filename length, and mount flags.
Box returns zero for capacity, free space, inode counts, filesystem identifiers, and reserved bytes.
Programs can select database behavior for network filesystems without reading surrounding-OS storage usage.
Programs that need actual free-space counts cannot obtain them through this query.
Relative paths return `EOPNOTSUPP`, and `fstatfs` remains denied.

A seccomp notification sends each query to the existing launcher outside the workload's PID namespace.
The launcher copies the pathname and pins the requesting process's root through a private procfs descriptor.
It resolves the copied path with `openat2` and `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`, then queries the pinned result.
Ungranted files remain absent, and read-only binds remain read-only.
The launcher writes only the sanitized bytes with `process_vm_writev`, which rejects read-only output mappings.
It never asks the kernel to continue the original `statfs` call.

*Figure 1: A filesystem query during Codex startup. Box writes filtered information into Codex's output buffer. A separate status reply completes the paused call.*

![Codex requests filesystem information from Linux. The kernel pauses the call and notifies the Box launcher. The launcher resolves the path within Codex's filesystem view and queries the resolved filesystem. It writes filtered information into Codex's output buffer: filesystem type, block and fragment sizes, filename limit, and mount flags retain their actual values; capacity, free space, file counts, filesystem identifier, and reserved bytes are zero. A separate success reply tells Linux to complete the call. The original statfs call does not run.](images/statfs-query-flow.png)

The [editable diagram](images/statfs-query-flow.drawio) contains the same query flow.

The launcher retains only `CAP_SYS_PTRACE` within this sandbox's private user namespace.
Its bounding, inheritable, and ambient capability sets are empty, and it sets `no_new_privs` and becomes non-dumpable.
The kernel's capability checks prevent this authority from accessing process memory in surrounding-OS user namespaces.
The namespace reaper and workload retain their existing capability removal.
Program execution establishes the workload's memory in the sandbox user namespace.
Direct `Containment::apply` callers that continue without execution can retain memory owned by an ancestor user namespace, so the query can be refused.
Box preserves this refusal rather than weakening process-memory checks.
Hosts that prohibit process-memory access can also refuse these queries.

The workload installs the notification filter and transfers its listener before its final syscall restrictions and execution.
A failed handoff prevents execution.
After a fatal service error, the launcher exits; the reaper's existing parent-death signal terminates the namespace.
Request validation rejects canceled notifications, but does not make a numeric process identifier an atomic lifetime reference.
The kernel's user-namespace checks independently restrict memory access, and both trusted launcher processes are excluded as query targets.
Filesystem lookup and statistics can block in the kernel, which can delay launcher exit handling.

### Linux file permission changes

A writable Linux bind shares the underlying file with the surrounding OS. The mount's `nosuid`
option prevents set-user-ID and set-group-ID bits from changing process identity when a file runs;
it does not prevent them from being stored on that file.

The syscall restriction filter rejects either bit in `fchmod`, `fchmodat`, and `fchmodat2`. It also
rejects either bit in `mkdirat` and in the creation mode of `openat` when `O_CREAT` or `O_TMPFILE`
is present. On x86-64, the same restrictions apply to `chmod` and `mkdir`. Their mode is the
second argument; the `*at` calls take it in the third argument. The same creation checks apply to
x86-64 `open`, whose flags and mode precede their `openat` positions by one argument. The filter
checks the low 32 bits that the kernel uses. An `open` or `openat` call without creation flags
ignores the mode argument, so that unused argument does not cause a refusal. The permit filter
continues to exclude ownership-changing calls, `openat2`, and `mknodat`. Ordinary writes and
permitted compiler output remain available. Executable-bit changes require a requested mode without
either special bit.

These checks govern requested modes. A pre-existing set-group-ID directory can still pass its group
and directory inheritance bit to new subdirectories. The filter does not remove existing bits or
change the surrounding OS's directory inheritance rules. It cannot distinguish keeping an existing
bit from adding one: both requests fail if the requested mode contains either bit. A request that
clears both bits can succeed. GNU `chmod` can preserve a directory's inherited group bit when
changing ordinary permissions, so those commands can fail even when they add no special bit.
`permission_changes_refuse_existing_special_bits_unless_cleared` checks inherited directories,
existing special-bit files, refused requests that preserve the bits, and successful requests that
clear them.

### What a process sees of other processes on macOS

Every macOS sandbox hides other processes. The agent, each tool, and each local MCP server get the
same two rules:

- A process can read all of its own process information.
- A process can read `proc_pidinfo` information about its direct children. Only that one operation
  is allowed. A harness such as Kiro CLI uses it to watch the programs it runs.

A process still can't read the information of its parent, a sibling, or any other process on the
machine. That includes the `strands-box run` process that started the box.

Signals follow the same restriction. A process can signal a child it started, so a harness can stop
a program it no longer needs. It can't signal any other process, including the `strands-box run`
process. A child runs under the same sandbox as its parent, so a signal gives no new reach. The
rules are in [`seatbelt-agent.sb`](../../crates/containment/src/backend/macos/seatbelt-agent.sb).
`CN-I-03` checks that a process in a box can read information about its own child and signal it. It
also checks that the process cannot read its parent's information or signal another process. A
control outside the box confirms that the sandbox causes these refusals.

### How you check a box's reach

Direct access through a filesystem grant produces no policy decision or per-access record. See [a
direct grant replaces the policy
decision](decisions.md#a-direct-grant-replaces-the-policy-decision). So when the run starts, Box
prints every grant for the agent and for each declared tool on stderr, including the system paths it
added. Read that report before you trust a run.

The report leaves out two things, so check them in `box.toml`:

- Check a local MCP server's grants in its `[mcp.<name>.filesystem]` table.
- A program with no tool table has file grants reported under `[agent]`. The report omits its
  sandbox's additional access.

<a id="dependency-read-startup-design"></a>
### Dependency-read startup design

On macOS and Linux, Box discovers dependencies automatically and checks their read grants before
starting the affected workload. If a required Read grant is missing, startup fails with guidance for
adding the missing entries.

The [read-derivation
decision](decisions.md#box-derives-a-read-closure-and-refuses-to-derive-an-exec-closure) keeps
discovery automatic but restricts a branch when the workload can change its executable, a library,
or a resolution path. This includes replacement through writable parents, symbolic links, and hard
links. A hard link is another name for the same file. A write grant on either name can change its
contents. If any directory is writable, Box restricts files with multiple hard links because their
other names can be inside that directory. This conservative check can require Read entries even when
every current link is outside the writable directories. The restriction follows dependencies of
dependencies, even when a later library is not writable. Existing content-read grants or existing
trusted system-library allowances must cover reads on that branch. Write, Exec, metadata, and
directory-listing permissions do not substitute for content Read on macOS.

The workload's write reach is every process table's `write` and `write_file` entries, not one
table's own. The agent, its tools, and its local MCP servers are one workload, and any of them can
have changed a library or a link on the way to one before another starts, in this run or an
earlier one. `strands-box` states each other table's write grants to containment, which grant the
receiving process nothing and restrict a branch they reach. For the agent, startup fails. For a
tool or a server, the box starts and the tool or server is refused when it starts. The refusal
lists the other tables' write grants that hold a named file, each beside its table, or all of them
when none does, as when a link or a second name leads there. A multiply linked file is restricted by another
table's write directory only on the same filesystem, since a hard link cannot cross one. A tool's or a server's grants therefore give the agent's
sandbox no access, and can only add this restriction to it.

A directory that another table keeps from itself with `deny_write`, or with `deny` on a real
directory, is stated beside that table's write grant and is not counted as written, so a program
the operator placed there keeps its automatic reads. Two limits remain. A `deny` or `deny_write`
entry on a single file is not subtracted, so a library no process can change can still need a
Read entry. The Strands Shell and Monty write where policy permits, which no table's list states. The Linux execution check below also judges a
process's own write grants only.

Linux also checks execution authority for each writable dependency, including the program's native
loader. It refuses automatic executable access unless an explicit Exec grant covers the dependency
or the workload has broad execution permission. This check applies inside system-library directories
too. The hard-link execution check excludes an inode only when ownership, permissions, and an
effective-credential write check exclude workload writes through those aliases. The writable
directory must contain no nested mounts. A shared mount uses the same ownership rules for the source
and any alias. Different mounts qualify only when neither remaps ownership and both use recognized
local filesystems. This check recognizes ext2, ext3, ext4, XFS, Btrfs, tmpfs, and ramfs across mount
boundaries. Other filesystem types and unknown permission or mount information remain restricted.
This can require execution authority even when every current link is outside the writable
directories. A read-only file owned by the workload remains restricted because its owner can change
its permissions. These exceptions affect execution admission only; the conservative dependency-read
checks above remain unchanged. Read access cannot authorize execution of writable bytes. An
immutable dependency of a writable program retains its existing read checks without an additional
Exec requirement.

Discovery grants a dependency only as a shared library. Linux requires a 64-bit little-endian ELF
header of type `ET_DYN` whose `DT_FLAGS_1` does not carry `DF_1_PIE`, since a position-independent
executable has that type too and the loader refuses to load one, and macOS requires a 64-bit Mach-O header of type `MH_DYLIB`, in a universal
file or alone. Box refuses startup for any other file that a library list, a search path, or a Linux
program's interpreter entry resolves to, including a file that a Read grant reaches. The search
follows the platform loader in what it passes over: a Linux search skips an ELF of another word
size, and a macOS run-path search skips a file that is not a dynamic library. To do so, the search
reads the header of each candidate before the floor and denial checks run; it learns only whether
the candidate is such a file, which decides the candidate it names. The executable itself is
exempt, so a script or a static binary still starts. The refusal reads the header of the file it
has opened for the grant, after the read checks above pass. It does not validate the remaining
contents, and it accepts a library for another processor architecture.

A dependency reached through a symbolic link is judged as the file the link resolves to, so a
library directory filled with links into per-package directories keeps its automatic reads. Who can
change such a link is covered by the write reach above. On a restricted branch, the missing-read
report above takes precedence over the shared-library refusal.

A read-only dependency mount does not freeze the file's contents through another writable mount. The
retained descriptor fixes the file identity, while the execution check prevents implicit admission
of workload-modifiable libraries. Explicit Exec and Write overlap retains its warning and permitted
behavior.

For a required dependency identified during `box run` startup, missing Read coverage prevents the
affected workload from starting. The command returns an error. The report groups files by their
resolved path and names each requesting executable or library. It tells the operator to append
missing paths to the existing `read_file` list. Existing entries remain necessary. The operator
reviews the suggestion and changes the configuration; Box does not edit it automatically. Explicit
denials and protected-path refusals remain separate errors without suggestions to override them.

For example, a writable program can need two libraries outside its readable project. The startup
error includes the following guidance, with shortened paths for this example:

```text
2 dependencies lack read access; no filesystem grant reaches them.
A writable dependency chain cannot add these reads.

Dependency: "/opt/vendor/libcodec.dylib"
Requested by: {"/demo/project/bin/app"}

Dependency: "/opt/vendor/libstorage.dylib"
Requested by: {"/demo/project/bin/app"}

Keep existing filesystem entries. Append these paths to read_file in the affected process's filesystem table:
  "/opt/vendor/libcodec.dylib",
  "/opt/vendor/libstorage.dylib",
Each added entry permits reading the file's contents. Review it before granting access.
Discovery stopped at unreadable dependencies; more may appear after retry.
No configuration files changed.
```
 For example, update an existing list as follows:

```toml
# Before
[agent.filesystem]
read_file = ["/demo/config/settings.json"]
```

```toml
# After
[agent.filesystem]
read_file = [
  "/demo/config/settings.json",
  "/opt/vendor/libcodec.dylib",
  "/opt/vendor/libstorage.dylib",
]
```
 The example retains an existing settings-file entry and adds two library entries. A library already
covered by an existing Read entry needs no individual entry. The report uses canonical paths and
escaped file names. It suggests individual files, not wider directory grants. If a path cannot be
represented in the configuration, the report says so. The [configuration
reference](../user/config.md) defines the existing Read lists.

Discovery continues through other permitted branches. It does not inspect refused files to complete
the report. The report states when the walk stops at an inaccessible dependency or its diagnostic
limit. Additional dependencies can appear after the operator grants access and retries. Libraries
selected by application code after startup are outside this static discovery guarantee. An absent
weak dependency remains optional. A present weak dependency still needs read coverage on a
restricted branch.

Box continues to derive reads automatically for chains without writable paths or unresolved
hard-link aliases. Automatic discovery does not establish that those files came from a trusted
source. Programs from earlier runs can remain outside this restriction after their files become
read-only. For writable chains, package changes can require new Read entries, while directory Read
entries expose more contents than exact-file entries. Production acceptance still requires
refusal-before-launch tests, permitted build controls, and platform-specific path-replacement tests.

<a id="the-agents-box-and-leaf-boxes"></a>
## The agent's sandbox and the sandboxes for tools and local MCP servers

Box contains three kinds of process:

- The agent runs in the agent's sandbox.
- Each tool runs in its own sandbox.
- Each local MCP server runs in its own sandbox.

All three come from the same specification and translator, so they share everything above. They
differ in how they start and in what the translator adds for each role. The [table at the end of
this section](#side-by-side) compares them.

<a id="the-agents-box"></a>
### The agent's sandbox

The agent's sandbox starts when the run starts. No policy decision admits it, and it runs model
output for the whole run.

It's the narrowest sandbox. The agent can run its own `command` and each program its `exec` list
names, and nothing else. It can't run or load a file it can write as code, unless the operator lists
the same path under both `exec` and `write`, which Box warns about and allows. See [one exec rule
per grant](decisions.md#the-agent-gets-one-exec-rule-per-grant). It can't learn that an ungranted
path under the home exists unless its `metadata` list names it.

Only the agent's sandbox has aliases and a rule allowing connections to its broker socket.

<a id="a-tools-leaf-box"></a>
### A tool's sandbox

A tool is a program on the surrounding OS that Strands Shell starts for the agent, such as `git` or
`cargo`. It starts only when a `shell:spawn` permit admits it. Each admitted launch gets its own
sandbox, which ends when the program does. See [a tool's sandbox reuses the policy engine of the
box's trusted process](decisions.md#a-host-binary-runs-in-a-contained-leaf-box).

Box resolves every configured tool command before the workload starts and keeps an open handle to
its file. Tool selection uses this startup identity, and the launcher checks the identity before
execution. A hard link is another name for the same file. A write through either name changes the
command's contents. Box accepts multiple names when ownership and access checks rule out operator
writes through every name, such as for a root-owned system program.

On macOS and Linux, Box can also accept a command with multiple hard links that the operator can
write. Before the workload starts, Box scans the declared writable directories of the agent,
every tool, and every local MCP server, including subdirectories excluded by `deny`.
The scan must finish without finding a hard-link name for the command. Each tree has one
30-second inspection budget, shared across its recursive calls, and a depth limit of 128
directory levels. An unreadable entry, expired budget, or excessive depth prevents startup.
Box checks elapsed time between filesystem calls and before accepting completion; it cannot
interrupt a blocked filesystem call. Separate trees receive separate budgets, so this does
not bound total startup time. The command's own path, its symbolic-link routes, and their
enclosing directories must remain outside writable grants.

Before each launch, a command with multiple hard links must retain its link count, owner, group,
and mode. Box also repeats the write-access check for a command admitted through ownership and
access checks.

[Tool grammars](../user/config.md#toolnamegrammar) do not require a single hard link.
They bind the executable file and the called name; other names follow the
[`shell:spawn`](../user/shell.md#shellspawn) rules.

An identity check detects replacement, but an in-place overwrite keeps the same identity. Direct
writable-grant refusals and the broker's mutation checks protect the program's contents.

On macOS, Seatbelt refuses a new hard link or a rename when its source lies outside the process's
write grants. Creating a symbolic link does not grant write access to its target.

On Linux, command paths stay on read-only mounts. Distinct writable grant targets use separate
bind mounts, even when their files share one filesystem. The kernel refuses hard links and
renames across those mount boundaries. Native programs can create hard links within one writable
mount. A write through a symbolic link still meets the target mount's restrictions.

For commands admitted through scanning, the broker inspects directories before changing them.
It refuses the change if a directory contains one of their hard-link names or the scan cannot
finish within the same inspection limits.

This protection covers the program in element 0 of
`[tool.<name>] command`. Libraries, plugins, and scripts named only in arguments still follow
their own access checks. The file handle does not freeze bytes against changes by other processes
in the surrounding OS.

The agent holds no descriptor of a file that its launcher redirected a standard stream to. A
descriptor brings the mount and the access it was opened with, which no grant of the agent's
describes. So when a standard stream is a regular file, the box's trusted process keeps the file,
gives the agent a pipe, and copies between the two
(`the_agent_holds_pipes_that_change_nothing_about_the_files`). The copy moves the bytes unchanged,
by whole lines where it can, and makes no policy decision. Box refuses to start when a standard
stream is a directory, because a directory's descriptor reaches the paths below and above it. The
agent keeps the launcher's own descriptor for a terminal, a pipe, a socket, or a device such as
`/dev/null`, so supplying one of those still carries that object into the sandbox. See [redirected
input and output](../user/config.md#redirected-input-and-output) for what a program notices.

After Box authorizes a tool launch, the tool makes its own system calls, which its sandbox
restricts. Opening a file produces no `fs:*` decision, and its children raise no decisions of
their own. See [a tool reaches only what its own lists
name](decisions.md#a-tool-reaches-only-the-paths-its-own-lists-name).

A tool's sandbox grants more access than the agent's. A toolchain needs to run helpers that cannot
all be listed before startup, load its build output, and check for optional configuration files
under the home. On macOS, it has the following access:

- It can run any helper program without an exec rule for each one. See [a tool or MCP server runs
  its whole toolchain](decisions.md#a-leaf-runs-its-whole-toolchain-and-loads-what-it-builds).
- It can load files in its own writable grants as code. It cannot do so elsewhere in the home,
  system directories, or box state.
- It can test existence and read metadata across the home, so a probe for `~/.gitconfig` can report
  "not found". Contents stay behind its `read` grants, and the box directory and credential stores
  stay hidden. See [a tool or MCP server discovers existence and
  metadata](decisions.md#a-leaf-discovers-existence-and-metadata-content-stays-gated).
- It receives both the agent and toolchain runtime sets.
- It can read the `net.*` system settings and use a routing socket at startup. A bundled JavaScript
  runtime needs these to list network interfaces. Neither is outbound network access. The account
  lookup the same runtime needs is granted to the agent too. See [startup runtime
  services](decisions.md#a-leaf-reaches-the-host-startup-runtime-services).
- It can read the macOS version, which Chromium reads at startup. The memory size Chromium also
  reads is granted to the agent too. [How the profile for a tool or local MCP server
  differs](macos-enforcement.md#how-a-leaf-boxs-profile-differs) states what that reaches.
  Chromium's Mach names come from the tool's [`mach` table](#mach-services-on-macos), not from
  this grant.

That's also why a `[tool.<name>.filesystem]` table holds six lists: `read`, `write`, `read_file`,
`write_file`, `list`, and `deny`. Box refuses `exec` and `metadata` there, because the tool's
sandbox already has both.

A tool's sandbox has no route back to its own box. Box takes the alias directory off its `PATH`,
hides the box directory that holds the aliases, and gives it no connect rule for the broker's
socket. A tool can't ask Box to start another program in a sandbox of its own, or ask Strands Shell
to act for the agent. What comes back is its output and its exit status. Its network traffic goes
through the egress gateway, unless its `[tool.<name>.network]` table sets `contain_egress = false`.
That gives the tool direct network access with the arguments the agent passes, and removes gateway
checks, credential injection, and traffic records for it. See [native egress is an operator-declared
exception to the gateway](decisions.md#native-egress-is-an-operator-declared-leaf-escape).

Another box's broker socket can remain reachable beneath a writable directory. Apply the [placement
and access guidance](../user/config.md#protect-other-boxes) to other boxes.

<a id="local-mcp-servers"></a>
### A local MCP server's sandbox

A local MCP server that talks over standard input and output runs in its own sandbox too, even when
the operator gives it no grants. See [a stdio MCP server runs
contained](decisions.md#a-stdio-mcp-server-runs-contained). A `shell:spawn` decision controls
whether it starts, and each tool call then passes through the broker for a policy decision. Inside
its sandbox, the server's own file operations raise no policy decision. Its
`[mcp.<name>.filesystem]` table takes six lists, as a tool's does, and refuses `metadata` and
`exec`.

Box refuses to start when a write grant covers the server's program, or the place where a missing
program would appear, because a process that can write there chooses what the server runs. A symbolic
link on the way counts where the link is. A `deny_write` or `deny` directory of the table that has
the grant lifts the refusal for what lies below it. When a
[tool grammar](decisions.md#a-tool-grammar-binds-on-the-program-file-and-the-called-name) has the name
of a missing program, Box starts, because the grammar checks each later file there against its own
program. A process that can write there can still swap the file between that check and the start. Box
doesn't search for hard links of the program, and without such a grammar it doesn't pin the program's
identity as it does for a tool.

The startup report omits a local MCP server's grants. Check its `[mcp.<name>.filesystem]` table
before allowing it to start.

A local MCP server can also bypass the gateway by setting `contain_egress = false` in
`[mcp.<name>.network]`, which gives the server direct network access and removes gateway checks,
credential injection, and traffic records for it. The agent, and every tool or local MCP server that
doesn't set it, keep the gateway.

[MCP](mcp.md) explains how Box starts a server, generates its policy actions, and decides calls.

### A program with no tool table

A program doesn't need a `[tool.<name>]` table to run. If `shell:spawn` permits a program that no
table names, and it lies under one of the agent's `exec` entries, Box runs it in a tool's sandbox,
with the agent's `filesystem` lists, `env`, and `workspace`, plus the additional access granted to a
tool's sandbox. Give a tool its own table when it should reach less than the agent does.

<a id="side-by-side"></a>
### Side by side

| | Agent's sandbox | Tool's sandbox | Local MCP server's sandbox |
|---|---|---|---|
| Starts | When the run starts | On a `shell:spawn` permit, one sandbox per launch | On a `shell:spawn` permit |
| Configured by | `[agent]` | `[tool.<name>]`; see note | `[mcp.<name>]` |
| `filesystem` lists | All eight: `read`, `write`, `read_file`, `write_file`, `list`, `metadata`, `exec`, `deny` | Six: the agent's eight minus `metadata` and `exec` | Six, like a tool |
| Program execution | Its `command` and each `exec` entry | Any helper, on macOS | Any helper, on macOS |
| Run or load writable files as code | Only where `exec` and `write` overlap; Box warns | Its own writable grants, on macOS | Its own writable grants, on macOS |
| Existence and metadata under the home | Only where a list names the path | Across the home on macOS, minus the box directory and credential stores | Same as a tool |
| System paths | The agent set | The agent and toolchain sets, and on Linux the resolver files with `contain_egress = false` | Same as a tool |
| Route back to Box | Aliases and the broker socket | None | None |
| Network | Through the egress gateway | The gateway, unless `contain_egress = false` | The gateway, unless `contain_egress = false` |
| In the startup report | Yes | Yes | No |

A program with no tool table runs in a tool's sandbox with the agent's specification. Its file
grants appear in the report under `[agent]`, and its extra sandbox reach doesn't.

<a id="why-the-agent-doesnt-inherit-a-leafs-reach"></a>
### Why the agent doesn't inherit a tool's or server's reach

A tool's wider grants do not establish that the same grants are safe for the agent. The two
sandboxes differ in how they start and how they reach Box:

- The operator's `shell:spawn` permits decide which programs can start, and each decision admits one
  launch of one program. The agent's sandbox exists from the start of the run and runs model output
  for all of it.
- A tool's or server's sandbox holds no alias and has no route to its own box's broker. The agent
  holds both, so whatever it can do with its own system calls, it can combine with every request it
  makes through Strands Shell, Monty, and the MCP servers.

We limit each set of grants to what its process needs. A harness reads its own configuration and
talks to a model. It never uses a toolchain's reach. An attacker who controls the agent would. When
a harness does need part of that wider reach to start, moving it to the agent needs its own decision
entry: what the harness needs, what else the grant allows, and which tests pin the rest of the
boundary.

<a id="process-and-memory-limits"></a>
## Process and memory limits on Linux

`[limits]` `processes`, `memory`, and `cpu` cap how much the box's workload uses, where every other part of
containment limits what it reaches. Box creates one cgroup v2 for the box before anything contained
starts, and every contained launch joins it: the agent, each tool, and each local MCP server. The
trampoline's launch joins in the child, before `exec`, so the program's first instruction already
runs inside the cap. Linux checks `pids.max` when a process is created, not when one moves in, so
the child then reads `pids.current`, which counts it, and fails the spawn with `EAGAIN` when that is
above `pids.max`. Of launches that race for the last free slot, at most one sees a count within
the cap, and all of them can be refused. A refused child stays a member until it exits, so the cgroup can hold one process over its cap
for each launch being refused; the workload's own starts meet the kernel's check. Creating the child
directly in the cgroup, with `clone3` and `CLONE_INTO_CGROUP`, would close that window, at the cost
of a launcher Box writes itself instead of the standard library's. Descendants land in the same cgroup, and the workload can't move itself out
through the kernel or a service manager: in a box with a cap, Box refuses a `write` grant on
`/sys/fs/cgroup`, and any grant on the user's runtime directory `/run/user/<uid>`, where the user's
service manager and the sockets it starts programs behind live, which would start a process outside
the box's cgroup. For a box run as root it also refuses the system manager's sockets. A read-only
grant is enough to connect to a socket, so these refusals cover every grant except a deny and the
directory's own entry. A sandbox can't mount a cgroup file system. A grant on another daemon's socket,
such as Docker's, is outside this check: that daemon starts what it is asked to outside the cap.

| Kernel setting | Set from | What it does |
|---|---|---|
| `pids.max` | `processes` | At the cap, the next process or thread start fails, and Box refuses a launch. Nothing is killed. |
| `memory.max` | `memory` | At the cap, the kernel ends the workload. |
| `memory.swap.max = 0` | Box | The workload can't pass the cap through swap. |
| `memory.oom.group = 1` | Box | The kernel ends the whole workload together, not one process it picks. |
| `memory.high` | `memory_soft` of `memory`; `max` when unset or `"100%"` | Above it, the kernel slows the workload to reclaim memory before the cap. |
| `cpu.max` | `cpu` | The workload's processes together get that much CPU time per 100 ms period; at the cap they pause. |

The trusted process stays outside the cgroup, so a workload at its cap can't stop the process that
decides policy and reports what happened. After the workload ends, Box reads the cgroup's events and
says which cap it reached, then removes the cgroup. The trusted process holds Strands Shell and
Monty, so these caps don't bound them. See [Strands Shell and Monty](#strands-shell-and-monty).

Box creates the cgroup as `strands-box-<pid>` directly under the `user@<uid>.service` cgroup that
systemd delegates to the user, and it requires its own process to sit below that cgroup. Writing a
process into a cgroup needs write access to the common ancestor of where it is and where it goes,
so a session outside the delegated subtree can't use it itself. An SSH login starts the box in a
login session there, so before anything contained starts, the trusted process asks the user's systemd, once,
over the user bus at `/run/user/<uid>/bus`, to move it into a delegated transient scope, and it
writes no cap until it reads that placement back from `/proc/self/cgroup`. It derives the bus path
from its own user id, never from an inherited variable. The workload never reaches that bus: with a
cap set, the box refuses a grant on `/run/user/<uid>` (B0102), and the composed environment names no
bus. Box moves only out of a login session: started anywhere else outside the delegated subtree,
such as from a system service, whose network, device, and I/O controls a moved box would leave, it
refuses and names `systemd-run --user --scope`. When a cap is set and none of this holds, including a host with no user manager to ask, the box
refuses to start, because a cap the operator wrote and the host silently dropped would protect
nothing. A container usually mounts the cgroup file system read-only and refuses too; its platform
caps it instead.

Because the leaf sits directly under `user@<uid>.service`, the workload leaves every cgroup between
the box's own process and that service, and, for a box the user's systemd moved, the cgroups it
started in. The scope systemd started for it holds only the trusted process, so its limits, which
are systemd's defaults for a new unit, don't count. A limit set there, such as a launcher scope's `MemoryMax=` or
`TasksMax=`, would stop counting the workload. So for each of `memory.max`, `memory.high`,
`memory.swap.max`, `pids.max`, and `cpu.max` that one of those cgroups sets, the box either keeps
the limit or refuses to start, and the startup note names it. When the box's own cap is at or below
the launcher's, the workload is bounded by its own cap, and no longer shares one budget with the
launcher's other processes. When the box sets no cap for that resource, the leaf carries the
tightest launcher value over as is. When the box's cap is larger, or the leaf can't carry the value
over because `user@<uid>.service` doesn't delegate the controller, the box refuses with B0124.
systemd gives every scope a default `TasksMax`, so carrying the process limit over is the common
case for a box that caps only memory or CPU. Limits on `user@<uid>.service` and above still bound the leaf.

macOS can't cap a whole process tree, so it refuses all three keys.

## What's outside operating system enforcement

### Strands Shell and Monty

Strands Shell and Monty run in Box's trusted process, outside every sandbox. We run them there so
one policy engine decides for the whole box. See [the interpreters run in the box's trusted
process](decisions.md#the-interpreters-run-in-the-trusted-process).

Each one asks policy before it touches a file, then applies the reachable paths check. This check also refuses changes to
configured tool programs, the programs of declared secret sources, and the installed trusted
binaries, including changes to their enclosing paths. Before changing a directory, it also scans
for hard-link names of commands admitted through the startup scan. Reads remain subject to policy.
These checks are separate from the agent's own grants.

No additional check protects credential paths from the interpreters. A broad `fs:read` permit lets
Strands Shell read `~/.aws`, even though no grant could give the agent that path. See [credential
paths have no additional protection from the
interpreters](decisions.md#no-credential-floor-sits-beneath-the-interpreters). Keep filesystem
permits to the paths the task needs.

<a id="remote-mcp-servers"></a>
### Remote MCP servers

A remote MCP server runs on another machine, so no box contains it. Naming a server in `box.toml`
doesn't authorize a connection to it. The egress gateway decides the connection and each request,
and policy decides each tool call to a [matching configured host](../user/mcp.md#remote-destination-matching).
See [an MCP tool call passes two
gates](decisions.md#mcp-authorization-is-two-gates). Three protocol methods pass without an MCP
decision: `server/discover`, `ping`, and `subscriptions/listen`. See [the protocol floor is
narrow](decisions.md#four-mcp-methods-are-never-gated). What the server does after an allowed call
is outside Box's reach, so decide whether to trust it with what that call exposes.

## Residual risk

A box limits process access but cannot remove every risk. Allowed writes change real files. Box sets
no resource limits unless `[limits]` sets `processes`, `memory`, or `cpu`, and then only on Linux. Tools and local MCP servers have additional access that produces no policy
decisions. [Limits of Box's protection](limitations.md) lists each risk and the decision that
accepts it.

For the request path, read [Policy](policy.md). For the three binaries and where each one runs, read
[Binaries](binaries.md).
