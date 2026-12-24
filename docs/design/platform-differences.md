# Filesystem and runtime differences by operating system

Linux and macOS enforce the same configuration through different kernel mechanisms.
The resulting access and startup behavior differ in the cases below.

Linux uses a restricted mount view and [seccomp](linux-enforcement.md#terms).
macOS uses [Seatbelt](macos-enforcement.md), its process sandbox mechanism.

<a id="access-modes-and-overlap"></a>

## Access modes and overlap

Read-only means content reads without writes.
Write-only means content writes without reads.
Read-write means both.
The filesystem lists express these access modes.

Content and execution grants must name existing paths and pass Box's protected-path checks.
Use the [canonical path spelling](../user/config.md#agentfilesystem-and-toolnamefilesystem) that names the path without symbolic links.
In `[agent.filesystem]`, combine `read = ["~/project"]` with `write = ["~/project/output"]`.

This configuration requests read-only access across `project`, with read-write access under `project/output`.
A write grant at the parent and a read grant at one child requests write-only access elsewhere.
Linux refuses that configuration because the read grant does not cover the entire write scope.

For one file, combine `read_file = ["~/results/output.txt"]` with `write_file = ["~/results/output.txt"]` in `[agent.filesystem]`.

This pair requests read-write access to one file.
It does not grant content access to sibling files.
A parent directory's `read` entry can provide read access to a child named in `write_file`.
A `read_file` entry cannot provide read access throughout a directory named in `write`.
An execute grant does not satisfy Linux's explicit read requirement.

For write-only access, macOS permits a `write` or `write_file` grant without overlapping read access.
Linux refuses that configuration before the workload starts.
If the task requires write-only direct access, Linux cannot meet that requirement.
Use macOS or redesign the operation around file requests through Strands Shell or Monty.
These are [mediated operations](containment.md#two-kinds-of-enforcement). Policy decides each
request in the box's trusted process.
Mediated operations have different semantics and need their own validation.

<a id="behavior-and-configuration"></a>

## Behavior and configuration

`filesystem` below means the agent's table or an explicitly declared tool's table unless the row limits it.
An accepted configuration can still fail later setup. MCP means Model Context Protocol.

| Feature | Behavior and rationale | Configuration | Startup result | Available alternative |
|---|---|---|---|---|
| Read-only content | Both platforms refuse writes. Linux uses read-only mounts. | `read` or `read_file` | Accepts valid entries. | Use exact files to reduce content exposure. |
| Write-only content | macOS separates reads and writes. Linux writable mounts also expose reads. | `write` or `write_file`, without full explicit read coverage | Linux refuses before the agent, tool, or local server starts. | Use explicit read-write grants only when read access is acceptable. Otherwise use macOS or a mediated operation. |
| Read-write overlap | Both platforms combine grants. A narrower write affects the read tree only within that write scope. | Parent `read` plus child `write`, or matching exact-file grants | Accepts valid overlapping grants. | Use the smallest write subtree or exact file. |
| Directory names without content | macOS supports `list`. Linux mounts cannot provide this separation. | `filesystem.list` | Linux refuses: `cannot be listed without its contents on Linux`. | Grant `read` only if content access is acceptable, or use mediated directory access. |
| Deny an absent path | macOS can express a future-path refusal. Box's Linux configuration requires an existing deny target. | `filesystem.deny` | Linux refuses: `does not exist yet`. | Create the target first, or deny an existing ancestor that does not invalidate the whole grant. |
| Protect an absent path of a secret source | macOS refuses the path by its name, before it exists. Linux covers a path with an empty mount, which needs the path to exist. | `reads` or `deny` in `[secret-source.<scheme>]` | Linux starts, skips the entry, and prints `which does not exist when the box starts, so no sandbox denies it in this run`. A grant that reaches the path is refused on both. It refuses a socket: `which is not a folder or a regular file`. | Create the path before the box starts, or name an existing folder above it. |
| Deny an existing file | Linux places an empty file over the denied target. Reads can return empty output while writes fail. macOS applies a refusal rule. | `deny` for a file within a broader grant | Accepts valid entries. A successful read does not mean the original content is accessible. | Omit the broader content grant when empty-file substitution breaks the workload. |
| Replace a denied path during a run | macOS refuses the path by its name. A Linux mount covers the file or directory that was at the path when the sandbox started. A new one that a program outside the box puts at that path is not covered. | `filesystem.deny` | Accepts valid entries. A sandbox that already runs can read a new file that is renamed over a denied file, or created after the denied file is removed. The same holds for a new directory at the path of a directory that was moved away, when that directory is denied, or is between the grant and a denied path. | Put a file that a program replaces in a directory of its own below the grant, and deny that directory. |
| Metadata-only tree | macOS exposes file properties without content. Linux omits this mount to avoid exposing content. | Agent `filesystem.metadata` | Linux accepts the entry but supplies no metadata-only tree. Tools refuse the field. | Use content reads only if acceptable, or mediated metadata access. |
| Helper execution | Tools can run helpers and load built code. Linux makes their read/write mounts executable. The agent retains explicit execution grants. | Tool content grants and agent `exec` | Accepts valid entries and discloses wider tool execution. | Grant the tool only the files and directories its task requires. |
| Execute without read | macOS lets the agent run a program in `exec` and see its file properties, but not read its contents. A Linux mount that lets a program run also lets it be read. | Agent `filesystem.exec`, and the agent's `command` | Accepts valid entries. On Linux, the agent can read an `exec` file and every file below an `exec` directory, except a path that a `deny` entry covers. Both platforms let it read the libraries Box adds for an `exec` file. The entry is not the read coverage that [a write grant needs](#access-modes-and-overlap). | List in `exec` only programs and directories whose contents the agent may read, or use macOS. |
| Loader directory reads | Linux makes the [listed ARM64 loader directories](linux-enforcement.md#programs-and-shared-libraries) executable when granted read access because libraries require executable mappings. Ordinary agent read trees remain non-executable. | Agent `read` on a recognized loader directory | Accepts valid entries. Programs in that directory can also execute. | Grant exact executable files with their discovered transitive dependencies, then validate later library loads. |
| Unreachable paths and workspace | Linux omits ungranted paths and can provide an empty initial directory. macOS refuses access through Seatbelt. | `workspace`, plus explicit content grants | Workspace alone grants no content. Runtime errors need not match across platforms. | Declare the required content grants or use mediated access. |
| Symbolic-link entries | Box validates the actual path identity on both platforms. Linux shows a granted file at a link's name by binding the file there; macOS allows the link itself and each link the lookup meets on the way, a linked folder included. | Any authored content or execution grant | Refuses symbolic links and noncanonical grant spellings, except a `read` or `read_file` link to a file in its real folder. | Name the resolved target, or the link for a read-only file. |
| Direct network exception | Tools or local MCP servers with this setting bypass gateway policy. Linux shares the surrounding OS network namespace. | Tool network or MCP `contain_egress = false` | Accepts the exception. The agent refuses a network table. Other sandbox restrictions remain. | Keep gateway mode when policy must decide network requests. |
| IPv6 and socket families | Linux permits UNIX and IPv4 sockets and rejects other socket families, including IPv6. The network exception keeps this filter. | No field enables Linux IPv6. | Startup can succeed. An IPv6 socket request fails during execution. | Use a validated IPv4 destination or gateway route. |
| Programs that leave their process group | Linux ends them with each sandbox's process namespace, also when `strands-box run` is killed. macOS finds them by a mark in their sandbox profile. See [how a run ends every program it started](macos-enforcement.md#how-a-run-ends-every-program-it-started). | No field. | macOS ends them at the end of the run and names them in `B1009`. A `run` that `SIGKILL` or `SIGQUIT` ends leaves them. | Stop `strands-box run` with `SIGTERM`. |
| Process information | Linux provides `/proc` within the workload's process namespace. This differs from macOS process restrictions. | No field grants the agent surrounding-OS process visibility. | Linux constructs the isolated view or fails startup. | Observe the workload from the supervisor. |
| Executable memory | Linux permits writable-and-executable `mmap` and [`mprotect`](linux-enforcement.md#terms) with `PROT_EXEC`, so a JIT runtime runs. It refuses every `pkey_mprotect` request. macOS has no filter here. | No field; this is the default. | Startup and JIT compilation succeed. A runtime that relies on `pkey_mprotect` can fail. | Use a runtime mode that does not require `pkey_mprotect`. |
| Native filesystem policy | The experimental feature supports macOS and Linux ARM64 or x86-64 with different kernel prerequisites and coverage. See the [native policy guide](../user/native-filesystem-policy.md). | `[experimental-features] native-filesystem-policy = true` | A missing build feature or required kernel mechanism refuses startup. Linux also requires loader capabilities. | Use mediated file operations through Strands Shell or Monty. A declared tool uses its own filesystem grants. |
| Namespace setup | Linux requires successful namespace creation and mount setup. A capability probe does not test every setup operation. | Deployment identity and surrounding OS settings | Reports unsupported namespace creation or fails during setup. | Qualify an environment that permits the complete setup sequence. |

## Write-only refusal

For a Linux `write` or `write_file` entry without covering read access, the error includes:

```text
Linux cannot enforce write-only access for `<list>` at <path>. Add an explicit `read` or `read_file` grant covering the entire write scope to request read-write access, or remove the write grant
```

`<list>` is the authored list name, and `<path>` is the resolved path.
Add read access only when the workload may read the entire writable path.

## Directory-list refusal

For `list = ["~/project"]`, the current Linux error includes:

```text
cannot be listed without its contents on Linux: the namespace backend has no lowering for `list`; grant `read` instead
```

That suggested change exposes file contents. Apply it only if that read access is acceptable.

## Remaining qualification

A Linux package supplies the binaries. Each deployment configuration still needs installation and workload checks.
Setup privileges and successful workloads from one environment do not qualify another.
See [Linux startup and qualification](linux-enforcement.md#startup-failures-and-qualification) for that boundary.
