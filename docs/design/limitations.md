# Limits of Box's protection

A box narrows what the agent can reach, and policy decides each request the agent sends to Box.
Neither one decides whether an allowed action is one you wanted. This page covers what's still at
risk once the box and the policy do their jobs, and what Box doesn't protect at all.

[How Box contains a process](containment.md) defines the two kinds of enforcement. Operating system
enforcement restricts a process's own system calls, and policy decides each request that reaches
Box. Each tool or local MCP server the agent starts runs in its own sandbox, separate from the agent's.

## Allowed actions can still cause harm

Suppose `hello.txt` holds your notes, and the agent has a grant to write it. The agent replaces the
notes with an empty file. The write succeeds, because it's allowed, even though you wanted the notes
kept. Box restricts what a process can do. It can't tell whether an allowed action matches your
intent.

Consider these consequences:

- Allowed writes change real files. Box doesn't undo them when the agent exits. A broad write
  grant can also change files that other programs read later. See [a direct grant replaces the policy decision](decisions.md#a-direct-grant-replaces-the-policy-decision).
- An allowed destination can receive anything the program can read. Permitting a destination
  doesn't limit what's sent there, so readable private data can leave through it. The
  [security tenets](tenets.md) name this risk.
- An interpreter runs the code it receives. If the agent's `command` is an interpreter such as
  `python3`, the box still restricts what it reaches. Nothing checks that the script does what you
  meant.

## Policy sees only requests that reach it

Policy can make one decision depend on an earlier one. For example, a rule can make the egress
gateway refuse a connection after Strands Shell reads a private file. That only works when the
earlier event reaches the policy engine and enters its history.

These file operations do not enter policy history:

- When the agent reads a file with its own system call, operating system enforcement decides,
  and policy never sees it. The [two paths to a file](containment.md#two-kinds-of-enforcement)
  show the difference.
- A tool's or a local MCP server's file operations inside its sandbox produce no policy decision.

So a history rule can't account for a read that took one of those routes. The
[policy page](policy.md#durable-history) explains why policy history isn't a complete audit record.

Strands Shell and Monty run outside every sandbox, so a broad
filesystem permit lets them reach paths the agent's own grants never could, including credential
stores. See [no credential floor sits beneath the interpreters](decisions.md#no-credential-floor-sits-beneath-the-interpreters).
Keep filesystem permits to the paths the task needs.

## How access choices change the risk

Nine configuration choices widen what a program can reach without a policy decision for each
access. Review each one before you run:

| Choice | Why you'd make it | What it allows |
|---|---|---|
| Write access to `~/.aws` with any `aws://` route | Let a program manage its own AWS configuration. | **Remote code execution in the box's trusted process.** Both `aws://` forms read `~/.aws/config` through the SDK, which can name a `credential_process` program the trusted process then executes, outside the sandbox. Box runs only the helper that the configuration named when the box started, so a workload that can write `~/.aws` can run its own program there from the next start on. Box keeps each file that the `credential_process` line names from every workload, but not a folder that the line names, or a file that the helper finds by itself. Unless a file that the line reads changes `PATH`, the helper finds a program by name only in a `PATH` folder that existed when the box started and that no process of this box can write. The Shell and Monty can't make a missing one, so the next start finds nothing of this box there. On a Mac, they can still make a missing one that has an accented letter in its name, by the other Unicode form of that letter. Box doesn't know what another box can write in any of these folders. A variable of yours that names code in the project, such as `PYTHONPATH`, has the same effect when the helper reads it. A named `aws://PROFILE` resolves `credential_process` just as the bare form does, so it is not a way out. The shipped box has no setting to refuse the bare form, so grant write to `~/.aws` only when every writer is trusted. |
| Read access to a directory tree | Read a project and its dependencies. | The program reads any file in the tree, with no policy decision for each read. |
| Write access to a directory tree | Produce build output or edit source. | The program changes any file in the tree, including inputs other programs use later. |
| Write access to a directory that a local MCP server loads code from | Let the agent and the server work on one project. | The workload can change what the server runs, with the server's own grants. Box checks the first element of `command` only. It doesn't check a script that a later element names, the interpreter in a `#!` line, a module, or a package that `npx` finds in its cache, in the server's workspace, which is the agent's by default, or above it. [Keep the server's code from the agent](../user/mcp.md#keep-the-servers-code-from-the-agent) with `deny_write`, or with a workspace of the server's own. |
| A filesystem permit that doesn't restrict paths | Let Strands Shell or Monty work across many paths. | The interpreters reach beyond the agent's own grants, with no credential floor beneath them. |
| A tool, on macOS | Let a compiler or version control tool run its helpers. | Its sandbox runs any helper, loads code from its writable grants, and sees which paths exist across the home. See [a tool's sandbox](containment.md#a-tools-leaf-box). |
| The same path under `exec` and `write` | Let a build run what it compiles. | Box warns and starts anyway, so the workload can replace that program. See [write plus execute warns](decisions.md#write-plus-execute-warns-and-does-not-refuse). |
| A program with no tool table | Run a program under one of the agent's `exec` entries. | It gets the agent's grants plus the wider reach of a tool's sandbox, and the startup report doesn't show the wider part. |
| `contain_egress = false` on a local MCP server or a tool | Support a client that can't use the gateway. | Its traffic bypasses the gateway and its policy checks. Its filesystem restrictions still apply. A tool's arguments come from the agent, so the agent can direct that tool's network access. See [native egress](decisions.md#native-egress-is-an-operator-declared-leaf-escape). |

## A secret source runs outside every sandbox

A [`[secret-source.<scheme>]`](../user/config.md#secret-sourcescheme) table names a program that
Box runs with your rights, outside every sandbox, to read a secret from a vault. Box keeps each
workload away from that program, keeps each sandbox away from the `reads` and `deny` paths of
the table, and gives your values of the `pass-secret-env` variables to that program alone.
[What Box protects](../user/config.md#what-box-protects) lists each check. These limits remain:

- Strands Shell and Monty don't refuse a read or a change of a `reads` or `deny` path, or a change of a symbolic link on the way to one. They run in Box's trusted process, outside every sandbox, and policy alone decides a read or a change there. A filesystem permit that covers one of those paths lets the workload read the vault's files through an interpreter, or change them, as it does for a credential store. A workload that changes a vault's settings can change what the program of the source runs outside the sandbox: an AWS `config` file can name a `credential_process`. See [no credential floor sits beneath the interpreters](decisions.md#no-credential-floor-sits-beneath-the-interpreters). No floor beneath policy covers these paths. So give each `fs:*` permit a path condition and write a `forbid` rule for the paths of the vault, as [what Box protects](../user/config.md#what-box-protects) shows. A `forbid` rule compares each letter exactly and doesn't match another case of a name, so the narrow permits are the protection and the rule is a second check.
- Box protects the program file, each file that a later element of `command` names, and each
  interpreter in a `#!` line. It doesn't protect a library, a module, or a settings file that the
  program finds by itself, or another hard link of a script. A workload that can write one of those changes what runs outside the sandbox. List each of
  them in `reads`.
- Each check covers one box, and the stored record holds no identity of the program. A workload
  in a second box that can write the program's folder can replace the program, and the next run
  of the first box starts that file. Keep each program outside every folder that any box can
  write.
- Box protects the paths that `reads` and `deny` name, and no others. It doesn't discover a
  vault's other files or sockets.
- Box finds a `reads` or `deny` path by its name and by the file at that name. It doesn't search
  for hard links. A hard link in another folder to a file under a `reads` path is not protected,
  and a grant on the folder that holds it loads.
- Box doesn't look for your value of a `pass-secret-env` variable in a table of `box.toml`, in the arguments that you type after `run`, or in a file that a workload can read. But for `HOME` and `PATH`, a workload gets no variable from your shell, so it holds such a value only when you put it in one of those places. Box does refuse an `env://NAME` or `secret://NAME` reference to one of these variables, so no route or telemetry target sends the credential out.
- On Linux, a sandbox denies a `reads` or `deny` path only when it exists at startup. Box skips an entry whose path is absent and prints one line that names it. No grant can reach that path, but no sandbox denies it until the next start, so a sandbox can see it inside a system folder that Box adds itself. One exception: Box makes the sandboxes after it reads the secrets. So each sandbox denies a path that appears during that read, such as a folder that the program of the source makes on its first run, though the line says that no sandbox denies it. A path that goes away during that read gets no line, and no sandbox denies it. A typing error in a path doesn't stop the box on Linux, so the line is the only sign. Box refuses an entry that names a socket or another path that is not a folder or a regular file, so name the folder that holds a socket. macOS protects an absent path and a socket by name.
- On Linux, a `reads` or `deny` path must stay in place during a run. If one goes away, a tool or a stdio MCP server whose program is a script doesn't start until the path is back. Box adds a few system folders, such as `/usr/share/zoneinfo`, to a sandbox itself. If a path inside one of them goes away and comes back, a sandbox that already runs can read the new path. The agent can also read a protected file through `/etc/localtime` when that name is a link to the file. A tool can read one the same way through a linked file that [Box adds for TLS](../user/egress.md), and only that one file.

## Protections Box doesn't provide

Box does not provide the following protections:

- A box does not limit disk use. It limits process creation, memory, and CPU time only on Linux,
  and only when `[limits]` sets `processes`, `memory`, or `cpu`; macOS has no such cap. A program can exhaust an
  unlimited resource while staying inside its grants. A box with a cap refuses grants on a service
  manager's sockets, but a grant on another daemon's socket, such as Docker's, lets the workload have
  that daemon start processes outside the cap. See [process and memory
  limits](containment.md#process-and-memory-limits) and [children inherit the
  boundary](decisions.md#children-inherit-the-boundary).
- On macOS, a program that left its process group keeps running when a signal that Box doesn't
  handle, such as `SIGKILL`, ends `strands-box run` itself. A `SIGINT`, `SIGTERM`, `SIGHUP`, or
  `SIGQUIT` can leave one only when the start of a tool or an MCP server was under way as Box began to
  end the run's programs, and takes more than two seconds. Unless the agent has a terminal of its own, as
  when the `box` CLI runs at a terminal, such a signal can also end Box after it failed to end a program and
  before it has named that program (`B1010`). Any signal that ends `policy generate-schema` can leave one that
  an MCP server started. The program keeps its sandbox and the sandbox's grants until it exits.
  See [how a run ends every program it
  started](macos-enforcement.md#how-a-run-ends-every-program-it-started).
- The hosting platform must isolate tenants on a shared machine. See [non-goals](tenets.md#non-goals).
- Box relies on the kernel to enforce the sandbox. An exploit that defeats the kernel defeats the box. The same tenets exclude kernel exploits.
- Ingress does not authenticate callers. See [who can reach the agent](ingress.md#who-can-reach-the-agent).
- Box has no credential reference for one AWS source alone. See
  [hold an `aws://` route to one AWS source](../user/egress.md#hold-an-aws-route-to-one-aws-source).
- Box decides the requests it forwards to a remote MCP server. It can't contain the server or
  control what it does with an allowed request.
- Strands Shell, Monty, the gateway, and Dogwood run outside every sandbox. Their defects have
  no sandbox protection.
  Box still owns failures of its enforcement. See [responsibility for enforcement](security.md#box-owns-enforcement).
- Hardware and timing side channels never reach operating system enforcement or policy. See [some channels never reach enforcement](decisions.md#some-channels-never-reach-enforcement).
- A box records every decision it makes, but it does not sign records or chain them together.
  Anything that can write the records file can edit it afterwards. A record can also be lost
  without notice. See [delivery is best effort](decisions.md#delivery-is-best-effort).
  [Telemetry](telemetry.md#limits) states what a box does keep out.

## Programs can need access a box refuses

The [platform comparison](platform-differences.md) explains Linux configuration differences and their consequences.
Linux requires explicit read access across every write grant because its writable mounts also permit reads.
It refuses directory-list grants and absent deny paths, and silently omits metadata-only tree grants.
Linux tools can execute from their readable and writable mounts.
Agent content grants alone permit execution only in recognized loader directories.
The [Linux enforcement explanation](linux-enforcement.md) explains these mechanisms and separates them from release qualification.

A legitimate program can fail because its box refuses a file or a system service it needs, and the
failure alone doesn't tell you which rule refused it. Some operations also succeed with wrong
results. [macOS enforcement](macos-enforcement.md#file-timestamps-may-not-be-preserved) covers a
known case where file timestamps aren't preserved. Test the operations your application depends on,
including their output.

## Check whether Box meets your needs

Review the configuration against the consequences that matter for your application:

- Check every file the agent can read, including everything a directory grant exposes beyond the
  files the task names.
- Check every file the agent can change, including files other programs read after the agent exits.
- Check the paths and actions each policy rule permits on requests through Box.
- For each history rule, identify which component records the events it needs.
- Review each tool's and server's own grants, and any exception that bypasses the gateway.
- Check the resource limits you set outside Box and the results of representative workloads.

The startup report lists the grants for the agent and each declared tool, including the system
paths Box adds. [How you check a box's reach](containment.md#how-you-check-a-boxs-reach) lists what
it leaves out.

The [getting-started guide](../user/getting-started.md) explains how to configure and run Box. For a
refused operation, the [macOS troubleshooting section](macos-enforcement.md#understanding-a-refused-operation)
explains which process and access path to check.
