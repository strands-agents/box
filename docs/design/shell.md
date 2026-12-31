# How Box runs shell commands and programs

When the agent runs `zsh -c "…"`, [Strands Shell](https://github.com/strands-agents/shell)
interprets the command in the box's trusted process, outside the agent's sandbox. Policy decides
each command and each file operation it makes. A program Strands Shell does not implement runs in
its own sandbox, separate from the agent's.

| Inside a command, the agent runs | Policy decides | Where it runs |
|---|---|---|
| A command the Shell implements, such as `cat`, `grep`, or `curl` | `shell:exec`, then an `fs:*` action for each file operation | In the Shell, in the box's trusted process |
| A program on the operator's `PATH`, such as `git` | `shell:spawn`, on the program's resolved path | Its own sandbox |
| A program the agent built, such as `./target/debug/app` | `shell:spawn`, on the program's resolved path | Its own sandbox |

Strands Shell provides the parser, pipelines, control flow, and common commands a harness needs. It
uses a shell's usual exit statuses, output streams, and argument conventions. Box can intercept each
file operation before it acts. See [Box runs Strands Shell, never the host OS's
shell](decisions.md#interpreters-are-vendored-not-the-host-shell).

An alias is a small client program in the agent's sandbox, named `zsh`, `bash`, or `sh`, that
forwards a command to the box's trusted process over a local socket. The broker is the part of that
process that accepts the alias's connection and hands the command to the Shell. The reachable paths
check is deny-only and runs after policy. It refuses host filesystem access outside the
[hosted filesystem roots](../user/config.md#hosted-filesystem-roots), inside the box directory or
the folder that `[enrichment] root` names, and to the `box.toml` and policy this run loaded,
whatever a `permit` says. See the
[operation sequence](architecture.md#one-command-from-the-agent-to-the-file) for how the resolver,
policy, and protected-path checks work together.

## How a command reaches the Shell

The alias is the agent's only route to the Shell. The agent finds `zsh`, `bash`, and `sh` on its
`PATH`, and each is the alias. See [an interpreter runs beside the workload, never inside
it](decisions.md#interpreters-are-brokered-aliases). For a script, the alias reads the file in the
agent's sandbox, under the agent's own filesystem grants, and sends its text. Policy judges that
text, never the file name. A tool's sandbox gets no alias and can't connect to the broker, so a
`bash` that a tool runs is the host OS's `bash`, inside that tool's sandbox.

The alias sends one command, with the directory it was run from, and closes. The `python3` and
`python` aliases are the alias too: each sends its name and its arguments as a list, and the broker
quotes each argument as one literal word before the Shell parses the command. Interpreter state does
not persist between requests, so a variable exported in one `zsh -c` is unset in the next.

The Shell starts each command in the workspace. When the alias sends another directory, the broker
moves the Shell there through the same `fs:read` decision, with operation `change_dir`, that a `cd`
gets. The broker also refuses a directory outside the hosted roots, both as the alias spelled it
and as the Shell resolved it. The Shell holds `/`, `/tmp`, and a few other directories only in
memory, so a command run in one of them would read and write nothing on the surrounding OS.
If policy refuses, the directory is outside the hosted roots, or the path isn't a directory, the
command doesn't run. The alias doesn't fall back to the workspace: when it can't
tell which directory it was run from, it refuses to send the command.

## How the Shell decides a command

The Shell parses the command text, expands every word, and resolves the first word of each command
before asking policy for a decision. At that point the program is known. The Shell has already
resolved shell `alias` definitions, variables, and quoting into the words it will execute.

Policy then decides at two levels: once for the command, and once for each file operation it makes.
See [the Shell asks policy at two levels](decisions.md#the-shell-checks-policy-at-two-levels). The
actions are:

- `shell:exec` decides whether a command implemented by the Shell can run. See [commands the Shell
  implements](#commands-the-shell-implements).
- `fs:read`, `fs:write`, `fs:delete`, and `fs:move` decide each file operation that command makes.
  See [file operations](#file-operations).
- `shell:spawn` decides whether a program outside the Shell can run. See [programs outside the
  Shell](#programs-outside-the-shell).
- The egress gateway asks policy to decide `net:connect` and `http:request` for each request `curl`
  sends. See [network requests](#network-requests).

Any of these rules can include a [history clause](#history-rules). The
[reference](../user/shell.md#shellexec) lists the fields each action carries.

`shell:exec` and `shell:spawn` are separate actions, and each command raises exactly one of the two,
so a `permit` on `shell:exec` with no condition still grants no program outside the Shell.

Write rules that check `program` and paths. `context.input.command` contains the command line
rebuilt from expanded words. Different command strings can perform the same operation. See [one
admission point judges every route](decisions.md#one-admission-point-after-resolution).

```mermaid
flowchart TD
    text["Command text from the alias"] --> resolve["Parse, expand, and<br/>resolve the first word"]
    resolve --> implements{"Does the Shell<br/>implement the program?"}
    implements -->|"yes"| exec{"shell:exec"}
    implements -->|"no, and it is on the PATH<br/>or named by a path"| spawn{"shell:spawn<br/>on the resolved path"}
    exec -->|"deny"| refused["126, and nothing runs"]
    spawn -->|"deny"| refused
    exec -->|"permit"| run["The command runs in the Shell"]
    run --> fs{"fs:* for each file operation,<br/>then the reachable paths check"}
    fs -->|"deny"| failed["That operation fails,<br/>and the command reports it"]
    fs -->|"permit"| act["Check the file is the one<br/>that was approved, then act"]
    spawn -->|"permit"| select{"Does a [tool.name] table<br/>or an exec entry cover it?"}
    select -->|"no"| unrunnable["126"]
    select -->|"yes"| leaf["The program runs in<br/>its own sandbox"]
```

### Commands the Shell implements

A command the Shell implements raises `shell:exec`. That covers its builtins, shell functions the
command defines, and its own commands, such as `cat`, `grep`, `jq`, and `curl`. See [the full
list](../user/shell.md#what-runs-where). A `python` or `python3` typed in the Shell runs in Monty,
Box's Python interpreter, unless `box.toml` sets `monty = false`; then each is an external program
like any other. See [a workload reaches Monty two
ways](decisions.md#python-in-the-shell-is-monty).

When a Shell command and an external program share a name, the Shell command takes precedence. For
example, `echo` selects the Shell command even when `/bin/echo` is on `PATH`. A `shell:exec` rule
therefore always applies to a command implemented by the Shell.

Use `context.input.program` to allow or refuse a command by name, and `context.input.arg1`, `arg2`,
or `arg_count` to narrow it by its arguments.

```cedar
forbid (principal, action == Box::Action::"shell:exec", resource)
when { context.input.program == "curl" };
```
 Every route that runs command text gets its own decision. Command substitution, `eval`, `.` and
`source`, `sh <file>`, an `EXIT` trap, `find -exec`, `xargs`, and Lua's `io.popen` and `os.execute`
all reach the same decision point. So `find -exec` over ten matches is eleven decisions: the `find`,
and one for each command it runs.

### File operations

Each file operation the command makes is one `fs:*` decision, on the path the Shell resolved, with
every symbolic link followed. Reading, listing, `cd`, and checking whether a file can run are
`fs:read`. Writing, `touch`, creating a directory, `chmod`, and `ln -s` are `fs:write`. Removing a
file or a directory is `fs:delete`, and a rename is `fs:move`.

Use `context.input.path` to scope reach to a directory. Use `context.input.operation`, which names
which of the operations above it was, to allow listing a directory without allowing reads of its
files, or to refuse `chmod` without refusing other writes. A path under the operator's home reads as
`~/…`, so a policy checked into a repository holds in every clone.

```cedar
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "~/src/project/*" };

forbid (principal, action == Box::Action::"fs:write", resource)
when { context.input.operation == Box::FsWriteOperation::"set_permissions" };
```
The Shell binds each hosted root to its real path, so permitted writes there change files on disk.
At an approved agent receiving directory, fresh operations see filesystems the trusted publisher
mounts there, including nested mounts and replacements. Selecting the directory grants no policy
permission. Every other path, such as `/tmp`, exists only in the Shell's own memory, and policy still
decides each operation on it. That memory belongs to one command, so a file written to `/tmp` is gone
after the command ends.

The reachable paths check runs after policy, so a history rule still sees an attempt the check
refuses, and the decision log records that refusal as the check's.

The Shell acts on the file it checked. The resolved path carries the identity of the file it named.
Just before the operation, the Shell checks that identity again and refuses on a mismatch, so a
symbolic link swapped in after the decision can't divert the operation. The Shell reaches the file's
directory from the top of the bound directory one level at a time and refuses a symbolic link at any
level, so a link swapped into a higher directory can't divert it either. A write keeps the file it
opened. See [a resolved token binds the object it
names](decisions.md#a-resolved-token-binds-the-object-it-names).

Listing and metadata are the exception. Listing a directory, `stat`, `cd`, reading a link, and
checking whether a file can run look the path up again after the check, and `glob` holds no checked
identity at all. A directory swapped in that window can show file names and metadata from outside
the grant. It can't show file contents and can't write. A swap of two real directories, with no
symbolic link, isn't refused either, but the operation stays inside the bound directory.

The reachable paths check doesn't protect credentials. The Shell can name anything under the
operator's home, so an `fs:read` permit with no path condition reads `~/.ssh` and `~/.aws`. Scope
every `fs:read` permit to a path. See [where policy sits](./policy.md#where-policy-sits).

### Programs outside the Shell

A program the Shell doesn't implement raises `shell:spawn`. A bare name that a `[tool]` answers to,
the last part of its `command` element 0, runs that tool's file, which Box opened and checked at
startup. Any other bare name is looked up on the `PATH` of the box's trusted process, which is the
`PATH` of the host OS's shell where the operator ran `box run`, with `/usr/bin:/bin` as the
fallback. A name with a `/` is that path, relative to the Shell's working directory. Either way, the Shell resolves every link, and `program_path` is the file that
will run, and the program gets the agent's spelling as its `argv[0]`. See [a bare name runs its tool's
file](decisions.md#a-host-binary-resolves-on-the-operator-path).

The program reads the stdin of the command that runs it. Box's trusted process copies that input
into a pipe to the program's sandbox while the program runs. When the program exits, Box drops the
input it didn't read. Strands Shell keeps a command's input once it hands the command to Box, so the
commands after the program read no input either way, and dropping the rest loses nothing. A
command whose input is already at its end, or closed, gives the program `/dev/null`, because a
tool chooses what to read by the kind of stdin it holds. The program's output, up to 64 MiB of each
stream, comes back whole when it exits, and the Shell writes it to the command's own output. Past
that, Box ends the program and the command fails with `153`.

Use `context.input.program_path` to allow or refuse a program by its resolved file, which reads as
`~/…` under the operator's home, as a path does. `program` holds the first word after expansion, so
`git` and `/usr/bin/git` are two values of `program` for one file, and a `forbid` that names
the name alone misses the second. A `forbid` therefore also compares the typed path, with
`program like "*/git"`, and `program_path`. The argument fields work as they do for `shell:exec`, so
a rule can refuse one subcommand.

```cedar
permit (principal, action == Box::Action::"shell:spawn", resource)
when { context.input.program_path like "~/src/project/target/debug/*" };

forbid (principal, action == Box::Action::"shell:spawn", resource)
when {
  (context.input.program == "git" || context.input.program like "*/git" ||
   context.input.program_path like "*/git") &&
  context.input has arg1 &&
  context.input.arg1 == "push"
};
```
 After `shell:spawn` permits a program, Box selects its sandbox configuration. The program can start
only when one of the following sources covers it:

1. Box first looks for a `[tool.<name>]` table whose `command` names the same file. See [how a table
   is chosen](../user/shell.md#toolname).
2. Otherwise, an `[agent.filesystem] exec` entry must cover the file, and no `deny` entry may cover
   it. The program then runs with the agent's own filesystem lists.
3. If neither source covers the file, Box refuses the program. The command exits with status 126
   even though policy permitted it.

The configuration can refuse a program that policy permitted. It cannot run a program that policy
refused. So policy stays the only authority on whether a program runs, and the configuration decides
only the reach it runs with.

No `fs:*` decision covers what the program does; its own filesystem lists bound it. See [a tool
reaches only the paths its own lists
name](decisions.md#a-tool-reaches-only-the-paths-its-own-lists-name). The tool's sandbox reuses the
policy engine and egress gateway of the box's trusted process. See [one engine and one gateway per
box](decisions.md#a-host-binary-runs-in-a-contained-leaf-box). [A tool's
sandbox](./containment.md#a-tools-leaf-box) covers what it can reach.

### Network requests

`curl` sends its requests through the egress gateway, which decides `net:connect` and `http:request`
for it, as for the agent's own traffic. The Shell raises no network decision of its own. See [the
Shell's outbound HTTP goes through the egress
gateway](decisions.md#shell-network-goes-through-the-egress-gateway). Before sending a request, the
Shell refuses URLs naming `localhost` or a literal local address. See [how traffic reaches the
gateway](./egress.md#how-traffic-reaches-the-gateway).

A refusal from the gateway fails the command. The gateway marks each refusal it writes, and the
Shell turns a marked response into an error, so `curl` exits non-zero and prints no response body.
An error status from the server itself keeps `curl`'s usual meaning. See [a gateway refusal never
reports success](decisions.md#a-gateway-refusal-never-reports-success).

### History rules

A history rule adds a `when temporal` or `unless temporal` clause to a rule on any of these actions.
It counts or orders earlier `::request` and `::response` events, and a shell response carries the
command's exit status as `output.status`. See [what a history rule
sees](./policy.md#what-a-history-rule-sees).

```cedar
forbid (principal, action == Box::Action::"shell:spawn", resource)
when {
  (context.input.program == "git" || context.input.program like "*/git" ||
   context.input.program_path like "*/git") &&
  context.input has arg1 &&
  context.input.arg1 == "commit"
}
unless temporal { … };
```

## Exit statuses

The Shell uses distinct exit statuses so a harness can identify the outcome: `126` is a refusal,
`127` is a program found nowhere, and `125` is a failure of Box itself. A refused file operation
fails the command the way the operation's own error would. The
[reference](../user/shell.md#exit-statuses) lists each status and its message.

<a id="execution-deadlines"></a>
## Execution limits

The stored configuration supplies `max_input` and `max_output` whenever the broker constructs
Strands Shell, including each new call. Omitted sizes retain the 256 KiB input and 1 MiB output
defaults; an explicit `0` disables the corresponding Shell size limit. The output limit also bounds
script files that Shell loads with `source`, and the broker applies it to each `curl` response body.
The broker's framing and streamed-output budgets remain separate.

**Each call uses the operator's execution limit.** The operator sets
[`limits.shell.timeout`](../user/config.md#limits), keeps the 30-second default, or selects
`false` to disable this limit. The allowance covers the entire Shell call, including Python it
runs through Monty. A finite limit gives the broker a backup deadline five seconds later, so the
Shell can finish and report its result. Output resets neither deadline. With `false`, neither
execution deadline is installed; cancellation, client disconnect, and broker shutdown can still
end the call.

While a Shell call runs, the connection's idle timer is suspended, and the Shell alias waits for
the broker's result without a separate response deadline. Connection and write operations retain
their own transport timeouts.

**Deadline checks depend on the interpreter returning control.** Monty runs synchronous Python
code on the same thread that checks the Shell and broker deadlines, so a VM turn can delay those
checks. The Shell checks its deadline again when a command task finishes; the broker does the
same before returning a call result. These checks reject a late result, but neither interrupt
synchronous work nor undo effects already performed.

Monty's 120-second active execution limit and 180-second cumulative sleep limit also apply,
including with `shell.timeout = false`. A finite Shell allowance can expire first. The Python
aliases reach Monty through the Shell, so the same limits apply to them. A broker that stops making
progress can leave a Shell alias waiting; the alias's wait is not proof that the call has stopped.

## Example: find the to-dos and stage them

Suppose the workspace is `~/src/project`, the operator started `box run` with the Command Line Tools
first on `PATH`, and `box.toml` has a `[tool.git]` table with `command = ["git"]`. `policy.dw`
permits `shell:exec`, `fs:read` and `fs:write` under `~/src/project`, and `shell:spawn` for `git`.
The agent runs:

```sh
zsh -c 'grep -n TODO src/main.rs > todo.txt && git add todo.txt'
```

1. The alias sends the text to the broker, which hands it to the Shell.
2. `grep` is the Shell's own command, so policy decides `shell:exec` for `grep -n TODO src/main.rs`,
   and permits it.
3. The redirect opens `~/src/project/todo.txt`, and policy permits `fs:write`.
4. `grep` reads `~/src/project/src/main.rs`, and policy permits `fs:read`.
5. `grep` exits 0, so `&&` runs `git`. The Shell doesn't implement `git`, so it finds `git` on the
   operator's `PATH`, and policy decides `shell:spawn` on the file `git` resolves to, here
   `/Library/Developer/CommandLineTools/usr/bin/git`. The policy permits it.
6. `[tool.git]` names the same file, so `git add todo.txt` runs in its own sandbox under that
   table's lists. Its reads and writes in `.git` raise no `fs:*` decision.

The decision log shows four decisions:

```text
permit  shell:exec   grep -n TODO src/main.rs
permit  fs:write     ~/src/project/todo.txt
permit  fs:read      ~/src/project/src/main.rs
permit  shell:spawn  /Library/Developer/CommandLineTools/usr/bin/git add todo.txt
```
 If the policy permits no `fs:write`, step 3 fails:

```text
strands-shell: todo.txt: policy denied this operation on '~/src/project/todo.txt' [default-deny]: No permit policy matched this request.
```
 `grep` never reads `src/main.rs`, the command exits 1, and `&&` never starts `git`, so no
`shell:spawn` is decided.

## See also

- [Strands Shell reference](../user/shell.md): what runs where, the fields a rule reads, and the
  exit statuses.
- [Write policy for shell commands](../user/shell-policy.md): rules for commands, programs, and
  paths.
- [How Box contains a process](./containment.md): the agent's sandbox, and the sandboxes for tools
  and local MCP servers.
- [How Box controls outbound traffic](./egress.md): how the gateway decides `curl`'s requests.
- [Policy](./policy.md): how the engine decides each request, and what refuses to load.
