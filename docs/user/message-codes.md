# Message codes

Box writes its own messages to stderr in one format, and most messages carry a code that names
their kind. This page explains each code and what to do when you see it. With the `box` CLI,
[`box explain <code>`](../cli/cli.md#box-explain) prints a code's row from this page.

## How a message reads

Each message starts with a line in this form:

```text
<source>: <severity>[<code>]: <text>
```

For example:

```text
policy: warning[P0201]: dogwood evaluation failed: <reason>; denying
```

| Part | In the example | Meaning |
|---|---|---|
| Source | `policy` | The part of Box that wrote the message. |
| Severity | `warning` | How serious the message is. |
| Code | `P0201` | The kind of message. Each code has one row on this page. |
| Text | `dogwood evaluation failed: <reason>; denying` | What happened, with the details of this case. |

A message has one of five sources:

- `strands-box`: the box's trusted process.
- `policy`: the policy engine.
- `telemetry`: the telemetry collector.
- `strands-box-sock-alias`: the alias that every interpreter and MCP program in the box runs.
- `strands-box-contain-trampoline`: the helper that applies a sandbox and then starts its program.

The alias runs inside the box and writes to the agent's own stderr, so the agent reads its
messages. The trampoline and the sandbox supervisors it starts write before or beside the agent's
program.

Each code always names the same source, whichever part of Box prints it, and the first letter of
the code tells you which: `P` is `policy`, `T` is `telemetry`, `B` is `strands-box`, and `H` is the
alias or the trampoline. A line whose code and source do not match was not written by Box.

A message has one of three severities:

- `error`: something failed, and the run, or the request the message names, did not go ahead.
- `warning`: something went wrong, and the run goes on.
- `note`: a statement the operator should see, such as a startup disclosure.

A line that starts with a space or a tab belongs to the message above it:

```text
strands-box: note[B0201]: [tool.check] interpreter aliases for configured access:
  alias       /bin/sh -> /usr/bin/dash  (interpreter spelling)
```

A message with no code, such as `strands-box: error: <text>`, reports an internal failure of Box.
Nothing on this page explains it. Report it as a bug, with the full stderr of the run.

A line in no other form, such as a line that a workload prints, is not a Box message.

## A coded line does not prove that Box wrote it

The format is a convention on a shared stream. It is not an authenticated channel. The processes
that the box starts, such as MCP servers and tools, write to the same stderr as the box, and any of
them can print a line that looks like a coded Box message. Do not treat a coded line as proof that
Box wrote it.

The decision log is the record of what the box decided. See [Telemetry](telemetry.md).

<a id="p01"></a>

## P01: Policy loading

The box prints these warnings when it loads a policy, and then it starts.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `P0101` | warning | A `like` pattern names the operator's home after a wildcard, so the load cannot judge what it reaches. | Spell a path under the operator's home as `~/...`. See [address spellings that refuse to load](policy.md#address-spellings-that-refuse-to-load). |
| `P0102` | warning | A `program` literal holds a path separator, so it matches only that spelling of the program. | Compare `context.input.program_path` to match the resolved binary. See [address spellings that refuse to load](policy.md#address-spellings-that-refuse-to-load). |
| `P0103` | warning | A permit's temporal clause sits beside another permit for the same principal and action, so its budget may never apply. | Write the cap as a `forbid`. See [a cap written as a permit](policy.md#a-cap-written-as-a-permit). |
| `P0104` | warning | A `like` pattern starts with `/` and can match the operator's home only in its absolute spelling, so the rule may leave the home out. | To cover what the pattern reaches under the home, also compare with the home-relative form the warning names, such as `like "~/project/*"` and `like "~/*/project/*"` for `/Users/*/project/*`, or with `"~"` and `like "~/*"` when the pattern reaches the whole home. See [address spellings that refuse to load](policy.md#address-spellings-that-refuse-to-load). |
| `P0105` | warning | A `forbid` on `shell:spawn` compares `program`, the first word after expansion, and neither a pattern such as `*/git` nor `program_path`, so another spelling of the same program compares differently. | Beside the comparison on `program`, add comparisons of a typed path and of `context.input.program_path`, the resolved file, in the form the warning shows. See [address spellings that refuse to load](policy.md#address-spellings-that-refuse-to-load). |

<a id="p02"></a>

## P02: Policy decisions

The box denies the request that each of these messages names, and the run goes on.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `P0201` | warning | A rule errored while it decided a request, so the request was denied. | Read the reason in the text, and correct the rule. The agent receives the denial `because the request could not be evaluated.`, as [how a denial reads](policy.md#how-a-denial-reads) describes. |
| `P0202` | warning | Policy could not check a request, so it was denied as an internal fault. | When the text starts with `durable timestamp` or `an earlier outcome is not recorded yet`, correct the system clock, as [a reused box whose history and record disagree](policy.md#a-reused-box-whose-history-and-record-disagree) describes. Otherwise, report it as a bug with the full stderr of the run. |

<a id="p03"></a>

## P03: Policy history

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `P0301` | warning | Outcomes that later decisions depend on were not recorded in the policy history. | A rule that counts or reads earlier outcomes does not see these. See [history persistence and process crashes](policy.md#history-persistence-and-process-crashes). |
| `P0302` | warning | The policy history was not written to disk when it was due. | Check the disk that holds the box directory. Events that were not written can be lost if the run stops, as [history persistence and process crashes](policy.md#history-persistence-and-process-crashes) describes. |
| `P0303` | error | The policy history could not be written to disk, so the box stopped. | Free disk space under the box directory, then run the box again. See [history persistence and process crashes](policy.md#history-persistence-and-process-crashes). |

<a id="t01"></a>

## T01: Telemetry

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `T0101` | warning | Telemetry records were lost before they reached a target. | The count is exports, not records, and the run's exit code does not change. See [errors and exit codes](telemetry.md#errors-and-exit-codes). |
| `T0102` | warning | One export of telemetry records to a target failed. | Read the cause in the text, and check the target's destination and credential. See [failed sends](telemetry.md#failed-sends). |
| `T0103` | error | A telemetry target could not be opened, so the box did not start. | Correct the `[telemetry.<label>]` table that the text names. See [errors and exit codes](telemetry.md#errors-and-exit-codes). |

<a id="b01"></a>

## B01: Refusals at startup

Each of these stops the box, almost always before the workload starts. `strands-box` exits with status `1`.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0101` | error | The configuration is not valid, so the box did not start. | Correct the `box.toml` key that the text names. See [errors](config.md#errors). |
| `B0102` | error | A filesystem grant is refused, so the box did not start. | Correct the entry that the text names. See [what is refused](config.md#what-is-refused). |
| `B0103` | error | The policy could not be read, checked, or installed, so the box did not start. | Correct the policy. See [troubleshooting load failures](policy.md#troubleshooting-load-failures). |
| `B0104` | error | A credential or secret source could not be set up, so the box did not start. | Read the line before it for the reason. See [how a run reads the secrets](config.md#how-a-run-reads-the-secrets) and [egress errors](egress.md#errors-and-exit-codes). |
| `B0105` | error | The box directory holds another box, a newer record, or history that disagrees with its record. | Remove the box directory to start again, or name a new `box_dir`. See [a reused box whose history and record disagree](policy.md#a-reused-box-whose-history-and-record-disagree) and [if something goes wrong](getting-started.md#if-something-goes-wrong). |
| `B0106` | error | The box is already running, or this process already ran a box. | Stop the other run of this box, or give this box its own `box_dir`. |
| `B0107` | error | A program the box needs is missing from its installation, or cannot be trusted. | Keep all of the Box executables from one build together. See [Linux requirements](linux-requirements.md#requirements), [macOS requirements](macos-requirements.md#check-the-installed-package), and [installation integrity](config.md#installation-integrity). |
| `B0108` | error | This host cannot build the box's sandboxes, so the box did not start. | See [operating system and container permissions](linux-requirements.md#operating-system-and-container-permissions) on Linux, and [macOS requirements](macos-requirements.md#requirements). |
| `B0109` | error | A declared MCP server could not be prepared, so the box did not start. | Read the step that the text names. See [MCP errors and exit codes](mcp.md#errors-and-exit-codes). |
| `B0110` | error | The egress gateway or its relay failed, so the box did not start or stopped. | Report it as a bug with the full stderr of the run. |
| `B0111` | error | The socket the box's interpreters reach could not be served. | Report it as a bug with the full stderr of the run. |
| `B0112` | error | The library caller's `on_ready` callback returned an error or changed native filesystem policy from off to on after startup preparation, so the box did not start its workload. | For a callback error, read its message from the calling program. For late activation, restart that program with [native filesystem policy](native-filesystem-policy.md) already enabled in the Box configuration. |
| `B0113` | error | A secret source program failed to read a secret, so the box did not start. | Sign in to the vault or correct the reference, then run the box again. The line names the entry and the program's own error. See [how a run reads the secrets](config.md#how-a-run-reads-the-secrets). |
| `B0114` | error | The program that `[agent] command` names is not installed, so the box did not start. | Install the agent, or correct `[agent] command` to the path where it is installed. |
| `B0115` | error | A path the box grants does not exist, or is a file where a directory was expected or the reverse, so the box did not start. | Correct the path that the text names in `box.toml`, or create it. |
| `B0116` | error | A program that a `command` names cannot be resolved or run, so the box did not start. | Correct the `command` that the text names: write an absolute path, or a bare name that `env.PATH` finds, to an executable file. |
| `B0117` | error | A trusted Box executable changed after this run loaded it. | Stop Box before updating its installation, then run the box again. |
| `B0118` | error | This host refused the hardening that keeps the box's memory private, so the box did not start. | See [operating system and container permissions](linux-requirements.md#operating-system-and-container-permissions) on Linux, and [macOS requirements](macos-requirements.md#requirements). |
| `B0119` | error | This host could not apply the workload's sandbox, so the workload did not start. | See [operating system and container permissions](linux-requirements.md#operating-system-and-container-permissions) on Linux, and [macOS requirements](macos-requirements.md#requirements). |
| `B0120` | error | The sandbox was applied, but executing the workload's program failed, so the workload did not start. | Check that the program and its interpreter or loader are installed and readable inside the box. The text names the error. |
| `B0121` | error | Native filesystem policy needs macOS 27 or later and a build with the macOS 27 SDK, so the box did not start. | Run on macOS 27 or later with a Box build made with its SDK, or turn native filesystem policy off. See [macOS requirements](macos-requirements.md#requirements). |
| `B0122` | error | The box directory cannot be created, read, or used safely, or `HOME` is not set, so the box did not start. | Read the path and reason the text names. Set `HOME`, or give `box_dir` a directory you own that no other user can write. |
| `B0123` | error | `[limits]` sets `processes`, `memory`, or `cpu`, and this host cannot give the box a cgroup with that cap, so the box did not start. | Read the reason in the text. In a login session outside a delegated subtree, as over SSH, the box asks the user's systemd to move it into one, which needs the user's service manager: log in, or run `loginctl enable-linger`. Started by a service or anything else outside one, it doesn't move: start it under `systemd-run --user --scope`. Otherwise remove the key. See [process and memory limits](config.md#process-and-memory-limits). |
| `B0124` | error | `[limits]` sets a cap, and a cgroup between the box and `user@<uid>.service`, or one the box left when the user's systemd moved it, sets a limit that the box can't keep for its workload: the box's own cap there is larger, or the box sets none and `user@<uid>.service` doesn't delegate that controller. The box did not start. | Set the box's cap for that resource at or below the launcher's limit, have the controller delegated, or start the box in a scope that lifts that limit, such as `systemd-run --user --scope -p TasksMax=infinity`. See [process and memory limits](config.md#process-and-memory-limits). |
| `B0125` | error | The box's standard input, output, or error is a directory, so the box did not start. | Redirect the stream from or to a file, a pipe, or `/dev/null`. See [redirected input and output](config.md#redirected-input-and-output). |

<a id="b02"></a>

## B02: Startup disclosures

The box prints these before the workload starts. A note needs no action when the reach it describes
is what you intended.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0201` | note | A process reaches these paths directly, with no policy decision. | Check each path. Remove an entry from the filesystem lists if the process must not reach it. See [`[agent.filesystem]` and `[tool.<name>.filesystem]`](config.md#agentfilesystem-and-toolnamefilesystem). |
| `B0202` | note | A process's filesystem grant reaches a credential store. | Remove the grant unless the process needs that store. See [`[agent.filesystem]` and `[tool.<name>.filesystem]`](config.md#agentfilesystem-and-toolnamefilesystem). |
| `B0203` | note | A secret source runs a host program outside every sandbox, or skips a path it protects. | See [how a run reads the secrets](config.md#how-a-run-reads-the-secrets) and [what Box protects](config.md#what-box-protects). |
| `B0204` | note | The egress gateway also trusts root certificates from this host's trust store. | See [networks that re-sign TLS](egress.md#networks-that-re-sign-tls). |
| `B0205` | warning | The host's trust store could not be read, so the gateway trusts only its own roots. | A server whose certificate chains to a root on this host fails its TLS handshake. See [networks that re-sign TLS](egress.md#networks-that-re-sign-tls). |
| `B0206` | note | File watching may disclose names and event metadata outside the process's grants. | Remove `file-watching = true` if denied names must stay confidential. See [file watching](config.md#file-watching). |
| `B0207` | note | A tool's program is not installed, so the box left the tool out of this run. | Install the program, or build it, before `run`. See [a tool whose program is not installed](config.md#a-tool-whose-program-is-not-installed). |
| `B0208` | note | How a bare program name in the Shell resolves differs from what a table suggests. | See [a grammar action replaces `shell:spawn`](tool-grammars.md#a-grammar-action-replaces-shellspawn), [`monty`](config.md#monty), and [`PATH`](shell.md#path). |
| `B0209` | note | A telemetry target receives each MCP tool call's arguments and output in clear text. | Remove `mcp_tool_calls` from the target's `include` unless it must receive them. See [a tool call](telemetry.md#a-tool-call). |
| `B0210` | note | A process connects to the network directly, with no egress gateway, no network policy decision, and no credential injection. | Set `contain_egress = false` only for a program whose client cannot use a proxy. See [Network](mcp.md#network). |
| `B0211` | note | Box gives a process with native egress no proxy and no certificate authority, so its client uses its own defaults. | No action when the program trusts its own roots. See [Network](mcp.md#network). |
| `B0212` | warning | A process's write grant reaches a program it may run, so the process can replace that program. | Move the program out of the writable grant, or narrow the grant. See [what is refused](config.md#what-is-refused). |
| `B0213` | note | The policy runs in log-only mode, so each denial is recorded and the action goes ahead. | Use log-only mode only to trial a policy where it is acceptable that the policy protects nothing. See [log-only mode](policy.md#log-only-mode). |
| `B0214` | warning | A credsd route names no secret.type, so it signs with AWS credentials. | Set `secret.type = "aws"`, or `"token"` for a token. A later release requires the key. See [credential sources](egress.md#credential-sources). |
| `B0215` | note | A process may register or look up these macOS Mach services, with no policy decision over their messages, and a name it registers is unavailable to host programs. | Check each name. Remove an entry from the `mach` table if the process does not register or look up that service, and keep `register` entries narrow. See [Mach services](config.md#mach-services). |
| `B0216` | note | The box's workload runs under the process, memory, and CPU caps that `[limits]` sets. | No action. The trusted process is outside the caps. See [process and memory limits](config.md#process-and-memory-limits). |
| `B0218` | note | A telemetry endpoint receives the workload's own spans, log records, or metrics, which can hold prompts and tool input and output. | No action when the endpoint may hold them. Otherwise leave payloads out of an `otlp` target's `accepts`, leave `trace` out of `include` on a target that takes only spans, or remove the target. `accepts` also leaves out Box's own records of that payload. See [`include`](telemetry.md#include). |

<a id="b03"></a>

## B03: Lifecycle

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0301` | note | The box was created, opened, or refreshed. | No action. |
| `B0302` | note | The box starts its workload. | No action. |

<a id="b04"></a>

## B04: MCP at run time

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0401` | warning | A server's tool catalog could not be read, so its calls are decided without per-tool actions. | Read the reason in the text. See [when a rule cannot load](mcp-policy.md#when-a-rule-cannot-load). |
| `B0402` | warning | A server's per-tool policy rules did not load, so they decide none of its calls. | Check the rule's tool and argument names against the server's catalog. See [when a rule cannot load](mcp-policy.md#when-a-rule-cannot-load) and [which rules Box can refuse for](mcp-policy.md#which-rules-box-can-refuse-for). |
| `B0403` | warning | A tool's schema could not be read, so Box left the tool out of its server's catalog and refuses its calls. | The server's other tools work. A rule that names the tool does not load. See [find the tool and argument names](mcp-policy.md#step-3-find-the-tool-and-argument-names). |
| `B0404` | warning | An MCP server stopped while the agent was connected, so Box answered the agent's pending requests with an error. | Box prints this once per server per run. Run the server's command outside the box to read why it stopped. See [when a server stops](mcp.md#when-a-server-stops). |

<a id="b05"></a>

## B05: Egress and fetch

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0501` | warning | A request through the egress gateway to an upstream failed. | Read the reason in the text. See [egress errors and exit codes](egress.md#errors-and-exit-codes). |
| `B0502` | warning | A Monty fetch was refused because no egress route reaches it. | The script's Python has no network in this box, and the request was not sent. See [`fetch()`](monty.md#fetch). |
| `B0503` | warning | A Monty fetch was refused before it was sent: its URL names a private or local address, or a scheme Box does not fetch. | The request was not sent. See the `OSError: access denied` row in [`fetch()`](monty.md#fetch). |

<a id="b06"></a>

## B06: Credentials at run time

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0602` | warning | A credential capability reported a condition that does not stop the run. | Read the condition in the text. For a bare `aws://` route, name a profile as `aws://PROFILE`. For a wildcard signed route, name each host. For a short `basic_auth` password, use a longer random one; see [placement](egress.md#placement). For more than four earlier tokens of a credsd credential, have the daemon give tokens that live 10 seconds or longer. See [credential sources](egress.md#credential-sources). For a request sent without its range headers, see [ranged requests](egress.md#ranged-requests-on-a-credential-route). |

<a id="b07"></a>

## B07: Ingress

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0701` | note | A host listener is relayed to a port of the agent. | No action. See [`[[agent.ingress]]`](config.md#agentingress). |
| `B0702` | warning | Accepting a caller on a host listener failed, and the relay retries. | Read the reason in the text. See [`[[agent.ingress]]`](config.md#agentingress). |
| `B0703` | warning | The agent's port did not answer a relayed caller. | Make the agent listen on its `workload_port` on `127.0.0.1` or `0.0.0.0`. See [`[[agent.ingress]]`](config.md#agentingress). |
| `B0704` | error | An ingress listener could not be bound or relayed, so the box did not start or stopped. | Free the host address, or stop the process that already listens on the agent's port. See [`[[agent.ingress]]`](config.md#agentingress). |
| `B0705` | error | One of the agent's loopback ports is in use, or the box could not hold it, so the box did not start. | Stop the program that uses the port, or name another port. A port whose last server closed a connection first is free again after about 30 seconds. See [`loopback_ports`](config.md#loopback_ports). |
| `B0706` | note | The agent's own server listens on a loopback port that the box holds for it, and no relay reaches the port. | No action. See [`loopback_ports`](config.md#loopback_ports). |
| `B0707` | error | The box could not keep one of the agent's loopback ports held on every IPv4 address of the Mac, so the box stopped. | Find the program that uses the port with `lsof -nP -iTCP:<port>`, stop it, and run the box again. If nothing uses the port, run the box again. See [`loopback_ports`](config.md#loopback_ports). |

<a id="b08"></a>

## B08: Native filesystem policy

These apply only when native filesystem policy is on. See
[experimental native filesystem policy](native-filesystem-policy.md).

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B0801` | note | This host's kernel limits what native filesystem policy can intercept. | See [Linux](native-filesystem-policy.md#linux-arm64). |
| `B0802` | warning | Native filesystem policy refused a request it cannot decide. | The workload received a permission error. See [Linux](native-filesystem-policy.md#linux-arm64) for the requests it refuses. |
| `B0803` | warning | A native filesystem request was denied because deciding it failed. | Read the reason in the text. See [macOS](native-filesystem-policy.md#macos). |
| `B0804` | note | Native filesystem enforcement is ready. | No action. |

<a id="b10"></a>

## B10: During and after the run

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B1001` | warning | Part of the box's shutdown failed. | Read the part that the text names. A failed final history flush can lose pending history, as [history persistence and process crashes](policy.md#history-persistence-and-process-crashes) describes. |
| `B1002` | warning | Box held its messages while the workload drew on the terminal, and discarded those past its limit. | Run the box with stderr sent to a file or a pipe to read every message as it is written. |
| `B1003` | error | Native filesystem policy failed after the workload started, or did not stop cleanly, so the box stopped. | The workload ran. Read the reason in the text. See [experimental native filesystem policy](native-filesystem-policy.md). If it repeats, report it with the full stderr of the run. |
| `B1004` | error | Linux's out-of-memory killer ended workload processes. The text says whether the workload reached its memory limit, `limits.memory` or one it carried over from its launcher, or the host or a cgroup above the box ran short of memory. | When the workload reached `limits.memory`, raise it if the work needs more memory, or find what in the workload ran away. Otherwise free memory on the host, or raise the limit of the cgroup above the box. |
| `B1005` | warning | The workload reached its process limit, so some of its process or thread starts failed, or Box refused a tool or MCP server start. | Raise `limits.processes` if the work needs more processes, or find what in the workload kept starting them. |
| `B1006` | warning | The workload reached `limits.cpu`, so Linux paused it for part of each period. | Raise `limits.cpu` if the work needs more CPU time, or find what in the workload is busy. |
| `B1007` | warning | The workload passed its soft memory limit, `limits.memory_soft` of `limits.memory`, so Linux slowed it to reclaim memory before the limit. | Raise `limits.memory` or `limits.memory_soft` if the run was slow, or find what in the workload holds memory. |
| `B1008` | error | Copying a standard stream that was redirected to a file failed, so part of the input or output is missing. | Correct the error that the text names, such as a full disk, and run again. See [redirected input and output](config.md#redirected-input-and-output). |

<a id="b11"></a>

## B11: Broker connections

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B1101` | warning | The broker rejected a client of its socket. | Read the reason in the text. If it repeats, report it with the full stderr of the run. |
| `B1102` | warning | Serving a client of the broker's socket failed. | Read the reason in the text. If it repeats, report it with the full stderr of the run. |

<a id="b12"></a>

## B12: Messages to the agent

Box writes these into the stderr of the command the agent ran, so the agent reads them as that
command's output.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `B1201` | warning | A command's stdin was longer than the limit, so the command received only the first part. | Pass less input, or raise `shell.max_stdin`. See [`[limits]`](config.md#limits). |
| `B1202` | error | A command could not start in the directory it named. | Nothing ran. See [exit statuses](shell.md#exit-statuses). |
| `B1203` | error | A call's deadline is past this platform's clock range, so the call did not run. | Reduce `limits.shell.timeout`. See [exit statuses](shell.md#exit-statuses). |

<a id="h01"></a>

## H01: Broker refusals seen by the agent

The alias prints these on the agent's stderr when the box refuses a call.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `H0101` | error | The alias and the box speak different protocol versions. | Install the alias and `strands-box` from the same build. See [Linux requirements](linux-requirements.md#requirements). |
| `H0102` | error | The box refused a malformed frame from the alias. | Report it as a bug with the full stderr of the run. |
| `H0103` | error | A call exceeded a size or output budget, such as the stdin limit. | Send less input or output, or raise the limit in [`[limits]`](config.md#limits). See [standard input](shell.md#standard-input). |
| `H0104` | error | A call was refused because the program was busy or its input was not read in time. | Retry the call. |
| `H0105` | error | A call outlived its deadline. | Shorten the command, or raise `shell.timeout`. See [`limits.shell.timeout`](shell.md#limitsshelltimeout). |
| `H0106` | error | The box refused the call for a reason the text names, such as an undeclared MCP command or a program that failed to start. | Read the reason in the text; it names what to change, such as a missing `[mcp.<name>]` table or `limits.shell.timeout`. |

<a id="h02"></a>

## H02: The alias

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `H0201` | error | The alias could not read its input. | The alias stopped the command and exited with status `125`. See [standard input](shell.md#standard-input). |
| `H0202` | error | The alias could not start or reach the box. | Check that the box is still running. If it is, report it with the full stderr of the run. |
| `H0203` | error | The alias was run with arguments, input, or a working directory it cannot use. | Change how the command is run, as the text says: for example pass one script or `-c`, or set `PWD`. See [exit statuses](shell.md#exit-statuses). |

<a id="h03"></a>

## H03: Ordinary programs

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `H0301` | error | No ordinary program by that name is on the agent's `PATH`. | The alias exits with status `127`. On Linux, a missing grant can hide a program. See [MCP errors and exit codes](mcp.md#errors-and-exit-codes) and [`PATH`](shell.md#path). |
| `H0302` | error | The ordinary program could not be run. | The alias exits with status `126`. A script needs a `#!` line and a visible interpreter. See [MCP errors and exit codes](mcp.md#errors-and-exit-codes). |

<a id="h04"></a>

## H04: Sandbox setup

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `H0401` | error | Applying a sandbox failed before its program started. | Read the stage in the text. See [check sandbox startup](linux-requirements.md#check-sandbox-startup) on Linux, and [check sandbox startup and the workload](macos-requirements.md#check-sandbox-startup-and-the-workload) on macOS. |
| `H0402` | warning | A sandbox's configuration carries a limit the operator should know. | When a path is both writable and executable, remove the write, because the workload can replace a program it runs. A box reports this as `B0212` instead. See [what is refused](config.md#what-is-refused). |

<a id="h05"></a>

## H05: Sandbox supervisors

The trampoline starts these on Linux, so their messages name it as their source.

| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `H0501` | error | The namespace reaper failed, so it stopped the sandbox. | Report it as a bug with the full stderr of the run. |
| `H0502` | error | The filesystem query supervisor failed. | Report it as a bug with the full stderr of the run. |
