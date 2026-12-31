# Box

`strands-box` runs one workload inside a zero-trust box. It composes the
four mechanism crates — policy, credentials, egress-gateway, and containment — into
one command: the workload runs under an operating-system boundary, reaches the
network only through a governed proxy, and holds no real secret.

Audience: operators running an agent or command inside a box, and Rust developers
composing over the same mechanisms.

## The Interface

A run is described completely by **four inputs**. Two are authority, one selects identity and
state, and one selects the workload:

| Input | Kind | Spelled | What it decides |
|---|---|---|---|
| Policy | authority | `policy` in the config file | Which effects this box may cause, decided per request. Scoped to this box. In log-only mode a denial is recorded and the effect goes ahead |
| Credentials | authority | `[egress.<name>]` in the config file | Which secret is attached once a request is permitted, which in log-only mode includes a request the policy would deny |
| Identity and state | state | `name` in the config file, and `RunOptions::box_id` for a library caller | Which box this is, and where it keeps its persistent state |
| Workload | selection | `[agent] command` in the config file, and `run`'s trailing argv | Which process runs |

The caller always passes one configuration path. `[agent] command` is the complete command the box
starts. A trailing argv after `--` is **appended** to it: nothing replaces the command, and nothing
merges with it. An `[mcp.<name>]` keeps the plain name `command`, because no argv appends to an MCP
server's command.

`box_dir` is required, and it must be absolute. The box creates that one directory with mode `0700`
when its parent exists, and creates **no** directory above it: a caller who names a deeper path
creates the parent first. A symbolic link at that path, or at any child the box creates, is refused
rather than followed.

Write a complete `box.toml` and `policy.dw`. `run --config FILE` initializes or reuses the box
state and starts the workload.

```text
strands-box run    --config <file> [-- <args>...]
strands-box policy generate-schema --config <file> --output-dir <dir>
```

On Linux ARM64 and x86-64, neither verb requires an environment opt-in. The Rust
library functions `run` and `generate_policy_schema` follow the same startup behavior.
Configuration validation and sandbox requirements still apply.

There are two verbs. The caller that created `box_dir` owns its lifecycle: it holds the path, so it
stops a box by ending the `run` process and deletes one by removing the directory.

`policy generate-schema` reads the MCP servers that `--config` declares and requests each one's tool
descriptions. It writes `actions.cedarschema`, with the Box action schema, the actions of each tool
grammar the configuration installs, and each generated server schema, and `events.dwschema`, with the event kinds available to temporal policy, into
`--output-dir`. When the configuration declares `[enrichment.<name>]` tables, the Box action schema
in `actions.cedarschema` gives `net:connect` the `enrichment` record that a run's policy reads, with
`answered` and one Bool for each declared label for each host table, and `http:request` the same
record for each body table, in its input, and for each response table, in its output. A
configuration with zero declared servers receives both canonical files. It starts each `stdio`
server in that server's own sandbox, as `run` does, but with no network and from a temporary box
that it removes. Runtime policy staging uses live server discovery.

Authority reaches a box through the exact configuration and policy sources that `run` loads. A
relative policy path resolves beside the selected configuration. The policy governs **that box
alone**. Each loaded box holds its own authority, so one box's rules never decide for another.
Authored policy uses the fixed `Box::Agent::"self"` principal and
`Box::Resource::"unused"` resource.

**The edit-and-run loop replaces a separate configure verb.** Edit the selected policy
and run again: `run` re-reads the configuration, and when the files differ from the stored record
it applies them and reopens the box. There is no second verb. The durable policy-change contract
retains unchanged temporal formulas and updates changed or removed formulas. The workload cannot
provoke a change because it cannot invoke `run`, and the authority-source floor refuses mutations
to the loaded configuration and policy identities. Every run rereads the selected sources and
opens the durable engine. An unchanged run avoids rewriting stored authority and recovers its
`when temporal { … }` history. `run` never rewrites the selected files; it only reads them.

**The selected configuration is the only configuration source.** `run` accepts
`--config <file>` and reads no configuration from parent directories. The path can be relative to
the process working directory. Box canonicalizes it before use.

**The operator home is not a workspace, and `run` refuses it.** A policy scoped to
the home reads `permit fs:write … when path like "~/*"`. That reaches `~/.aws/config`, `~/.ssh`, and
every harness's stored credentials, through an interpreter that runs outside containment. The
refusal tells the operator to make a directory for the workspace and to work there.

The config file's complete key set is **fifteen**: `name`, `box_dir`, `policy`, `[agent]`,
`[tool.<label>]`, `[egress.<name>]`, `[secret-source.<scheme>]`, `[mcp.<name>]`,
`[telemetry.<kind>]`, `[enrichment.<name>]`, `[experimental-features]`, `file-attributes`,
`[limits]`, `[gateway]`, and `monty`.
`name` and `box_dir` are required. The file rejects an unknown key rather than ignoring it, so a typo is a load error, and
every removed spelling is refused by its own name with its replacement.
`four_inputs.rs::the_config_record_carries_only_the_four_inputs` pins the set, and
`run_config.rs::name_is_required_and_every_removed_key_is_refused_by_name` pins the refusals.

The four inputs are policy, credentials, name, and workload; a key becomes an input when it decides
which requests are governed.

`[limits]` accepts `shell.timeout`, a positive integer number of seconds or `false` to disable
the execution timeout for each submitted Strands Shell call. The default is 30 seconds.
For ten minutes, set `shell.timeout = 600`; for unlimited execution, set `shell.timeout = false`.
The nested table `[limits.shell]` accepts the same values under `timeout`.
`shell.max_input` and `shell.max_output` accept nonnegative integer byte counts, with defaults
of 262144 and 1048576. Shell applies the output limit to both output buffers and source-file reads, and Box applies it to each `curl` response body.
Set either size to `0` to disable that Shell limit, or omit it to keep its default.
`shell.max_stdin` is a positive byte count, 1048576 by default, of the standard input one command
receives through a Shell alias; it cannot be disabled.
Invalid or unrepresentable durations and sizes are load errors. Python retains its existing limits.
On Linux, `[limits]` also accepts `processes`, a positive count of processes and threads;
`memory`, a positive byte count or a string such as `"8G"`; `memory_soft`, a percent of `memory`;
and `cpu`, a number of CPUs. Any of them puts the agent, its tools, and its MCP servers in one
cgroup v2 with that cap, outside the trusted process; the box refuses to start when the host cannot
enforce the cap. macOS refuses every one of these keys.
See [execution limits](../../docs/user/config.md#limits).

`[gateway]` accepts `upgrade_http`, a list of host names whose plain `http://` request to port 80
the egress gateway decides and sends as `https://` on port 443. Policy still decides each such
request, on port 443, so the key grants no reach a permit does not. An entry with a scheme, a port, a
path, a wildcard, or an IP address is a load error. See
[upgrade plain HTTP to HTTPS](../../docs/user/egress.md#upgrade-plain-http-to-https).

`[enrichment.<name>]` declares an enrichment helper: a host program that Box starts once per run,
outside every sandbox, and asks about each DNS name the workload connects to, before policy decides
its `net:connect`, with `"body"` in `subject` about each HTTP request body, before policy decides its
`http:request`, or with `"response"` about each HTTP response body, before the workload receives it,
over JSON lines on its stdin and stdout. The answer reaches the rule as
`context.input.enrichment.<name>`, or for a response the `http:request` outcome's
`output.enrichment.<name>`, with `answered` and one Bool for each declared label, and the rule
decides; the table grants nothing. `protocol`, `command`, `subject`, and `labels` are required;
`min-confidence`, `timeout`, `start-timeout`, `max-age`, `pass-env`, `reads`, and, for a body or
response table, `max-body-bytes` and `skip-hosts` are optional. `[enrichment] root`, required
beside a table and refused without one, names the absolute folder that holds each helper's program
and what it runs on. Each program must lie beneath it. Box keeps the whole folder from every
workload, as it keeps the box directory, and refuses a grant that reaches into it or a folder grant
that holds it. Box checks the helper's program as it checks a secret source's, before it stores the
record. A table stores the
record at version 47. Box asks a helper only when a rule reads its entry and the answer can change
the decision, and prints one `B0217` line for each table at startup. See
[ask an enrichment helper about each host](../../docs/user/egress.md#ask-an-enrichment-helper-about-each-host)
and [about each request body](../../docs/user/egress.md#ask-an-enrichment-helper-about-each-request-body).

**`[agent]` and each `[tool.<label>]` hold the same four fields.** `[agent]` is the process the
operator starts. A `[tool.<label>]` is a process the Shell runs for a request the policy already
decided, so a tool needs no authority of its own.

Both tables hold the same four fields, and a `[tool.<label>]` also holds `grammar`:

| Field | What it states |
|---|---|
| `command` | The complete command this process runs. Required. `run`'s trailing argv appends to the agent's |
| `workspace` | The initial working directory. It grants nothing |
| `env` | Variables the box adds to this process's composed environment |
| `filesystem` | The direct reach of this process's own filesystem calls |
| `grammar` | `[tool.<label>]` only, and experimental: the tool grammar for the program the tool runs. It loads only when `[experimental-features] tool-grammars = true` |
| `ingress` | `[agent]` only, as `[[agent.ingress]]`: up to five listeners, each an address the box listens on for callers and the agent's port it relays them to; needs `ingress = true` in `[experimental-features]` |

`tool_grammars.rs` pins the `tool-grammars` switch, the startup refusals, and the grammar action
that decides a spawn of a bound program.

`[agent]`, each `[tool.<label>]`, and each stdio `[mcp.<name>]` also take `file-watching`,
`false` by default, which permits macOS FSEvents for that process alone. It can disclose denied names,
event metadata, the host-wide event count, and each volume's history identifier. A root process can
also delete any volume's event history. Box prints these limitations at startup. See
[file watching](../../docs/user/config.md#file-watching).

Each `[tool.<label>]` and each stdio `[mcp.<name>]` also takes a `mach` table, empty by default,
whose `register` and `lookup` lists name the macOS Mach services that process may register and look
up. A trailing `*` makes an entry a prefix. Box refuses a bare `*`, a prefix of fewer than two
segments, and any `com.apple.` name, and prints the granted names at startup. `[agent]` refuses
it, and Linux ignores it. See [Mach services](../../docs/user/config.md#mach-services).

`filesystem` holds nine permission lists: `read`, `write`, `read_file`, `write_file`, `list`,
`metadata`, `exec`, `deny`, and `deny_write`. The `deny_write` list keeps an existing directory
inside a `write` directory read-only. A tool and a local MCP server take `deny_write` too.
They give this process's own filesystem calls direct reach, because an
unmodified coding agent's `Read`, `Write` and `Edit` issue those calls and containment refuses every
one. A directory entry is recursive, and a file entry is exact. `write` does not imply `read`. Linux
is the residual: a writable bind reads there, and the startup disclosure says so on that entry's
line.

On Linux, `filesystem.receive_mounts` in `box.toml` selects directories where the agent, a tool,
or a local MCP server receives host-mounted filesystems. Each process has its own selection.
Selection adds no native grant or hosted policy permission. The agent needs whole-directory read,
write, and execution grants; tools and servers need read and write grants under their existing
execution rules.
Box rejects intersecting denied or protected paths and incompatible native filesystem policy.

For Shell and Monty, see [hosted filesystem roots](../../docs/user/config.md#hosted-filesystem-roots).
That section defines which selections extend hosted access, the required path spelling, and the
separate policy and protected-path checks.

Each selected directory must already be a dedicated mount point connected to an upstream publisher.
Box verifies the approved directory identity and prepares the receiving connection before the process
starts. Linux delivers later mounts directly. Future arrivals keep the trusted publisher's options;
Box does not add restrictions to them. No experimental feature flag is required.

An empty or omitted selection keeps private mount behavior on Linux. On macOS, any `receive_mounts`
key rejects configuration loading, including an empty array. The removed
`[experimental-features] linux-storage-mounts` key is an error at either value. See
[incoming mount declarations](../../docs/user/config.md#incoming-mount-declarations) for setup
requirements and the permission contract.

Without experimental native filesystem policy, no `fs:*` decision records these operations, so the box prints each grant
on stderr when it starts. A grant that would expose the box's own directory is refused, which
`run_config.rs::a_tool_grant_cannot_expose_the_box_directory` pins, and a command inside a writable
grant is disclosed as a warning, which `a_writable_command_is_disclosed_as_a_warning` pins.

The top-level `file-attributes` key, off by default, lets a macOS write folder set file times, and
with them the set-ID bits, the group, the owner (as far as the ownership check allows), and access
control lists through `setattrlist`. It applies to the agent, every tool, and every local MCP server,
and Linux ignores it.
`record::config::tests::the_file_attributes_key_is_off_by_default_and_parses_on_every_operating_system`
pins the key, and `run::contain::boundary::tests::the_file_attributes_switch_reaches_every_process_and_is_disclosed_on_macos`
pins its reach.

**A `filesystem` list governs one process, and nothing else.** The agent's lists do not govern a
tool, and a tool's lists do not govern the agent. A path absent from a process's own lists is a path
that process cannot reach; it does not mean nothing in the box reaches it, because the Shell reaches
what the policy permits.

`workspace` names the initial working directory and grants nothing. The box enters it, and this
process cannot read it until a list names it, which
`box_filesystem.rs::the_workspace_is_enterable_and_unreadable_until_listed` pins. A table with no
`workspace` uses the agent's, judged by the same rules, which
`a_fallback_working_directory_is_judged_like_a_declared_one` pins.

`env` cannot claim a name the box owns: proxy routing, CA trust, the OTLP exporter family, `PWD`,
`USER`, and every loader-hook name are refused at load. `HOME`, `PATH`, and `TMPDIR` are the
operator's, so a table may declare one. An `env` value makes no path reachable.

`[mcp.<name>]` declares an MCP server. Its `type` selects the transport: `type = "stdio"` is a local
server that fixes its `command`, and `type = "http"` is a remote server that names `destinations` and
is gated through the egress gateway. For a local (`stdio`) server, MCP `Open` starts the declared
program in its own contained leaf box, once `shell:spawn` permits it. The first root `tools/list` request discovers its tools. The broker
exposes the server after its schema is accepted and the complete policy bundle is ready. Each tool
call uses its generated `<normalized-server>::Action::"<tool>"` action. Other MCP methods use
`Box::Action::"mcp:call"`.

For stdio MCP, `command[0]` accepts a bare program name or an absolute executable path. The
executable's filename names the alias the harness calls. The configured path selects the file Box
launches, even when that file is outside `PATH`. See [executable paths](../../docs/user/mcp.md#select-an-executable-by-path).

`[mcp.<name>] argument_wildcards = true` lets that local MCP `command` use `"*"`
for one complete argument. For example, `command = ["server", "--token", "*"]` accepts the
harness's token argument and starts the server with that value after `shell:spawn` permits the
effective command. The program, argument count, and fixed arguments must still match. This flag
defaults to false. See [argument wildcards](../../docs/user/mcp.md#argument-wildcards) for the
matching rules and offline schema generation limit.

For example, server `issues-mcp` and tool `SearchIssues` use
`issues_mcp::Action::"SearchIssues"`. Run `strands-box policy generate-schema` and copy the
exact UID from the `actions.cedarschema` it writes.

**Nothing else is an input.** The box accepts no policy flag, no box name, no proxy port, and no
mechanism value. It owns its own filesystem layout, composes the workload's
environment itself, and takes every containment grant from those four values.
`--work-dir`, `--bind`, `--read-path`, and `--home` are not box arguments; they
reach the workload as its own argv.

**MCP servers are `[mcp.<name>]` tables in the selected configuration**, one per server, each with a
`type`: a local `type = "stdio"` server names one `command` array, a remote `type = "http"` server
names `destinations`. They were a separate `.strands-box/mcp.toml`; folding them into the
selected configuration binds them to the exact authority source that `run` loaded. The authority
source floor refuses mutations by filesystem identity. Reads still require an authored policy
permit. This matters because the trusted `run` process starts the declared program **outside
containment**. The name is the table key, so it appears once.

Two properties of that table carry the design:

- **A credential declaration is not an authorization.** It says only what is attached to
  a request the policy already permitted; it can never make a destination
  reachable. An entry with no `secret` is refused, because a destination alone *would* be a
  reachability claim — which is the policy's to make.
- **The server name is policy identity.** An `mcp:call` decision reads it as
  `context.input.server`. The executable's filename names the alias, and that alias with its
  arguments selects the server, so the two values are not interchangeable.

## Policy

A Dogwood file — conventionally `.dw` — over fixed Box actions and generated MCP tool actions.
Dogwood is a Cedar superset, so an authored `.cedar` file loads unchanged; what `.dw`
adds is `when temporal { … }`, whose verdict depends on the history of effects already
recorded. An unknown action or undeclared attribute is a hard startup error, not a
request-time miss.

Filesystem effects authorize one of four customer-altitude actions — `fs:read`,
`fs:write`, `fs:delete`, `fs:move` — plus a reserved `fs:other`. The kernel's exact
verb rides `context.input.operation`, so a rule can permit listing a directory while
refusing to read the files in it:

```dw
permit(principal, action == Box::Action::"fs:read", resource);   // every read
permit(principal, action == Box::Action::"fs:read", resource)    // narrowed to enumeration
when { context.input.operation == Box::FsReadOperation::"enumerate" };
```

There are no group actions. A removed name — a fine per-verb name like `fs:read_content`,
or an old group like `fs:exec` — is a **hard load error** rather than a rule that matches
nothing. `fs:other` is declared and has no producer today: every kernel verb maps to one
of the four actions, and the slot is reserved for a verb upstream has not yet added. It is
its own action, so a permit written for a different verb never inherits it.

The rest of the fixed vocabulary is `Box::Action::"net:connect"`,
`Box::Action::"http:request"`, `Box::Action::"shell:exec"`,
`Box::Action::"shell:spawn"`, and `Box::Action::"mcp:call"`. MCP discovery adds one namespaced
action for each tool, and each tool grammar adds its `Tool::<name>` actions.

**There is no `net:response` action.** The reply is a phase of `http:request`. It takes no
decision, and one exchange records one `http:request::response` at reply time, carrying the
reply's `output.status`, so a temporal rule can count server errors; a rule cannot budget on a
reply's size.

**Four** enforcement points read the same authority, and each sees the actions it can enforce. The
egress gateway decides `net:connect`, `http:request`, and `websocket:connect`. The Strands Shell decides `shell:exec`,
`shell:spawn`, and `fs:*`. The Python interpreter decides `fs:*`. The local MCP broker decides
`mcp:call` and generated tool refinements. All four are adapters over the one `PolicyEngine` the
trusted `run` process holds for that box, so they share one decision history.

**A cap must be a `forbid`.** Permits combine by permit-overrides, so a second
`permit … when temporal { count < N }` scoped to a whole action grants everything the
narrower rules excluded — a budget that widens the policy:

```dw
// Wrong: this permits every command, not just the narrow rule's.
permit(principal, action == Box::Action::"shell:exec", resource)
when temporal { /* … count < 20 … */ };

// Right: composes by deny-overrides, so it can only subtract.
forbid(principal, action == Box::Action::"shell:exec", resource)
when temporal { /* … count >= 20 … */ };
```

One HTTPS call is **two** decisions: the L4 connect and the L7 request. The connect leg runs
before TLS, so it sees a host and a port and no more; the request leg runs after the gateway
terminates TLS, so it reads the method and the path.

```cedar
permit(principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.stripe.com" && context.input.port == 443 };

permit(principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.stripe.com"
       && context.input.method == "POST"
       && context.input.path like "/v1/charges*" };
```

The connect leg runs once per pinned address, so it is not one decision per exchange.
`http:request` is, which makes it the key for a counting rule.

The box loads the authored text and nothing else. Omitting the policy is
default-deny rather than unconstrained: an empty policy set holds no `permit`,
so nothing is reachable.

Egress is the enforced principal. The proxy asks the policy per request, and no
destination allowlist exists beside it.

<a id="experimental-history-timer"></a>
### History persistence

Box batches policy-history writes in every build, including `--no-default-features` builds.

The [operator guide](../../docs/user/policy.md#history-persistence-and-process-crashes)
gives the flush thresholds, explains which events a crash can lose, and describes the
impact on builds that previously persisted each event.

After successful startup, explicit shutdown first stops the workload, closes policy reload and discovery admission,
and joins the broker, discovery, native monitoring, and gateway connection workers.
Box then stops and joins the timer and performs the final history flush. Gateway shutdown
interrupts client sockets, and each upstream socket whose response head has arrived, while allowing
the existing upstream outcome handling to finish.
Cleanup after a startup error is best effort; it does not certify that every producer stopped.
Shutdown can wait for an upstream request or callback to finish; it has no fixed completion deadline.

A recorded timer failure stops the supervised workload and makes the run fail, even if
a later flush succeeds. A final-flush failure also makes the run fail; an earlier run
failure remains visible. If native monitoring cannot stop, Box reports the failure and
stops the timer without claiming a final flush after all producers stopped.

The [policy timer interface](../policy/README.md#experimental-idle-history-flushing)
describes explicit shutdown and completed-call counters.

## Egress targets

`.strands-box/box.toml` declares which host-side secret is attached at which
destination:

```toml
name   = "my-box"
policy = "policy.dw"        # relative paths resolve beside this file

[agent]                     # a trailing `-- ...` argv appends to `command`
command    = ["/Users/me/src/my-agent/run"]
workspace  = "/Users/me/src/my-agent"

[agent.env]
AWS_REGION = "us-west-2"

[agent.filesystem]
read  = ["/Users/me/src/my-agent"]
write = ["/Users/me/src/my-agent/target"]

[egress.stripe]             # the table key names the entry; a refusal quotes that name
destinations = ["api.stripe.com"]
secret.ref   = "env://STRIPE_SECRET_KEY"

[egress.anthropic]
destinations  = ["*.anthropic.com"]
secret.ref    = "env://ANTHROPIC_API_KEY"
secret.header = "x-api-key"

[egress.model]
destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
secret.ref   = "aws://prod"
```

| Key | Default | Meaning |
|---|---|---|
| `destinations` | required | One or more destinations this secret is attached at. Each is an exact host, a `*.` suffix wildcard, an explicit `:port`, and a path prefix or `/*suffix`. Not a regex. |
| `protocol` | `http` | What the destination speaks. `mcp` makes the gateway parse JSON-RPC frames and raise `mcp:call`; `http` is an ordinary request. |
| `secret.ref` | required unless a backend is declared | `env://NAME`, `aws://profile` (static keys), a bare `aws://` (the AWS default credential chain), `credsd://credential` (a credential the credsd daemon serves by that name), or a reference in a scheme that a `[secret-source.<scheme>]` table declares. No other scheme. See below. Beside a backend it must be `env://`, and it is phantom-only: the box provisions the placeholder and strips it, and never injects the real destination credential (the backend handles the destination's auth). |
| `secret.env` | `NAME` for `env://NAME` | The workload variable that holds the phantom, or a list of variables that each hold the same phantom. Required with a declared scheme. With `env://NAME` it is optional and equals or lists `NAME`; the box reads only `NAME`. Optional with a credsd token; without it the token route needs `secret.inject = "always"`. A signed route and a backend `auth` take none. Two entries with one variable and different references are refused. |
| `secret.required` | `true` | For a credential with a phantom: `false` maps to `PhantomCheck::Optional`, which forwards a request with no phantom without this credential and still refuses a foreign one. Refused beside `inject = "always"`. |
| `credential` | none | A named map of credentials, `[egress.<name>.credential.<id>]`, each taking the `secret.*` keys. One route names each secret once and attaches each at its own place; at most one signs, and it signs last. Refused beside `secret` and beside a backend. |
| `secret.type` | `aws`, with a warning | `credsd://` only: `aws` signs in the boundary, and `token` attaches the credential's access token behind a phantom and refreshes it near expiry. It accepts the placement keys of an `env://` route. Refused with every other scheme. A token route needs `secret.env` or `secret.inject = "always"`. |
| `backends.url` | — | A single backend this destination re-routes to, as `scheme://host[:port][/prefix]` (`https` or `http`; a path prefix is allowed, a query or fragment is not). Box dials the backend, presents the backend host (SNI, certificate, and `Host`), prepends the `url`'s path prefix to the agent's path, and keeps the original destination and path in policy and audit. At most one. |
| `backends.auth.ref` | — | `env://NAME`, or a reference in a declared scheme, for the backend's own token. The box attaches it (no phantom; it takes `backends.auth.header`, `backends.auth.placement`, `backends.auth.prefix`, `backends.auth.param`, but no `env`, `inject`, or `phantom_prefix`). A signed (`aws://` or `credsd://`) auth is refused, and an auth needs an `https` backend. |
| `secret.placement` | `header` | Where the credential lands: `header`, `basic_auth`, or `query_param`. |
| `secret.header` | `Authorization` | The header the credential is attached under. `header` placement only. |
| `secret.prefix` | `Bearer ` for `Authorization`, else empty | Literal text prepended to the credential in the header value. `header` placement only, and carries no braces. |
| `secret.param` | required for `query_param` | The query-parameter name the credential is attached under. |
| `secret.inject` | `phantom` | When the gateway attaches the real secret. `phantom` attaches it only to a request that carries the route's phantom, and refuses any other; `always` attaches it to every request to the destinations, and warns. `env://`, a declared scheme, and a credsd token only. |
| `secret.phantom_prefix` | `strands_box_` | The literal prefix the minted phantom carries, before its random suffix. `env://`, a declared scheme, and a credsd token only, so a harness that checks its key format accepts the phantom. |

Only a `credsd://` reference takes `secret.type`, because only its reference does not say what it
holds. The type is fixed when the configuration loads, before the box contacts the daemon, because a
token route mints a phantom at open and a signed route does not.

**A `[secret-source.<scheme>]` table declares the host program that reads a secret for a scheme.**
It needs no switch: `[experimental-features] secret-sources = true` has no effect, and `false` beside a table is refused. The table takes `protocol`, `command`, `output`, `pass-env`, `pass-secret-env`, `reads`, and
`deny`, and `credentials::SecretSourceCommand` checks the first five. A reference in that scheme is
then valid on an egress route and a remote MCP server (with `secret.env`), and on a backend
`auth.ref` and a telemetry `secret.ref` (with no placeholder variable). An `env://NAME` or
`secret://NAME` reference is refused when a `pass-secret-env` entry names `NAME`. The record stores
each declaration at record version 39. `record::config::secret_source` holds the table and its
checks. When a run starts, `run::secret_sources` checks each program file, prints one line for each
source on stderr, and runs each program once for each secret before a workload starts: the secrets
of telemetry targets first, then the others. The workload gets a placeholder in the `secret.env`
variable. `policy generate-schema` reads the secret of a remote MCP server through the same
declarations. `run::commands` protects each source program as it protects a configured tool
command: no write grant covers it, and no interpreter changes it. Before a program first starts,
`run::secret_sources` also refuses a grant that reaches a `reads` or `deny` path. Each
sandbox denies the `reads` and `deny` paths. The interpreters do not: policy alone decides a
read or a change of those paths through Strands Shell or Monty.

**A host pattern is not a reachability claim.** An entry says only what is
attached to a request the policy already permitted, so widening one attaches a
credential in more places and makes no new destination reachable — which is why
the pattern vocabulary is safe here. A host pattern that matches **every** host is refused, whatever its
spelling — `*` and every `*:<port>` form — because it would attach one credential to
every permitted request, including hosts the operator never considered. The refusal
asks the parsed pattern, not the text, so a suffix wildcard such as `*.example.com`
is still accepted. Two entries that could both match one request are refused at startup,
by overlap rather than by string equality, because such a request would have no
unambiguous credential.

An `env://` credential mints one phantom and places it in the workload's
environment under that name; the real secret is read by the box and never crosses
the boundary, and the proxy swaps the phantom back at the edge. Every destination that names
one variable, in one route or in several, shares that one phantom. A `secret.env` list places that
one phantom under each name. Each `credential.<id>` of a route opens its own vault on the route's
destinations, so the gateway runs one `CredentialCapability` per credential on one pattern.
A configuration with a credential table, an env list, or `required` stores record version 46,
which an older build refuses; one without them stores the version and content it stored before.

**Every process in the box gets every route.** The agent, each tool, and each MCP server receive
every phantom and every signing placeholder the box provisions. No table selects a subset, because
every process shares one gateway and the gateway cannot tell which process made a call. The box is
the credential boundary: if a process must not get a credential, put it in another box.

An `aws://` credential is a **signed route**. The box resolves the identity on the trusted side and
signs each request, so the workload holds no credential at all. It receives placeholder AWS
credentials, and the signed leg strips whatever it signed with before signing again.

**Both `aws://` forms resolve through the AWS SDK.** `aws://PROFILE` resolves only the named
profile: its static keys, `credential_process`, assume-role, or web identity. It never reads the
ambient `AWS_*` keys or instance metadata unless the profile, or a source profile of its role,
names one of them or the container endpoint as its `credential_source`, and a missing profile is
refused rather than signing as the ambient identity. A bare `aws://` resolves the default chain
under the host's ambient identity, with a warning
([credential sources](../../docs/user/egress.md#credential-sources)). AWS SSO and `aws login`
profiles are refused (the `sso` provider is compiled out), and the refusal names the missing
provider.

Because either form reads `credential_process`, which the trusted process runs outside containment,
an `aws://` route is a remote-code-execution path when the workload can write `~/.aws`; the shipped
box has no setting that refuses the bare form. See
[the egress guide](../../docs/user/egress.md#credential-sources) for both forms, the warning, and the
`~/.aws` rule.

**Only `env://`, `aws://`, and a scheme that a `[secret-source.<scheme>]` table declares are
accepted**, and the config load refuses the rest by name. `file://` resolves host-side and names no
variable for a placeholder, so the box cannot deliver a credential that the workload must present.
`op://` is accepted only when a `[secret-source.op]` table declares it. `secret.env` then names the
variable that holds the phantom. `cmd://` and `oauth2://` have no mint path at all. The vault still
dereferences `file://` and its built-in `op://` source for callers that need one secret and no
placeholder, such as an ingress front door. This rule narrows the config surface of the box, not
the surface of the crate.

A credential whose value is empty, only whitespace, or carrying a control character
is refused — at the config load for `env://`, and by the vault at box load for any
scheme. A value that cannot authenticate never becomes a binding.

`secret.placement` chooses where the swap happens: the `secret.header` value, the
`Authorization` header as the password half of a Basic pair, or the query parameter
`secret.param` names. A fourth placement splices the credential into the request path
and is **not available**: the policy and the audit inputs both read the path, so
`secret.placement = "url_path"` is refused by name. An `aws://` credential is
SigV4-signed inside the boundary across several headers, so it takes no header,
prefix, placement, or param, and it mints no phantom.

A route that cannot resolve is a startup error, not a bare request: a call meant
to carry a secret must not go out uncredentialed.

Refused, each at startup with the destination named:

| Entry | Refused because |
|---|---|
| `destinations = []` | An entry with no destination attaches its secret to nothing. |
| `destinations = ["*"]` | It would attach this secret to every permitted request. A wildcard needs a domain, as in `*.example.com`. |
| `destinations = ["*.*"]` | A misplaced wildcard names no destination. |
| `destinations = [""]` | A destination must name a host. |
| `destinations = ["api.test:0"]` | The port must be 1–65535. |
| `destinations = [".api.test"]`, `["api..test"]`, `["bücher.example"]`, or `["10.5"]` | No connecting host can equal it, and a resolver reads a name that ends in a number as an IPv4 address. Write the host without an empty label, and an internationalized name in its punycode (`xn--`) form. A trailing dot is removed at load, so `api.test.` loads as `api.test`. |
| A `[mcp.x] type = "http"` destination `*.example.com` | The gateway recognizes a remote MCP server by its exact host. |
| `secret.ref = ""` | A destination alone is a reachability claim. |
| `secret.ref = "STRIPE_KEY"` | A bare name is not a URI. |
| `secret.ref = "env://PATH"` | The box sets that variable itself. |
| `secret.ref = "env://UNSET"` | A phantom would stand in for nothing. |
| An `aws://` secret with any other `secret` key | A signature has no single attach location. |
| `secret.header = "X-Bad: injected"` | An HTTP field name is a token (RFC 7230 §3.2.6). |
| `heder = "x-api-key"` | An unknown key is a load error, not a silent drop. |
| Two entries whose destinations overlap | Such a request has no unambiguous credential. Checked by overlap, not string equality. |
| A signed (`aws://`/`credsd://`) `secret` beside a backend | A re-routed destination secret is phantom-only, so it must be `env://`; a signed secret mints no phantom to strip. |
| Two `[[egress.x.backends]]` tables | At most one backend per destination in this version. |
| A backend `url` with a query or fragment | A backend is an origin plus an optional path prefix; merging a query or sending a fragment is request rewriting. |
| A backend `url` host that another entry re-routes or declares as a remote MCP server | The box dials a backend directly, so the dial would skip that re-route or the server's `mcp:call` decisions. |
| A backend entry whose destination is not one exact host (a path, a wildcard, or several destinations) | A re-route is matched per connection (host and port), and the box presents the backend host on the wire, so anything but one exact host would bypass the backend or reach it with the agent's host lost. |
| A signed (`aws://`/`credsd://`) `backends.auth` | A re-route rewrites the `Host`, which invalidates a SigV4 signature. |
| A `backends.auth` on an `http` backend | A credential does not ride a plaintext upstream. |

`destinations = ["*.example.com"]` and `destinations = ["api.example.com/v1"]` are
**accepted**. Both narrow which requests carry the credential, and neither makes a
destination reachable.

## Box directory and filesystem

`box_dir` selects the root and does not grant workload access. It is required and absolute. The box
creates that one directory with mode `0700`, owned by the current operating-system user, when its
parent exists, and creates no directory above it. An existing symbolic link at that path, or at any
child the box creates, is refused rather than followed. Box validates and opens the root, then uses
the opened directory identity for persistent and generated state. It stores an immutable `box_id`,
the one a library caller supplies through `RunOptions::box_id` or one it generates, and creates the
children. The root persists across runs, so an agent's logins, caches, and history
persist with it. Everything below is relative to `box_dir`:

```text
bin/{zsh,bash,sh,python3,python}  0500 aliases — the interpreter aliases, prepended to PATH
run/box.sock                 the broker's one socket, connect-only
trust/cert.pem               0400, the proxy's ephemeral CA certificate
private/box.toml             0600, the stored record — never named to the workload
private/box.toml.pending     0600, the staged record a commit renames into place
private/configured           0600, the marker binding a committed record to its inode
private/policy.dw            0400, the box's copy of the policy — unreachable too
private/live.json            this box's port and the run process id, while it is running
private/.lock                the flock one run holds, which is what proves ownership
private/dogwood.redb         the durable policy history
private/alias-image.stamp    which installed image the placed aliases were copied from
private/telemetry/records.jsonl  the default destination, when no target is declared
private/containment/         one config per profile digest
private/trampoline/          the verified trampoline image, named by its digest
private/mcp/                 where a local MCP server is started
```

**The box owns nothing above `box_dir`.** There is no product directory under the operator's home,
and no namespace a verb can enumerate: a caller holds the path, so Box cannot locate a box it was
not handed.

Each executable filename that a declared MCP server starts from adds one more alias to `bin/`.
Servers that share a filename share its alias, and the alias's arguments select the server.

**There are four children, and none of them is a home.** `HOME` is the operator's own home unless
`[agent] env.HOME` names another directory, and the box copies no configuration into the box
directory. `box_filesystem.rs::home_is_the_operators_unless_the_agent_declares_one` pins the
default.

`private/` is the tree no profile placeholder names, which is what puts the record,
the policy copy, and the containment configs out of the workload's reach.

Distinct directories are distinct boxes and share no state. The `box_id` labels a box but does not
locate it. A generated one is `box-` and 16 lowercase hexadecimal digits. A supplied one is a prefix
of 1 to 15 letters, digits, `.`, `_`, or `-`, then `-` and 16 lowercase hexadecimal digits. A box
that already has an ID refuses a different supplied one, so a box first run without a supplied ID
keeps the ID it generated. `run` checks a supplied ID's format before it starts, so a malformed ID
does not use up the process's one `run` attempt.

## Workload

The program is resolved once, and the resolved path becomes the profile's single
`process-exec` literal:

- an absolute path is used as authored;
- a relative path with a separator is refused, because no directory is its root;
- a bare name is searched on this process's own declared search path.

The profile permits one literal, so a wrapper script found that way needs an `exec` grant on the
interpreter it runs. The box reads what `box.toml` gives it.

That search path is `env.PATH` when the table declares one, the operator's `PATH` when it does
not, and `/usr/bin:/bin` when neither is set. It is a resolution input, not a grant. A candidate
that is not an executable regular file is refused.

## The Shell

The workload has no host shell: the profile permits exec on the literals the box
granted and nothing else, so `/bin/sh` and `/bin/zsh` are refused by the kernel.
What it has instead is five aliases on its `PATH` — `zsh`, `bash`, `sh`, `python3`,
and `python` — each forwarding to an interpreter hosted by the trusted `run` process, which asks the
policy before parsing anything:

```text
strands-box run                        holds the box's ONE Policy
├── Strands Shell   (one per REQUEST) ─┤
├── Monty / Python  (one per REQUEST) ─┤ all on that same Policy
├── egress gateway ───────────────────┘
└── strands-box-contain-trampoline → workload
                    └── bin/{zsh,bash,sh,python3,python} → run/box.sock
```

All five aliases reach the one socket; `argv[0]` selects the interpreter.

An unmodified agent harness needs no changes — it resolves `zsh` off `PATH` and gets
the alias. `shell:exec` governs each resolved command; the Shell then resolves each
filesystem effect out of it and authorizes those individually as `fs:*`, which is
what makes an `fs:` rule enforceable rather than advisory.

**One Shell per request**
([no state crosses a call](../../docs/design/decisions.md#no-state-crosses-a-call-boundary)):
each connection builds its own, so no cwd, variable, or function crosses a request boundary,
and there is no queue or shared worker. Two runs share *authority* — one policy, one
history — never a mutable session.

The Shell runs outside the workload's Seatbelt domain, reached only over a pathname
socket, because it is a large parser fed attacker-controlled text. Four properties keep
that boundary honest:

| Property | Why |
|---|---|
| The alias image has no serving role at all | The workload can exec the alias, so a `--serve` flag would let it start its own Shell with no policy. The role is gone rather than guarded |
| The alias derives its socket from its own path | An argument would let the workload aim requests at a socket it controls |
| The hosted Shell has no network of its own | It is not behind the proxy, so egress there would bypass the only governed route |
| The Shell's binds are **not** a floor | It gets one bind per reachable root, so the scope alone withholds nothing an operator keeps there. Policy decides every operation inside them, and deny-only floors sit beneath policy. |

The floors are not the bind scope. The product-state floor refuses the box product directory and
every authority source this run loaded, whatever a rule permits. The authority-source floor refuses mutations to the exact configuration and
policy identities that this run loaded. Reads of those sources still require an authored policy
permit, and an unrelated file with the same basename remains ordinary data.

The alias is a hard link to the installed `strands-box-sock-alias` when the scaffold and
the install share a filesystem, and a length-verified copy of it otherwise. Since the
scaffold lives under `$TMPDIR`, the copy is usually what happens.
`strands-box-sock-alias` must be installed beside the box executable, like
`strands-box-contain-trampoline`.

A denied command exits `126` and produces no output; a Shell failure exits `125`.
The alias never falls back to a host shell — that would run the exact command policy
was asked about.

Three facts about the hosted Shell are worth knowing.

- **The trusted `run` process is not itself OS-contained**, and it hosts the Shell beside the in-memory
  CA key and the resolved secrets. What holds is *mediation*, not a process boundary: the
  Shell asks policy before every operation, and the deny-only floors above protect the
  run process's own state whatever a rule permits.
- **Every `Shell` is `!Send`** (one `Rc` field in Strands Shell), and a command future
  is not `Send` either. So each connection gets its **own thread** and its own
  current-thread runtime. `ShellSpec` is `Send`, which is what crosses that boundary; the
  Shell is built on the thread that serves it. A non-yielding command — the embedded Lua
  interpreter — pins its own thread and nothing else. The broker serves 64 connections at
  once and reaps one before it accepts the next.
- **Strands Shell embeds a Lua 5.4 C interpreter**, non-optionally. Its `io.popen` and
  `os.execute` bypassed `shell:exec` admission until 2026-08-08
  ([one admission point](../../docs/design/decisions.md#one-admission-point-after-resolution)). That is
  **closed**: admission moved into the one function every command-text route funnels
  through, so `find -exec` and `xargs` closed with it. `lua_popen_is_judged_by_policy` in
  `tests/box_shell.rs` is the guard, and it runs.

## The workload's environment

Composed by the box, not inherited. Box-owned values are applied last, so a
credential phantom can never displace proxy routing or CA trust:

| Variable | Value |
|---|---|
| `HOME` | The operator's own home, unless `[agent] env.HOME` names another. It grants no reach either way |
| `PWD` | The process's own `workspace`. It is the working directory, and it grants nothing |
| `USER` | `strands-box` — the operator's real username never reaches the workload |
| `PATH` | The box's alias directory, prepended to this process's own declared `PATH` |
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | The box's proxy on localhost, with this run's token as the password of the URL |
| `NO_PROXY`, `no_proxy` | `127.0.0.1,localhost`, so only loopback bypasses the proxy |
| `NODE_USE_ENV_PROXY` | `1`, so a Node harness reads the proxy names |
| `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`, `AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` | The proxy's ephemeral CA |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL` | This box's loopback collector, and `http/protobuf`. Always set |
| one per `env://` binding | The minted phantom |

A `contain_egress = false` process gets none of the proxy and CA rows above. Its table's `env` may
set them instead.

`PATH` is composed rather than owned. The box prepends its alias directory and keeps the rest, so
an alias wins a bare-name search while the operator's own tools stay resolvable. A profile still
permits exec on the literals the box granted, so a longer `PATH` advertises nothing the box will
run. `a_declared_home_and_path_win_beneath_cores_names` pins the order.

`TERM`, `TMPDIR`, `LANG`, and `TZ` are the operator's to set, in `env`.

## Use Box as a Rust library

Link the `strands-box` package in `crates/box`, then call:

```rust,no_run
let exit_code = strands_box::run("/absolute/box.toml".into(), Vec::new(), Default::default());
```

This runs the existing Box command in the calling process and waits until it finishes.
By default, it uses the process's terminal and returns its exit
code. The second argument appends arguments to `[agent] command`.
Use `RunOptions::terminal` to supply the workload's terminal and `RunOptions::on_ready`
to start host threads after hardening and signal registration, before workload setup.
Use `RunOptions::policy_decisions` to receive each policy decision in memory as the box makes it
(see [Policy decisions for a library caller](#policy-decisions-for-a-library-caller)).
Use `RunOptions::events` to learn, in memory, why the box itself failed
(see [Run events for a library caller](#run-events-for-a-library-caller)).
Use `RunOptions::box_id` to give a new box your own ID, such as
`my-app-3f9a1c0e7b2d4a6f`: a prefix of 1 to 15 letters, digits, `.`, `_`, or `-`, then `-` and 16
lowercase hexadecimal digits. Box stores it, prints it, and labels telemetry with it. A box that
already has an ID refuses a different one. Without `box_id`, Box generates `box-` and 16
hexadecimal digits.
Call it before starting application threads or loading secrets, and use one Box workload
per host process. Later `run` calls fail, even if the first call failed, unless `run` refused a
malformed `box_id`.
Ship the matching Box helper binaries beside the host application.

A run raises the open-file limit of the calling process, as
[every box does](../../docs/user/config.md#agent-and-toolname), and does not put it back when the
run ends. The host application keeps the raised limit, and each process that the application starts
itself inherits it.

To replace the running box's policy from a host thread:

```rust,no_run
strands_box::reload(&[strands_box::Policy {
    origin: "policy.dw".into(),
    text: new_policy_text,
}])?;
```

`reload` waits until the change takes effect. Invalid policy returns `ReloadRefused` and leaves
the current policy in place. An empty list denies all policy requests. Policy files and the
OS sandbox stay unchanged. A box must be open; `on_ready` runs too early.
Use `ReloadRefused::is_not_running()` to distinguish that case from a rejected policy.
A rule for an MCP tool can reload only after Box loads that server's tool definitions.
Without them, even reloading the unchanged policy is refused. If policy blocks discovery,
waiting will not help. The current policy stays in place.
A reload that changes which `[enrichment.<name>]` entries the rules read is refused too, as
[rules on an enrichment answer](../../docs/user/policy.md#rules-on-an-enrichment-answer) states.

To check the workload caps a tool will write into `[limits]`, before it writes them:

```rust,no_run
use strands_box::{ResourceLimit, ResourceLimitRefusal};

match strands_box::check_resource_limits(&[(ResourceLimit::Memory, "\"8GB\"")]) {
    Ok(()) => {}
    Err(ResourceLimitRefusal::Invalid(limit)) => eprintln!("must be {}", limit.requirement()),
    Err(ResourceLimitRefusal::SoftWithoutMemory) => eprintln!("set memory too"),
}
```

Each value is TOML text, read as `[limits]` reads its key. The check passes or refuses the same
values on every platform; whether this host can enforce a cap is decided when the box starts.

To generate policy schemas:

```rust,no_run
let exit_code = strands_box::generate_policy_schema(
    "/absolute/box.toml".into(),
    "/absolute/schemas".into(),
);
```

## Policy decisions for a library caller

A program that runs a box through the library can receive each policy decision as the box makes it,
without reading a records file. Make a channel with `policy_decisions(capacity)`, pass its sender in
`RunOptions::policy_decisions`, and read the receiver from a thread that `RunOptions::on_ready`
starts, because a host starts its threads only after hardening.

```rust
let (sender, receiver) = strands_box::policy_decisions(4096);
strands_box::run(config, workload, strands_box::RunOptions {
    policy_decisions: Some(sender),
    on_ready: Some(Box::new(move || {
        std::thread::spawn(move || {
            while let Ok(decision) = receiver.recv() {
                if !decision.permitted {
                    eprintln!("denied {} {} ({})", decision.action, decision.resource, decision.rule);
                }
            }
        });
        Ok(())
    })),
    ..Default::default()
});
```

A `PolicyDecision` holds the values that the decision's record states in its
`strands.box.policy.*` attributes: the time, the verdict, the action and its category, the
resource, the rule, the cause, and the reason. It carries no `strands.box.enrichment.*` value, so
a caller that needs what an enrichment helper answered about a `net:connect` reads the decision's
record. The channel reserves room for `capacity` decisions
when it is made. The box never waits for the reader. When the channel
holds `capacity` unread decisions, the box drops the next one from the channel, and
`PolicyDecisionReceiver::dropped` counts it. The records file and the telemetry targets still
receive it as their `include` lists select. `recv` waits for the next decision. Once the run has
ended and the channel is empty, it returns an error, and `try_recv` and `recv_timeout` return
`Disconnected`, so the reader above stops with the run. While the run goes on, they return `Empty`
and `Timeout` instead.

## Run events for a library caller

A program that runs a box through the library can learn what happened to the run without reading
its stderr or a records file. Make a channel with `run_events()`, pass its sender in
`RunOptions::events`, and read the receiver after `run` returns.

```rust
let (sender, receiver) = strands_box::run_events();
let code = strands_box::run(config, workload, strands_box::RunOptions {
    events: Some(sender),
    ..Default::default()
});
while let Ok(event) = receiver.try_recv() {
    match event {
        strands_box::RunEvent::Refused { code } => eprintln!("box failed: {code:?}"),
        _ => {}
    }
}
```

When the box itself ends the run, before or after its workload starts, it sends one
`RunEvent::Refused` with the [message code](../../docs/user/message-codes.md) of the failure's
stderr line, such as `B0101` or `B0114`. The code holds no path, host, or message; the message
still goes to stderr. An error or warning in a run that keeps going, and a workload that exits
non-zero, send nothing. The channel is unbounded, so no event is dropped. `RunEvent` may gain
variants, so match it with a wildcard arm.

## Running

`strands-box-contain-trampoline` must sit beside the `strands-box` executable; the box resolves it
only there and does not search `PATH`.

```sh
cargo build -p strands-box -p strands-box-containment

# Write .strands-box/box.toml and policy.dw.
cd ~/workspace/service
target/debug/strands-box run --config .strands-box/box.toml
target/debug/strands-box run --config .strands-box/box.toml -- "summarize this repository"
```

The first `run` validates the complete configuration and authority sources, creates `box_dir`, and
starts `[agent] command`. The second appends its trailing argv to that command. A later run
refreshes changed authority and launches another workload. The box directory persists until the
caller deletes it: end the `run` process to stop a box, and remove the directory to delete one.
The kernel releases the ownership lock however the run dies, so a killed run leaves no box a later
`run` cannot take.

The workload runs in its own process group with the terminal handed to it, so
job control and Ctrl-C behave as they would outside the box. `SIGINT` is
forwarded to that group; the group is terminated and the terminal restored when
the run ends, however it ends. The exit code is the workload's, or `128 + signal`
when it died from one. A run whose agent exited with 0 exits with 1 when Box could
not copy its [redirected input or output](../../docs/user/config.md#redirected-input-and-output).
A containment setup failure is reported as its stage —
config read, config validation, containment apply, target environment, or target
exec — and is never confused with an authentic workload exit.

## Tests

```sh
cargo test -p strands-box --all-features
```

The credential end-to-end suite and its `box-egress-probe` workload are gated
behind the non-default `test-support` feature, so a normal build produces neither.
`tests/box_credentials.rs`, `tests/box_filesystem.rs`, and `tests/box_shell.rs` drive the
shipped binaries: they assert what the kernel, the proxy, and the shim actually did, not
what a rendered profile says. They run on macOS, and on Linux where the namespace launcher
is the selected backend and the host permits it. They are not macOS-only. Each such
assertion announces its own skip, so watch for a `skipping:` line rather than reading a
green run as a run.

`box_shell.rs` runs `/bin/bash` as its workload, because it resolves `zsh` off `PATH`
exactly as an agent harness does, so the test exercises routing without an installed harness.
It covers both directions: a permitted command routes and returns, an unpermitted one
is denied with no output, a temporal cap denies after its budget, host interpreters
are refused, the workload cannot start its own serving shim or replace the socket, and the
shim's policy is unreachable from inside.
