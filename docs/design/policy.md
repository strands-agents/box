# Policy

Policy decides each operation that the box's trusted process performs for the workload. This page
explains where those decisions happen, how the engine records history, and which policies it refuses
to load. It is for security evaluators and contributors. To write a policy and run a box, start with
[getting started](../user/getting-started.md).

## What the Dogwood policy engine provides

Dogwood decides requests from their details and recorded history. Box's built-in components submit
those requests from outside the agent's sandbox.

A policy can check file paths, command arguments, and Model Context Protocol tool arguments. This
lets the operator permit a tool while refusing particular requests to it.

[Dogwood extends Cedar](decisions.md#the-engine-is-dogwood), a declarative policy language, with
temporal rules that use recorded events within a time window. Strands Shell, Box's shell
interpreter, and Monty, Box's Python interpreter, share one engine with the egress gateway and MCP
broker. The gateway checks outbound requests, and the broker checks and routes MCP requests. Their
[shared history](#one-engine-and-its-the-only-authorizer) lets a rule connect a file operation with
a later network request.

For example, a policy can refuse web requests for five minutes after Monty reads a designated file.
The same request can pass before the read and fail afterward. Box enforces the rule when the request
occurs.

Only events submitted by Box's built-in components enter this history. A file read through the
agent's own system calls does not. The operating system decides whether that read is allowed from
the agent's filesystem grants, which specify paths and access modes.

## Where policy sits

A box has two enforcement tiers. The sandbox grants come from `box.toml`, and Box fixes them before
the first process starts. They bound the system calls the workload makes itself. Policy comes from
`policy.dw`, written in Dogwood, a superset of Cedar that adds history rules. See [the policy
language is Dogwood](decisions.md#the-engine-is-dogwood). It decides each request the workload makes
through the box's trusted process: a command or file operation in Strands Shell, the box's shell; an
`os` call in Monty, the box's Python; an outbound connection or HTTP request through the egress
gateway; and a message to an MCP server.

Each tier covers its own route. When a list in `[agent.filesystem]` grants a path, the workload
reaches it directly, and policy never sees that access. See [a direct grant replaces the policy
decision](decisions.md#a-direct-grant-replaces-the-policy-decision). The same goes for what a tool
or a local MCP server does on its own, inside its own sandbox. See [a tool reaches only the paths
its own lists name](decisions.md#a-tool-reaches-only-the-paths-its-own-lists-name), [a stdio MCP
server runs contained](decisions.md#a-stdio-mcp-server-runs-contained). In the other direction, a
`permit` never changes what the workload's own system calls reach.

Strands Shell and Monty can access anything under the operator's home when policy permits it. An
`fs:read` permit without a path condition therefore exposes `~/.ssh` and `~/.aws` through either
interpreter. This is the product's widest exposure. The reachable paths check described below does
not protect those paths. See [credential paths have no additional protection from the
interpreters](decisions.md#no-credential-floor-sits-beneath-the-interpreters).

## One engine, and it's the only authorizer

Each box runs exactly one policy engine, inside its own trusted process, and every caller asks that
engine. See [a box has exactly one policy engine](decisions.md#one-policy-engine-per-box). One
engine means one history, so a rule can make a network decision depend on something the workload
read through Strands Shell. With two engines, that rule would load in both and match in neither.
Every decision runs in-process, behind one lock, and the engine makes no network call. The one
outside call is an `[enrichment.<name>]` helper program, which Box asks about a DNS name
before the first `net:connect` decision on a host, or about a request body before its
`http:request` decision, when the answer can change that decision, or about a response body before
the workload receives it, when a history rule reads that answer. Its
answer reaches the engine as a fact on the request or its outcome. See
[every decision is local, and an enrichment helper is the one outside
call](decisions.md#every-decision-is-local-and-in-process). The engine itself is the
published Dogwood engine, pinned to an exact version, and everything Box adds around it sits behind
one facade. See [the policy crate exposes one
facade](decisions.md#the-policy-crate-exposes-one-facade).

Policy is the only authorizer. The engine has no compiled-in rules, so an empty or absent policy
denies everything. A `forbid` overrides a `permit`, and the engine denies a request when no `permit`
matches it. Adding a `permit` can only widen access. A restriction, including a cap or rate limit,
must therefore use a `forbid`. See [composition is
deny-overrides](decisions.md#deny-overrides-composition-with-no-compiled-rule-tier).

Every other check on a mediated path can only refuse access. It can reject an operation that policy
permits but cannot permit an operation that policy denies. See [the policy is the only decision
authority](decisions.md#the-authored-policy-is-the-only-decision-authority).

- The reachable paths check runs in the Shell and Monty after the engine. It refuses the box
  directory, the `box.toml` and policy this run loaded, and anything outside the operator's home and
  the workspace. It also refuses writes, deletion, replacement, and enclosing-path changes for
  configured tool programs, the programs of declared secret sources, and the [installed trusted
  binaries](binaries.md#trampoline---strands-box-contain-trampoline). Reads of these files remain
  subject to policy. Policy decides first, so a counting rule still sees the attempt, and the
  refusal is recorded beside policy's verdict.

Cloud metadata protection comes from the operator's policy. The gateway asks policy about the
destination before name resolution and about each resolved address before it connects. It has no
built-in metadata block. See [cloud metadata protection is
policy](decisions.md#the-ssrf-and-metadata-floor-is-compiled-beneath-policy). The [egress
guide](egress.md#cloud-instance-metadata) describes the required rules.

## How a request is decided

Each caller asks about its own boundary, and the action name says which boundary that is.

```mermaid
flowchart LR
    workload["Workload in the box"]
    callers["Strands Shell, Monty,<br/>egress gateway, MCP broker"]
    engine["Policy engine<br/>one per box"]
    history[("Durable history")]
    workload -->|"command, file operation, request"| callers
    callers -->|"request"| engine
    engine ==>|"verdict"| callers
    callers -.->|"outcome, after the effect"| engine
    engine -->|"append each event"| history
```
 Both interpreters use the same `fs:*` actions. See [one principal, one resource, and the action
scopes the rule](decisions.md#one-principal-one-resource-and-the-action-scopes-the-rule):

| Caller | Actions |
|---|---|
| Strands Shell | `shell:exec` or `shell:spawn` per command line, and `fs:read`, `fs:write`, `fs:delete`, or `fs:move` per file operation |
| Monty | `fs:read`, `fs:write`, `fs:delete`, or `fs:move` per `os` call |
| Egress gateway | `net:connect`, `http:request`, `websocket:connect`, and `mcp:call` with its per-tool action for a remote MCP server |
| MCP broker | `mcp:call` with its per-tool action for a local MCP server |

The Shell asks once per command line, after it has resolved the program, and then once per file
operation the command makes, on the resolved path. See [the Shell asks policy at two
levels](decisions.md#the-shell-checks-policy-at-two-levels).

Each decision changes history. The engine appends the request before evaluating the rules.
Box batches history writes, so a verdict can return before its event reaches disk.
After the operation runs, the caller records how it ended. Only these trusted callers write
history, and the workload never does. See [only trusted
enforcement points submit history](decisions.md#only-trusted-enforcement-points-submit-history).

## What a history rule sees

A history rule, which Dogwood calls a temporal rule, is an ordinary `permit` or `forbid` with a
`when temporal { … }` clause. See [a temporal rule uses the same closed
context](decisions.md#temporal-rules-ride-the-closed-context). For each action, the history holds
three kinds of event:

- `::request` for every recorded attempt, whether it was allowed or denied.
- `::response` for an operation that happened, or may have happened, and for every connect,
  including one that failed.
- `::error` for any other operation that definitely didn't happen.

An MCP call records only `::response`, both as `mcp:call` and, for a `tools/call` a per-tool action
decided, as that tool's action with the request's `input`, after
[MCP argument projection](mcp.md#per-tool-actions-and-their-arguments).
A completed call is a response whatever
the server replied, and so is a cancelled or uncertain one, so a budget over responses can't be
escaped by making calls fail. The tool's response carries `output.reply`, a string that says how the
call ended, so a precondition can require `result` and exclude a failed or abandoned call. For a tool
that declares an `outputSchema`, a `result` also carries `output.structured`: the reply's
`structuredContent` reduced to the declared fields, converted like `input`, and absent when a
required field doesn't conform; an optional field that doesn't conform is left out. Like `input`,
it has no size limit of its own: the stdio frame limit and the gateway's response limit bound it. The stdio broker reads each reply frame. The gateway copies a
`tools/call` reply as it streams to the workload, after credential redaction, so history sees the
bytes the workload saw, and hands the copy to the request's `ReplyObserver` once the reply matching
the request's JSON-RPC id has passed. A reply over the gateway's response body limit (16 MiB),
compressed, cut off, or without that reply records `indeterminate`, and so does a reply that only
accepts an MCP task or has a `resultType` other than `complete`, such as `input_required`, because
it isn't the call's answer and Box doesn't record the later one. The load refuses a rule that
reads an MCP `::error`, or an `output.reply` value Box never records. `output.reply` is a string
rather than a Box enum type because each MCP server's generated schema is stored in the history, and
the previous release validates it against its own Box schema at startup; a new Box type there would
make it drop the schema and reset every per-tool rule's history.

For an MCP command with [argument wildcards](../user/mcp.md#argument-wildcards) enabled, the
`shell:spawn` request records the alias name and effective launch arguments, including the received
values in the `*` positions. The `program_path` field identifies the resolved executable file.

A metadata read has occurred once the workload receives its answer. A Shell `test -e`, `test -L`, or
`test -r` on a missing file in an existing folder therefore records a `::response`. The same applies
to Python's `os.stat()` and `Path.exists()`.

A path that cannot be resolved can also produce a `::response`, even though the reachable paths
check refuses it. Examples include paths below a missing folder or a folder the surrounding OS will
not let Box search. Box records a `::response` only if the path is within the reachable paths, has
no `.` or `..` component, crosses no symbolic link in a folder Box can inspect, and is outside Box's
own state.

Other checks that Box refuses produce a `::error`. They cannot satisfy a precondition that requires
a `::response`. This includes reachable paths refusals outside the cases above and changes between
the decision and the check. Strands Shell detects any namespace change; Python detects a symbolic
link substituted into the path. A cap on attempts uses `::request` because it includes denied
attempts.

Each recorded request carries a nonempty `requestId`, and each response or error recorded for it carries the same value.
A request can record more than one response: a Shell write to a file records `descriptor_issued` when it opens and how it ended when it closes.
Box allocates the identifier from the next durable log offset while holding the engine lock.
Offsets distinguish identical concurrent attempts and continue across reopening and pruning.
The public interface returns an opaque request token with the verdict and requires that token when recording an outcome.
A token belongs to the opened engine. Reload preserves it; a separately opened engine refuses it.

One gateway exchange can contain separate HTTP and MCP requests, each with its own identifier.
A filesystem rename also has separate checks for its source, source contents, destination removal, and destination mutation.
Each recorded outcome uses its own check's token, and every outcome of one check uses that check's token. A check that records no outcome remains request-only.
Existing events without identifiers remain unchanged; their other facts and recovered monitor state remain available.
Those events cannot satisfy a predicate that requires `requestId`, because the missing association cannot be reconstructed.

On `shell:exec`, `input.cwd` names the Shell's working directory. For programs launched through
Strands Shell, Box selects the launch directory before the `shell:spawn` decision. The selected
`[tool.<name>]` or `[agent]` table's `workspace` takes precedence. Otherwise, Box uses the caller's
resolved directory inside the agent's workspace or the selected table's `read`, `write`, `list`,
and `metadata` trees. Box uses the agent's workspace for other caller directories.

Both actions use `~` for the operator's home and `~/…` for a directory below it. A directory outside
that home stays absolute. The decision, request event, and outcome event use the same spelling.
For `shell:spawn`, Box uses the selected absolute directory to start the program. A tool grammar maps
a command line to a policy action for that tool. For programs launched through Strands Shell, that
action uses the same selected launch directory, with an absolute `cwd` in decisions and history.

If Box cannot select or resolve a directory for a Strands Shell launch, policy checks the Shell's
original directory. The command then follows its existing dispatch and failure path. Before that
program starts, Box checks that its launch directory matches the absolute directory retained from
the policy check.
The caller's Shell keeps its own working directory.

Each caller fills in the outcome from what it saw. A filesystem response carries `output.result` as
`completed`, `descriptor_issued`, or `indeterminate`, so a rule that counts certain completions can
leave the other two out. A shell response carries the command's exit status as `output.status`, and
a command that a signal killed records 128 plus the signal number, so a rule can require a passing
test before it permits a commit. A connect response carries `output.connected`, which is false
only for a connect that definitely failed. A refused connect still tells the workload that the port
is closed, so it is a `::response` and a cap on connects counts it, and a rule that needs an open
socket requires `output.connected: true`.
In a box that declares `[enrichment.<name>]` tables, the `net:connect` events carry the
`input.enrichment` record that the decision read, so a history rule can count unanswered hosts or
match a past label, and the `http:request` events carry the body tables' record, never the body.
An `http:request::response` event also carries the response tables' answer as
`output.enrichment`, recorded before the workload receives the response, so a rule can refuse later
egress after a labelled response. See
[enrichment before the host decision](egress.md#enrichment-before-the-host-decision),
[enrichment before the request decision](egress.md#enrichment-before-the-request-decision), and
[enrichment before a response is released](egress.md#enrichment-before-a-response-is-released).

For an HTTP request, the gateway records accepted request bytes and any received status when the
upstream response completes, fails, or reaches its deadline. HTTP MCP calls record their outcome at
the same point. If the workload disconnects or the gateway refuses delivery, the gateway discards
the remaining body under the same deadline before recording the outcome. Gateway shutdown ends a
body whose status has arrived and records the outcome then; a request still waiting for its status
keeps the deadline, so its record keeps a status that arrives during shutdown.
Partial or uncertain outcomes still count as `::response`, which does not prove tool success.
Response delivery adds no second policy event.

For stdio MCP item calls, the broker records terminal outcomes before client delivery.
A modern cancellation records an indeterminate outcome for an admitted call.
The broker records the same outcome for admitted calls still pending after it stops the server.
A valid `input_required` result received before cancellation records no outcome.
See [MCP call accounting](mcp.md#modern-stdio-requests).

Because a denied attempt is still a `::request`, asking and being refused satisfies a precondition
keyed on `::request`. Key a precondition on `::response` instead. See [temporal rules are enforced
against recorded history](decisions.md#temporal-rules-are-enforced-against-recorded-history).
Counting differs the same way. Each request is appended under the one lock before the next is
decided, so a `::request` count includes every earlier attempt, and a budget keyed on `::request`
admits exactly N attempts, even when they arrive together. A `::response` count only sees recorded
outcomes, so several requests in flight at once can each pass before any outcome is recorded.

A `when temporal` clause names one action, with no group, no `or`, and no wildcard, so a budget over
several actions needs one clause per action. See [a temporal rule names one
action](decisions.md#a-temporal-rule-names-one-action). Every window is capped at 24 hours, which is
Dogwood's default, and a longer window refuses to load.

## Durable history

Each box keeps one history file, `<box_dir>/private/dogwood.redb`, and a restart reuses it. See
[history is durable per box](decisions.md#history-is-durable-per-box-and-has-no-rewind). A restart
recovers the last persisted history; a crash can lose newer events, allowing requests that would otherwise exceed a limit.
The history follows these rules:

- Opening the engine recovers the persisted history in full, or the run fails. The box never falls back to an
  empty history. A damaged file refuses the next run and is left as it was found. The run also
  refuses when the box's record says it has run before but the history is missing or empty, and when
  a history exists but the record says the box has never run.
- After a policy edit, unchanged history rules keep their state. New or changed rules start with
  empty state.
- A rule whose head names only per-tool MCP actions keeps its state across a restart, although its
  schema arrives only when the server lists its tools again. Box keeps it installed under the server
  schemas the history declares, and holds the calls it decides until they arrive. It starts with
  empty state when the new tool list doesn't validate it, or when the server doesn't list its tools
  in that run. A rule whose head names a Box action and whose `when temporal` clause reads a
  per-tool action starts with empty state at each run. See [discovery serves the schema-independent
  subset](decisions.md#discovery-serves-the-schema-independent-subset).
- The engine timestamps each event from the system clock. Callers cannot supply timestamps. If the
  clock steps backwards, timestamps keep moving forward, so rolling the clock back doesn't free a
  budget. The cost is that a restriction can outlast its window a little. If history is stamped
  more than five minutes ahead of the clock, the box refuses to open it. During a run, the engine
  refuses to timestamp an event while the gap exceeds five minutes, so the box denies that request
  without appending it. A refused request doesn't persist: the next request within the bound is
  decided.
- If a request's append fails, the engine denies that request. If recording an outcome fails, the
  caller warns on stderr, and the engine keeps the event. Before each later decision it records the
  kept events first, and it denies every request until they append. It also records them when the
  engine shuts down. An event that still can't append then, or a run that is killed, is lost, so
  that effect doesn't count after a restart.
- The engine checkpoints as events accumulate and removes events outside the longest window. This
  bounds the file size by the window rather than the box's lifetime.

Recovery preserves each event's path spelling. Older shell events can carry an absolute `cwd` below
the operator's home. A temporal predicate on `~/project` does not match those events. Box does not
translate those stored values.

History is not an audit record and has no tamper evidence. It cannot be rewound or shared by boxes.
The operation and its recorded outcome do not commit together. If the process stops between them,
the history omits that outcome and a `::response` count is too low.

### Dogwood upgrades

Box pins the Dogwood language and local engine packages to 1.1.2. The adapter marks new history
with Box-owned compatibility generation `1` under `box.dogwood.history-generation`. The generation
identifies compatible saved policies and activity, independently of the package versions. Change it
only when recovery or policy/state identity changes make existing history incompatible. Compatible
package upgrades retain the generation. The adapter refuses previously used history without a
supported generation before recovery or policy reconciliation. The workload does not start.

The operator can keep the old box directory and select a new directory for the new build. The
new directory has no earlier activity, so counts reset and history-based prerequisites must be
satisfied again. Box does not erase or convert the old directory's history. See
[start with fresh history](../user/policy.md#start-with-fresh-history-after-a-dogwood-upgrade).

*Figure: the Box policy adapter uses Dogwood 1.1.2 in a new box directory. The old history stays
with the old directory. Box batches history writes.*

![Before the upgrade, the Box policy adapter uses dogwood-language and dogwood-local-engine 1.0.0. After the upgrade, it uses both packages at 1.1.2 and dogwood-language depends on dogwood-syntax 1.1.2. The new box directory starts with fresh history; the old history remains separate. Cedar and redb versions remain fixed. Box batches history writes.](images/dogwood-upgrade.png)

[Editable figure](images/dogwood-upgrade.drawio)

<a id="experimental-periodic-persistence"></a>
<a id="periodic-persistence-by-default"></a>
### Periodic persistence

Hosted Box selects periodic persistence and owns the timer that saves idle history.
The [operator guide](../user/policy.md#history-persistence-and-process-crashes) describes
the flush thresholds, the crash-recovery window, and migration from per-event builds.

After successful startup, explicit hosted shutdown stops and joins event producers before stopping the timer and
flushing the remaining history. A recorded timer failure stops the workload, and a final
flush failure makes the run fail. If native monitoring cannot stop, Box reports the
shutdown failure and stops the timer without claiming a completed final flush. The
[policy persistence interface](../../crates/policy/README.md#experimental-idle-history-flushing)
describes explicit timer shutdown, counters, and errors. The
[hosted integration](../../crates/box/README.md#experimental-history-timer) describes producer
shutdown and failure reporting.

![Box's history timer periodically flushes history. Explicit shutdown stops and joins producers, stops the timer, then performs a final flush.](images/dogwood-idle-history-flush.png)

The figure uses the former name “Experimental idle flush” for the timer that now runs in every Box build.
Shutdown can wait for an upstream request or callback beyond the timer interval.

## What refuses to load

An invalid policy stops the box. A `forbid` that never matches can appear to protect a resource
while allowing access. The loader therefore validates every name against the closed action
vocabulary. See [the action vocabulary is closed and strict-validated at
load](decisions.md#the-action-vocabulary-is-closed-and-strict-validated-at-load). It also refuses
every rule it can prove will never match. See [a rule that can't fire is refused at
load](decisions.md#a-rule-that-cannot-fire-is-refused-at-load-and-an-uncertain-one-warns). It also
refuses a rule that reads `context.input` under actions of more than one family, or under no action,
because a field means what the action makes it mean. See [a rule that reads the input names one
action family](decisions.md#a-rule-that-reads-the-input-names-one-action-family). It also refuses a
rule whose action list names actions of more than one action type, such as a `Box::Action` beside an
MCP tool's action or the actions of two servers, whether or not it reads the input: Cedar refuses a set
of mixed types, so the rule would stay pending until discovery finishes and then be dropped, and its
other arms would go unenforced. It also
refuses a temporal predicate on `mcp:call::error` or a per-tool `::error`, because an MCP call records only
`::response`, and one on `net:connect::error`, because a connect records only `::response`. It also
refuses a rule that carries an annotation other than `@id` or `@description`, because Box reads no
other: a denial message written as `@reason` would load and never reach the agent. It also refuses
a rule that carries `@id` or `@description` twice, because lowering keeps only the last value: the
rule would be named, or would deny, with a value its author did not choose.

A box that declares `[enrichment.<name>]` tables gives `net:connect` a required `enrichment` record
with one entry for each host table, `http:request` one with an entry for each body table, and the
`http:request` output an optional one with an entry for each response table, and a box that
declares none composes the shipped schema unchanged. Each entry is `answered` and one Bool for each
label the table names, so strict validation refuses a rule that reads an entry no table declares
or a label its table does not name, where a set of labels would have let a misspelled label load
and never fire. The loader refuses an undeclared entry as well, so a box with an MCP server, which
validates before its tool schemas arrive, refuses it at configuration too. A policy that reads an
entry's labels and not its `answered` loads: a host the helper gave no answer about reads every
label `false`, so a `forbid` on a label alone lets it through, and what an unanswered host means
stays the operator's rule. The set of entries the
rules read decides which helpers Box starts, and the startup disclosure names them, so a reload
whose rules read a different set is refused and the box must restart to change it. So is a reload
that changes which entries a `when temporal` clause reads, because such a clause makes Box ask
about every name, and a response entry read from history makes the gateway hold responses.

The `run` verb validates the policy before it writes any box state. A box with no local MCP server
validates against the complete action schema. Passing this check confirms the policy text;
opening or recovering saved history can still prevent startup.

A box with a local MCP server can finish the check only after the server reports its tools. Up
front, `run` checks syntax, macro expansion, provider use, annotations, MCP and connect `::error` predicates, and the action
family of each rule that reads `context.input`. The per-tool actions don't exist until a server
reports its tools, so `run` stages each server's schema as it arrives and validates the whole policy
once more when every server has reported. Until then a tool call for that server is denied without
reaching the engine. See [discovery serves the schema-independent
subset](decisions.md#discovery-serves-the-schema-independent-subset). A rule that names only tool
grammar `Tool::<name>` actions doesn't wait for a server: the grammar's actions are in the schema
from the start, so the rule loads at once or the box refuses it. If policy refuses a server's tool
listing, only that server loses its per-tool rules. The box starts without those rules. See [recovery after a denied tool list](decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone).

A library caller checks a policy without a run through `check_policy`. It reads `box.toml` and the
policy file it names with the reader that `run` uses, and it applies the same validation: the
complete check when the box declares no local MCP server, and otherwise the classification that
staging applies before any server reports. In the second case each per-tool rule is listed as
unchecked, because only a running box can learn the server's tools, and every other rule is
validated. The check starts no process, resolves no secret, writes no box state, and doesn't use the
one run that a process allows. Each finding names its rules by their position in the authored file
and their `@id`, the line and column when the engine reports a span, and the validator's hint, such
as ``did you mean `path`?``.

A policy that validates can still fail to run, because opening the history has its own refusals;
[durable history](#durable-history) lists them. Before a workload starts, Box also refuses
configured tool programs, and programs of declared secret sources, that overlap with direct
writable grants. On macOS and Linux, a command
with multiple hard links can remain writable by the operator. Box first requires a complete scan
of every process's declared writable directories. The scan includes subdirectories excluded by
`deny` and refuses startup if it finds another name for the command.
[Configured command integrity](../user/config.md#configured-command-integrity) describes those
constraints.

MCP command matching uses the executable's filename and the arguments, including for an absolute
executable path. Box refuses duplicate exact invocations. When two MCP entries enable
[argument wildcards](../user/mcp.md#argument-wildcards), Box also refuses wildcard commands that can
select different servers for the same request. Box also refuses installed trusted programs with
unaccounted hard-link names or overlap with any process's writable grants.
[Installation integrity](../user/config.md#installation-integrity) describes these refusals.

The inert-rule check sorts each rule into one of three classes:

- Box refuses rules it can prove are inert. These include undeclared actions or fields,
  `context.input.ip` under a network action, and path or host literals that cannot match any
  reported path or destination host. Under `mcp:call` it refuses a `uri` literal that is not the
  [normalized resource URI](mcp.md#policy-levels) a decision reads. Under `http:request` and
  `websocket:connect` it refuses a `path` literal or pattern, and a literal `input.path` in a
  temporal predicate, that no [path in the form a decision reads](egress.md#tls-and-httprequest)
  can match. It also refuses
  address literals that cannot match a pinned destination or belong to the other address family,
  and `ip6` patterns with a dotted quad outside the `::ffff:` form. Two rules cannot share an
  `@id`. A cap written as a `permit` beside an unconditional `permit` for the same action is also
  refused, because it cannot narrow that permit.
  Box also refuses a temporal predicate that names an action group, such as
  `Tool::git::Action::"*"`, because history records individual member actions and never the group.
  A rule waiting for an MCP server's schema goes through the same checks when Box stages the schema.
  If the rule is provably inert, Box refuses the schema. Holding the rule for a later schema cannot
  make it match.
  The path checks include `cwd` on `shell:exec` and `shell:spawn`: an absolute literal below the
  operator's home must use `~/…` instead.
  The home is judged under each name it has: as stated and as canonical. The macOS
  `/System/Volumes/Data` firmlink adds a name on macOS only; see
  [the operator home](../user/policy.md#a-literal-that-nothing-can-match).
  The check reads a literal through a record or a set around both operands, and through
  `contains`, `containsAny`, and `containsAll`. It also refuses, as an unsupported clause, a rule
  that reads a `context.input` path, program, host, or resource `uri` attribute where it cannot read
  the comparison, so such a read never loads as a rule that decides nothing. Any other literal in a
  temporal pattern is not judged, and loads unchanged. A `uri` pattern is judged only by its
  leading text up to the last `/` before the first wildcard, and only when Box can normalize that
  text, so a pattern that is inert in a later segment loads. The one refusal of text Box cannot
  normalize is a space, a control character, or a backslash in a pattern whose text before the
  first wildcard names the scheme, which no completion removes.

  The `ip` refusal is a check of Box's own, ahead of strict validation, and prevents a rule from
  loading without effect. `net:connect` carries `ip4` and `ip6` and no `ip`, so `context.input has
  ip` is statically false; the validator then never typechecks the comparison behind that guard, and
  the rule would load and enforce nothing. The refusal names both replacements.
- Box warns when a rule may be inert, such as a `program` literal written as a path, or a cap beside
  a conditional `permit`. A `forbid` on `shell:spawn` that compares `program`, and neither
  a pattern such as `*/git` nor `program_path`, also warns, because `program` holds the first word
  after expansion.
  A `like` pattern that starts with `/` and can match the home or a path
  under it, such as `/*` or `/home/*`, also warns, for a `permit` as for a `forbid`. It holds only in
  the absolute spelling and a decision reports the home as `~/…`, but it still matches paths
  outside the home, so it is not provably inert. The warning runs after every refusal, so a pattern
  that is provably inert, such as one ending in `/`, is still refused. A rule that covers every home-relative form the pattern reaches, or leaves the home out in an
  `unless` clause, does not warn. The exact forms are listed once, in
  [the user page](../user/policy.md#a-literal-that-nothing-can-match).
- The validator accepts two forms it cannot prove inert: a comparison between different enum types
  and a `has`-guarded read of `context.output` outside a `when temporal` clause.

A refusal names the rule and says what to write instead.

When a tool grammar binds a program, each spawn of it enters history as its grammar action and not as
`shell:spawn`. When a program the Shell started ends, the grammar action's `::response` carries the
exit status as `output.status`, the same as a `shell:spawn` response, so a rule can refuse a
`git push` until a `cargo test` has passed. The response records only that the agent ran a command
the grammar reads as `cargo test`, in a working directory and with arguments the agent chose, and
that it exited 0. A test in a scratch crate satisfies such a rule, so a rule that must mean "this
project's tests passed" pins `input.cwd` to the project. A spawn that the binding refuses before any rule decides
it, such as a bound name whose file was replaced, enters history as a `shell:spawn` request, so a
rule that counts attempts still sees it. A bound file called by a name that no grammar binds is
decided as `shell:spawn`.

## Residual risk

In addition to the credential exposure described in [where policy sits](#where-policy-sits), policy
has these limits:

- Decisions serialize. Every decision waits for one disk sync and for the one lock, so requests in a
  burst wait for earlier decisions.
- A temporal macro can lose its history. In Dogwood 1.1.2, a rule that calls a temporal macro such
  as `count_within` loses its accumulated state when the text before the call changes, even by a
  comment. A rule written inline keeps its state. Nothing Box ships calls a macro.
- A verdict is allow or deny. No rule can pause a request for human approval. See [there is no
  approval verdict](decisions.md#there-is-no-approval-verdict).
- A refusal reveals policy details. It names the component, the reason, and the rule, so a workload
  can learn the shape of the policy from what fails. See [a refusal names the component, the reason,
  and the rule](decisions.md#a-denial-names-the-rule-that-refused-it).
