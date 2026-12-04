# Security: what Box governs, and what you own

A box has two enforcement tiers: operating system enforcement, and policy enforcement.
`box.toml` sets which paths the workload's own processes can open. The operating system enforces
that, and it is fixed before the first process starts. `policy.dw` decides each request the workload
sends through the box's trusted process (its shell, its Python, its egress gateway, and its MCP
broker), and the policy engine enforces that. This page says which tier governs what, what Box
always enforces, and what a policy cannot do today.

Audience: an operator deciding what to put in `box.toml` and what to put in `policy.dw`.
[Policy](policy.md) introduces the rules, and the [design guide](../design/policy.md) holds the
reasoning.

For ownership of enforcement, configuration, and the surrounding environment, read the
[shared responsibility model](../design/security.md). This page covers the operator's
configuration choices and policy limitations.

## The two tiers

**`box.toml` governs the workload's own system calls, and the operating system enforces it.** The
workload reaches each of these directly. Policy is not asked, and the decision log shows nothing:

- A path in `[agent.filesystem]`. The box prints each one at startup under
  `no policy decision over these paths`.
- A tool's own files. A program under `[tool.<name>]` runs in its own sandbox and reaches the
  paths named in its own `filesystem` lists. Policy sees none of its file operations or child
  processes.
- A program of the surrounding OS that a `shell:spawn` permit admits. Policy decides once: whether
  the program runs. Its file operations are not decided.

You own what `box.toml` grants. Review each path in `[agent.filesystem]` and each `[tool.<name>]`
table, because direct reach raises no decision. When adapting grants between macOS and Linux,
see the [platform comparison](../design/platform-differences.md).

**`policy.dw` governs each request through the box's trusted process, and the policy engine enforces
it:** each command line and file operation in Strands Shell (the box's shell), each file operation
in Monty (the box's Python), each connection and HTTP request through the egress gateway, and each
MCP request through a declared server. Remote MCP checks require a
[matching configured host](mcp.md#remote-destination-matching). [When the box asks policy](policy.md#when-the-box-asks-policy) lists the decisions, and
[policy limitations](#policy-limitations) says what a broad permit reaches. An
[`[egress.<name>]`](egress.md) credential is attached to a request only after policy permits it. The
table binds the credential, and the policy's permits open the destination.

Three things pass with no decision from either tier:

- The reply to an HTTP request. Its status is recorded as `output.status`, so a temporal rule can
  read it.
- A few MCP protocol methods, and every notification. [MCP](policy/actions.md#mcp) lists them by
  transport.
- The messages of a WebSocket after its `101`. Policy decides the handshake once, as
  `websocket:connect`, and the gateway then passes bytes both ways. See
  [WebSocket](../design/egress.md#websocket).

## What Box always enforces

Two rules hold whatever a policy permits. No request reaches the box directory. No request reads
or changes the `box.toml` and `policy.dw` this run loaded, or changes the directory that holds them.
A `permit` on these paths has no effect. When one of these rules refuses a request, the shell
command or the Python call fails with the path and a reason, and the decision log entry carries
`strands.box.policy.cause` set to `enforcement` and `strands.box.policy.rule` set to
`enforcement:reach-floor`. For the box directory and the files this run loaded, the reasons are:

```text
resolves into trusted Box state, which no policy may open
```

```text
resolves to an authority source that this run loaded, which no policy may open or change
```

The second rule protects credential stores, such as `~/.ssh`, `~/.aws`, a keychain, or a browser
profile, under the operator's home: the stores the agent's own grants can never enclose. Strands Shell
and Monty refuse to read or change a path in one, and refuse to change a directory that holds one,
even when a policy permits every path under the home. To let the interpreters use a store, write a
`permit` whose `context.input.path` literal or `like` pattern sits inside the store, such as
`context.input.path == "~/.aws/config"` or `context.input.path like "~/.aws/*"`. The refusal lifts
only for the paths that literal or pattern matches, and policy still decides each request. A pattern
with a wildcard above the store, such as `"~/*"` or `"~/.aw*"`, lifts nothing. Only a comparison in
a `when` clause counts, never one under `!` or in an `unless` clause. An `unless` clause does not
narrow what the rule lifts: `when { context.input.path like "~/.aws/*" } unless { context.input.path
== "~/.aws/credentials" }` lifts the refusal for `~/.aws/credentials` too, so another permit can then
reach it. Write a `forbid` for a file that must stay closed. An `fs:read` permit lifts the
refusal for reads, and an `fs:write` permit lifts it for changes. A rule that permits only
`fs:delete` or `fs:move` lifts nothing. A change still can't move the store's content outside the
store, or onto a path an `fs:read` permit opens when no `fs:read` permit opens it where it is now.
A directory inside a store doesn't move while any `fs:read` permit opens a path in that store.
Renaming a directory that holds an existing store is refused too, and the refusal tells you to
move the directory's other contents instead. To change the store directory itself, the rule must name
it, as in `context.input.path == "~/.aws"`. `box run` prints each such rule at startup. Your
`[agent.filesystem]` lists don't lift this refusal: they decide what the agent's own system calls
reach, and Strands Shell and Monty stay refused unless a `permit` names the path. Box refuses a
store under every spelling the file system treats as the same name, including one created after the
box starts, so a rule must spell the path exactly as the store is named. A script that lists the
home and inspects each entry, such as `Path.iterdir()` with `is_dir()`, gets a refusal on each store.
The reasons are:

```text
resolves into a credential store, which no policy may open unless a `permit` names this path inside the store, with no wildcard above it
```

```text
contains a credential store, so no policy may change this directory
```

```text
would move credential-store content outside the store that a `permit` opened it in
```

```text
would move credential-store content to a path that an `fs:read` permit opens, which no `fs:read` permit opens where it is now
```

```text
holds a credential store, so no policy may move this directory; move its other contents instead
```

These protections cover the current box's files.
On macOS, a process that opts into [file watching](config.md#file-watching) can still
receive names and event metadata for denied paths, including outside the workspace and from past events,
as well as the host-wide event count and each volume's history identifier.
FSEvents does not grant direct file-content or write access, except that a root process can delete any volume's event history.
Keep other boxes' configuration, policy, and generated state outside the workload's write access.
Apply the [placement and access guidance](config.md#protect-other-boxes) to filesystem grants and requests through Strands Shell and Monty.

**For gateway traffic, cloud metadata protection requires two `forbid` rules in your policy.** `metadata_hosts` refuses the
metadata services by name. `metadata_addresses` refuses link-local and metadata addresses, checked
on the address the gateway dials. Add both to the policy you wrote in
[getting started](getting-started.md), and to any policy you write by hand. The example policies in
the Box repository, under `examples/strands-box/`, carry both.

Connections with [`contain_egress = false`](mcp.md#network) bypass these policy checks.

```dw
@id("metadata_hosts")
@description("Refuse the cloud metadata services by name, before resolution.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  context.input.host == "metadata.google.internal" ||
  context.input.host == "metadata.azure.internal"
};

@id("metadata_addresses")
@description("Refuse link-local and cloud metadata addresses, on the address resolution pinned.")
forbid (principal, action == Box::Action::"net:connect", resource)
when {
  (context.input has ip4 && (
    context.input.ip4 like "169.254.*" ||
    context.input.ip4 == "168.63.129.16" ||
    context.input.ip4 == "100.100.100.200")) ||
  (context.input has ip6 && (
    context.input.ip6 == "fd00:ec2::254" ||
    context.input.ip6 like "fe8*" || context.input.ip6 like "fe9*" ||
    context.input.ip6 like "fea*" || context.input.ip6 like "feb*"))
};
```

[Cloud instance metadata](../design/egress.md#cloud-instance-metadata) in the design guide states
that these two rules are the only check on the metadata endpoints.

## Policy limitations

Each item is something a policy cannot do today, with what to do about it. Where a design page
records why, the item links it.

- **A broad read permit reaches your secrets.** Strands Shell and Monty can name any path under
  your home, including `~/.aws` and `~/.ssh`. A `permit` on `fs:read` with no path condition grants
  all of them. Write every filesystem rule with a path condition. See
  [where policy sits](../design/policy.md#where-policy-sits).
- **Remote MCP tool restrictions apply only to matching configured hosts.** [Restrict other routes](mcp-policy.md#scope-of-remote-server-rules)
  when every request to the application must use those restrictions.
- **Box does not check that the rules of a policy agree with one another.** Two permits that admit
  the same requests load without a word. Write every cap as a `forbid`.
  [A cap written as a permit](policy.md#a-cap-written-as-a-permit) describes what the load does
  catch. See [what refuses to load](../design/policy.md#what-refuses-to-load).
- **A rule that requires an earlier event sees refused attempts too.** A `::request` event is
  recorded for every attempt, permitted or refused. Key the condition on `::response`, which is
  recorded only for an operation that ran. See
  [what a history rule sees](../design/policy.md#what-a-history-rule-sees).
- **A budget keyed on `::response` can be overspent by requests in flight.** A `::response` is
  recorded when the operation ends, so several requests in flight pass the same count. A budget
  keyed on `::request` is exact, and a refused attempt spends from it. See
  [what a history rule sees](../design/policy.md#what-a-history-rule-sees).
- **A rule that calls a temporal macro, such as `count_within`, loses its count when any text
  before the call changes**, even a comment. A rule that writes its `when temporal` clause inline
  keeps its count until that clause changes. Every rule in this guide is written inline. See
  [residual risk](../design/policy.md#residual-risk).
- **Monty judges a path as the script spelled it.** When a path the script names goes through a
  symlink, policy decides on the link's spelling, and the decision log records that spelling. The
  operation is then refused, because Monty acts on the canonical path only. Name the target
  directly. See
  [how Box decides a file operation](../design/monty.md#how-box-decides-a-file-operation).
- **The decision log records the rule and the path, and not the operation.** A `cat` and an `ls`
  of one file produce the same entry.
- **A rule cannot close a WebSocket that is already open.** A rule that blocks traffic after an
  event refuses the next `websocket:connect`. A WebSocket that is open stays open until one side
  closes it, or until no byte moves for 300 seconds. See [WebSocket](../design/egress.md#websocket).
- **A long temporal window slows every decision on that action.** Each decision recounts the events
  in the window, so a `24h` window on a busy action costs more than a `1m` one. Pick the shortest
  window the rule needs. See [residual risk](../design/policy.md#residual-risk).

## File attributes on macOS

By default, a write folder on macOS lets a process create, change, and delete files, and refuses
calls that set file times. The top-level [`file-attributes`](config.md#file-attributes) key
allows those calls. It also allows more than
you may expect, because macOS cannot allow one without the others.

With the switch on, a process in a write folder can:

- Set the set-user-ID or set-group-ID bit on a file it can write, through `setattrlist`. The
  `chmod` call stays refused. Anything that later runs the file runs as the file's owner or group,
  outside the sandbox. If the box runs as root, that owner is root.
- Change the group of a file to a group the box's user holds. A box that runs as root can use any
  group.
- Store an access control list on a file or folder through `setattrlist`. An entry can deny delete
  or grant other users access to what the folder holds later.
- Give a file to another user through `setattrlist`, when the box runs as root. A box that runs as
  your user can give a file only to you.

File flags, Finder information, `chown`, and `acl_set_file` stay refused, and so does every change
outside the write folders.

Turn the switch on only for a box whose write folders you review afterwards, and take extra care
before you turn it on for a box that runs as root. To find set-ID files that a run left, run `find <folder> -perm +6000`.
To remove a list that blocks deleting a folder, run `chmod -R -N <folder>`.

## See also

- [Policy](policy.md): what a policy is, the actions, common rules, and load failures.
- [Write a policy and read what it decided](tutorials/first-policy.md): a first policy, a denial,
  and the decision log.
- [The action vocabulary](policy/actions.md): every action, its fields, and which part of the box
  raises it.
- [Policy in the design guide](../design/policy.md): how each tier is enforced, and why.
