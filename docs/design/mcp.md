# How Box runs MCP servers

Box supports two types of MCP server. MCP means Model Context Protocol. A **stdio server** is a
program Box starts on the operator's
machine, and an **http server** runs somewhere else. Box mediates a stdio server through its
configured command and an http server through requests to its configured hosts.

This page explains how `box run` starts servers, learns their tools, and decides tool calls.
It also explains which parts of a request policy can restrict.

| | stdio server | http server |
|---|---|---|
| Declared as | `[mcp.<name>]` with `type = "stdio"` | `[mcp.<name>]` with `type = "http"` |
| Runs in | Its own sandbox, which Box starts | Somewhere else. Box checks its requests, not the server. |
| Reached through | The alias for the server's program, then the MCP broker, then the server's stdin | The egress gateway |
| Starting or connecting | `shell:spawn` or the required tool grammar action | `net:connect` and `http:request` |
| Each MCP request, except the protocol methods described below | `mcp:call` | `mcp:call` after the destination matches a configured server |

Box starts each stdio server in a sandbox of its own, separate from the agent's. See [local MCP servers](./containment.md#local-mcp-servers). The MCP broker is the part of Box that
receives the agent's requests over a local socket, and the egress gateway checks and forwards every
outbound network request.

A local server needs permission to start and `mcp:call` permission for its requests. Its start uses
`shell:spawn` unless its configured program name requires a tool grammar. A remote server needs
`net:connect`, `http:request`, and `mcp:call`. See [an MCP tool call takes two
decisions](decisions.md#mcp-authorization-is-two-gates).

Local servers start on demand. Box records available program files for tool grammars before the
workload starts, but an unavailable server program does not stop Box. On each server-start request,
Box requires any applicable grammar to match the executable's recorded file identity and called
name. If no binding matches, Box refuses that start before policy can grant general process-start
permission. A retry can use a link to an already-bound file under the same called name; a new
executable needs a new Box run. This preserves [delayed server startup](decisions.md#a-stdio-mcp-server-runs-contained)
and [file-and-name binding](decisions.md#a-tool-grammar-binds-on-the-program-file-and-the-called-name).

The server's name comes from `box.toml`. A rule reads the `[mcp.<name>]` table's name, never a
value from the request. See [every MCP server is one configuration
table](decisions.md#an-mcp-server-is-one-configuration-table).

For a local server, the configured command selects the executable and its arguments. An absolute
path selects that file; a bare name uses the server's search path. The agent calls an alias named
for the executable's filename. Box matches that name and the arguments, then launches the selected
executable in the server's sandbox. The alias name also supplies policy's `program` field, while
`program_path` identifies the resolved file. See
[MCP executable filenames name their aliases](decisions.md#mcp-executable-filenames-name-their-aliases).

## Remote-server destination matching

Remote MCP checks require a matching configured host; see the
[security model](security.md#remote-mcp-tool-restrictions) for their scope and the operator's responsibility for other routes.

## Policy levels

Two actions decide MCP requests, and a rule can narrow either one.

| Level | Action | What the rule reads | Example rule |
|---|---|---|---|
| Server | `Box::Action::"mcp:call"` | `context.input.server` | `forbid (principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "deepwiki" };` |
| Method | `Box::Action::"mcp:call"` | `context.input.method` | `forbid (principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "deepwiki" && context.input.method == "tools/list" };` |
| Tool, prompt, or resource | `Box::Action::"mcp:call"` | `context.input.tool`, `.prompt`, or `.uri` | `forbid (principal, action == Box::Action::"mcp:call", resource) when { context.input has tool && context.input.tool == "get_me" };` |
| Tool | `github::Action::"get_me"`, one per tool | The action itself | `forbid (principal, action == github::Action::"get_me", resource);` |
| Tool arguments | `github::Action::"search_repositories"`, one per tool | `context.input.<argument>` | `forbid (principal, action == github::Action::"search_repositories", resource) when { context.input has perPage && context.input.perPage > 5 };` |
| History | Either action, in a `when temporal` clause | Earlier `::request` or `::response` events | `forbid (principal, action == Box::Action::"mcp:call", resource) when { context.input.server == "github" && context.input.method == "tools/call" } when temporal { … };` |

`mcp:call` is built in. For requests through a declared server, policy decides it except for the
protocol methods described below. One rule can combine the server, method, and item.
`tool`, `prompt`, and `uri` are present only on the method that carries
them, so a rule tests them with `has` first.

Box normalizes each `file`, `http`, or `https` resource URI before policy checks it. It sends the
same normalized URI to the server, so the server receives the resource name that policy checked.
Normalization applies these changes:

- Lowercase the scheme and host, and remove a trailing dot from the host.
- Decode percent-escapes of unreserved characters. Uppercase the hex digits of remaining escapes
  in the path.
- Resolve `.`, `..`, and empty path segments, and remove a default port.
- Convert `file:/x` and `file://localhost/x` to `file:///x`.
- Remove a fragment, which never reaches the server.
- Remove an empty query only for a `file:` URI.

HTTP and HTTPS resource URIs retain an empty query. For example, `https://notes/report?` and
`https://notes/report` remain distinct addresses for an exact `uri` rule. If the MCP server fetches
that address through the Box HTTP gateway, the gateway also preserves the empty `?` in the request
it forwards to the origin. Each request still requires its applicable policy checks.

Box leaves URIs with other schemes exactly as the workload wrote them. Write each `uri` literal
in the normalized form. Rules compare text exactly, so another spelling never matches. Box refuses
to load an `mcp:call` rule whose `when` or `unless` clause compares `uri` with a literal in another
spelling ([a rule that cannot fire is refused at
load](decisions.md#a-rule-that-cannot-fire-is-refused-at-load-and-an-uncertain-one-warns)). A
`like` pattern is checked only in part, and a temporal pattern is not checked;
[the inert-rule check](policy.md) states both limits.

A URI must include the delimiters its scheme requires. Otherwise, a URL parser can supply them
and open a resource that Box never checked. RFC 8089 defines `local-path = path-absolute`, so a
`file:` URI needs an absolute path. Box refuses `file:etc/passwd`, which a parser reads as
`file:///etc/passwd`. RFC 9110 requires an authority with a host for `http` and `https`. Box therefore
refuses `http:/etc/passwd` and `https:///notes/page`. A parser can treat the first path segment as
the host, making `etc` the host in the first example. Box completes `file:/x` because RFC 8089 treats
an absent authority as local.

Box also validates the authority against RFC 3986 §3.2, which defines `[userinfo@]host[:port]`.
The host must be an IP literal, IPv4 address, or registered name. Box normalizes text by lowercasing,
decoding unreserved escapes, and removing a default port. URL parsers also apply internationalized
domain name processing, or IDNA, and their own character restrictions. These operations can change
which host a spelling names. For example, a parser resolves `https://no<zero-width space>tes/page`
to host `notes`. It opens `file://localhost<soft hyphen>/home/op/.env` as `file:///home/op/.env`.
Box refuses these requests.

The authority check refuses raw non-ASCII or ignorable characters, forbidden host characters such
as `"`, `|`, `<`, `>`, `^`, a backquote, or a brace, and `%` without a valid escape. It also refuses
unbracketed IPv6 literals, a second `@`, and a port containing characters other than digits.
Box refuses paths that violate RFC 3986 §3.3.

Host escapes need a separate check. The grammar permits them, so §3.2 catches
`file://localhost<soft hyphen>/home/op/.env` but not `file://localhost%C2%AD/home/op/.env`.
A parser decodes the latter host before resolving it and opens the same file. Box first decodes
escapes for unreserved characters, which normalizes `file://%6C%6Fcalhost/x` and
`https://%6Eotes/page`. Every remaining host escape represents a reserved character or a non-ASCII
byte, so Box refuses it. Write a non-ASCII host in its `xn--` form.

Grammar validation does not perform IDNA normalization. Apart from the normalization above, Box
keeps accepted host spellings, even when multiple spellings identify one host. Measurements with
Node, Python `urlsplit`, and the Rust `url` crate show these limits:

| What stays unfolded | One origin, two strings |
|---|---|
| A non-ASCII host written as its `xn--` form against the same name written in Unicode | Box refuses the Unicode spelling, so a rule must name the `xn--` form. |
| An IPv4 literal in any form but dotted-quad | `https://127.1/page` and `https://2130706433/page` each reach `127.0.0.1`. |
| An IPv6 literal under `http`/`https` that compresses its zeros or maps an IPv4 address | `https://[::0001]/page` reaches `[::1]`; `https://[::FFFF:127.0.0.1]/page` reaches `[::ffff:7f00:1]`. Box does normalize a loopback literal under `file:` because it parses the local authority. |

Box does not normalize port spellings. A URL parser treats `:0443` as `443` and removes it as the
`https` default. It also removes a bare `:` and empty userinfo, though Box now refuses userinfo for
HTTP. Box retains the port spelling it receives. Thus `https://notes:0443/page`,
`https://notes:08080/page`, and `https://notes:/page` reach the same origins as shorter spellings
but present different strings to policy. A rule naming a shorter spelling does not match.
All three parsers accept these forms. Query escapes also retain their hex case, so `?a=%2e` and
`?a=%2E` remain distinct.

A `file:` URI can retain userinfo or an empty port. Node and the Rust `url` crate reject such URIs,
but a server using Python's more permissive `urlsplit` can still open the file.

None of the three resolvers implements remote `file:` access. Node's `fileURLToPath` and the Rust
`url` crate's `to_file_path` accept an empty host or `localhost`. They refuse every other host,
including `[::1]`. Python's `url2pathname` ignores the host and reads the path. It therefore opens
`file://notes/home/op/.env`, `file://[::2]/home/op/.env`, and `file://127.1/home/op/.env` as
`/home/op/.env`. Box keeps non-local authorities. With a server using `urlsplit`, any such host can
bypass a `forbid` that names `file:///home/op/.env`.

A `forbid` can cover these host spellings with `uri like "file://*/home/op/.env"`. The pattern does
not need to cover encoded slashes because Box refuses them. This is a suffix match. The `*` also
matches `/`, so the pattern refuses `file:///srv/backup/home/op/.env` and any other path ending
with the same characters. For a `forbid`, this broadens the refusal.

Do not use that pattern shape in a `permit`. The pattern `uri like "file://*/srv/public/readme"`
also permits `file:///home/op/srv/public/readme`. A `like` pattern cannot express any authority with
exactly one path because `*` can match beyond the first `/`. A `permit` must therefore name the
expected authority, usually the normalized empty authority in `file:///srv/public/readme`.
Another host spelling then lacks a permit.

Normalizing a loopback authority such as `[::0001]` to an empty authority makes a rule on that path
match more spellings. This narrows access under a refusal rule. It does not establish which host a
resolver opens.

Box refuses userinfo in an `http` or `https` URI. RFC 9110 §4.2.4 deprecates it and prohibits
senders from generating it. Recipients should treat userinfo from an untrusted source as an error
because it obscures the authority. The workload is such a source. In measurements, all three
parsers read `https://user@notes/page` as host `notes` and path `/page`, but a policy pattern written
for the host did not match the userinfo before it. Parsers also dropped empty userinfo that Box
retained. Box still retains userinfo in a `file:` URI because RFC 9110 does not govern that scheme.

While these port spellings remain distinct, no `uri` pattern identifies exactly one HTTP origin.
The pattern `uri like "https://notes/*"` misses variants with ports before the `/`. The pattern
`uri like "https://notes*"` matches all port spellings, but also `notes.example.com` and
`notes-staging`. Userinfo needs no pattern because Box refuses it. Use the longest host prefix
possible and check every other host it can match. Use `context.input.server` or
`context.input.method` when the restriction must not depend on host spelling.
`admission.rs::a_uri_like_pattern_cannot_name_one_origin_and_only_that_origin` checks both pattern limits.

For `http` and `https`, the origin server receives the query. Box keeps it as written because it
helps identify the request and can contain credentials. A `file:` URI has no query under RFC 8089,
which defines `file-URI = file-scheme ":" file-hier-part`. A resolver opens the hier-part and ignores
text after `?`. Box therefore refuses a `file:` URI with a query. This prevents
`file:///home/op/.env?x` from accessing the same file as `file:///home/op/.env` under a different
policy string.

Box refuses encoded slashes in `file:` paths. Neither POSIX nor Windows filenames contain `/`, so
a segment containing `%2F` cannot identify a filename with that character. Python's `url2pathname`
and the Rust `url` crate decode it as a separator. They open `file:///home/op%2F.env` as
`/home/op/.env` and resolve `file:///tmp/%2e%2e%2Fetc/passwd` through `/tmp/../etc/passwd`.
Node refuses the URI. Box also refuses it to prevent disagreement with a resolver. In `http` and
`https`, Box keeps an encoded slash because the origin receives it and can accept it within a segment.
Box permits an encoded backslash. All three resolvers decode `%5C` to a literal `\`, which POSIX
filenames can contain, so both sides identify the same file.

Box refuses spaces, control characters, and backslashes anywhere in URIs using these three schemes.
RFC 3986 allows none of them, and parsers can interpret them differently from Box. Without this
check, Box would treat a tab inside `file` as part of a custom scheme and leave the URI unchanged,
while a server could read it as `file:`. A server could drop a trailing space that Box retained in
a query. A server could also treat a backslash as a path separator and open
`file://localhost\home\op\.env` as `/home/op/.env`. Refusing these characters prevents those
resource mismatches.

Box generates a per-tool action for each tool a server lists. Policy decides it only for a
`tools/call`, after `mcp:call` allows the call. A rule on it can refuse the whole tool, or only the
calls whose arguments match a condition.

A history rule adds a `when temporal` clause to a rule at any level, for example to cap how
often the agent calls a server. See [what a history rule sees](./policy.md#what-a-history-rule-sees).

Each level narrows access with a `forbid`. A server's `mcp:call` permit already allows every method
and every tool. A `permit` on a per-tool action changes no verdict, though the decision log then
names it as the deciding rule.

Rules on `mcp:call` work as soon as the box starts. Rules on generated actions must wait.
`github::Action::"search_repositories"` and its typed `perPage` exist only once Box has learned the
server's tools, and that happens while the server starts.

## How a server starts

Box builds per-tool actions from each server's `tools/list` during startup. Step 4 below generates
those actions. The agent starts immediately, and each server becomes callable when its own startup
finishes.

```mermaid
flowchart TD
    run["box run"] --> load["1. Policy loads"]
    load --> agent["The agent starts"]

    agent --> open["The harness opens a stdio server"]
    open --> spawn{"2. shell:spawn"}
    spawn -->|"deny"| none["The server never starts"]
    spawn -->|"allow"| leaf["The server starts in its own sandbox"]

    agent --> connect{"2. net:connect and http:request<br/>to an http server"}
    connect -->|"deny"| refused["Refused by the gateway"]

    leaf --> list{"3. tools/list<br/>mcp:call"}
    connect -->|"allow"| list
    list -->|"deny"| zero["The server has zero tools"]
    list -->|"allow"| stage["4. The tool list becomes<br/>per-tool actions"]

    stage --> done["5. Startup is complete"]
    zero --> done
```

1. Policy loads in one commit, or in stages when it has a per-tool rule. See [staged policy
   commits](#staged-policy-commits).
2. The server starts, or the agent connects to it. See [starting the
   server](#starting-the-server).
3. The harness lists the tools through an `mcp:call` request. See [starting the
   server](#starting-the-server).
4. Box generates per-tool actions from the tool list. See [per-tool actions and their
   arguments](#per-tool-actions-and-their-arguments).
5. Startup completes when every server has reported. See [when startup is
   complete](#when-startup-is-complete).

### Starting the server

A stdio server starts on demand. It starts when the agent's harness runs the server's full
command through the alias in the box's `bin/`, not when `box run` starts. The alias is named for
the program, so servers that share a program, such as `npx`, share one alias. The alias sends its name and arguments to the broker. The broker selects the server whose
`command` in `box.toml` matches those words in order. Arguments must either all match the authored
form or all match the form the server receives after `${OTEL_EXPORTER_OTLP_*}` tokens expand.
A harness with a fixed configuration relies on the written form, because an endpoint token expands to
a port that changes on each run. If no command matches a declared program, the broker sends an
explicit non-match response. It starts no server and records a `strands.box.mcp.unmatched` diagnostic.
The record names the program and carries redacted received arguments, with no policy verdict or
execution outcome. The alias then executes the ordinary program inside the agent's sandbox, using
that sandbox's existing grants.
An undeclared program, an ambiguous match, or an unavailable command expansion remains a refusal.
MCP commands use literal argument matching by default.

The alias waits for the routing response before reading standard input. After a matched server
starts, the broker sends readiness before relaying server output. The alias then starts its input
relay. A server that waits for input therefore does not block the routing response.
A denied start or failed broker connection cannot select ordinary fallback.
The [shared-launcher decision](decisions.md#mcp-nonmatches-retain-ordinary-agent-execution)
states why a command mismatch can select this route and what it costs.

With `argument_wildcards = true` on a stdio MCP entry, a configured argument equal
to `*` skips that position's comparison. The executable, argument count, and other arguments must still match. Each entry defaults to literal argument matching. Exact commands, including literal
stars on entries without the opt-in, take priority. Otherwise, exactly one wildcard command
must match. Box refuses overlapping wildcard entries before the workload starts, after checking both the authored and expanded forms. The launcher expands the configured arguments,
then replaces only the star positions with received values. Received text is not expanded again.
Policy checks the effective command and arguments before Box starts the server in its sandbox.
Any workload process can call the MCP alias. Each operator-declared `*` therefore gives that
caller control of one argument to a server with its own configured permissions. A permit that
checks only the program does not restrict that value. If the argument selects a package or a
destination, the caller selects the code or destination used under the server's permissions.

The broker then decides `shell:spawn` on the configured program and effective arguments, before the
process exists. If it's allowed, the server starts in its own sandbox.

An http server is already running. The gateway decides `net:connect` before DNS, again for
each resolved address, and `http:request` for each request. Each MCP request to the server is one
of those HTTP requests.

The harness lists the tools. `tools/list` is an `mcp:call` request, so a server's `mcp:call`
permit also lets the agent list its tools, and a rule can refuse it to hide a server's tools. A few
protocol methods needed by a connection pass without a decision. See [the protocol floor is
narrow](decisions.md#four-mcp-methods-are-never-gated).

### Per-tool actions and their arguments

Each tool a server lists becomes its own action, such as `github::Action::"search_repositories"`.
Take the rule from the tool arguments row:

```cedar
forbid (principal, action == github::Action::"search_repositories", resource)
when { context.input has perPage && context.input.perPage > 5 };
```

To load, this rule needs an action named `github::Action::"search_repositories"` and a typed
`perPage` under that action's `context.input`. Neither is built in. Both come from the server.

The server describes its tools. Each tool in a `tools/list` reply carries its name and an
`inputSchema`, the JSON Schema of its arguments. Box reads the replies to the harness's own
`tools/list`, through the broker for a stdio server and through the gateway for an http server, and
sends no request of its own. It follows the harness's pages from the first, and holds the reply to
the last page until the schema stages. See [Box discovers an MCP tool schema from the live server's own
list](decisions.md#mcp-tool-schemas-are-discovered-from-the-live-server).

Box generates a schema for every server, whether or not a rule names its tools:

```text
tools/list reply                                  generated schema (abridged)
-------------------------------------------       ---------------------------------------------
{ "name": "search_repositories",                  action "search_repositories" appliesTo {
  "inputSchema": {                                  context: { input: {
    "properties": {                                   query: String,
      "query":   { "type": "string" },                perPage?: Long
      "perPage": { "type": "integer" } },           } }
    "required": ["query"] } }                     };
```

The server name becomes a namespace, with each character other than a letter, a digit, or `_`
changed to `_`, so `my-server` becomes `my_server`. Each tool becomes one action, spelled as the
server spells it. Box simplifies argument types so a rule compares plain values. A JSON `integer` becomes `Long`,
and an optional argument becomes an optional field. The rule therefore tests `has perPage` first.

An open object becomes a record of its declared properties. Before the per-tool check, Box removes
permitted extra fields from the policy input, including inside arrays and union members. The
generated schema marks open records with `@box_open_record("true")`, so objects with
`additionalProperties: false` still reject extra fields. Declared fields retain their required
status and types.
Before selecting an open object union member with declared properties, Box requires a nonempty
value to contain at least one of them. Otherwise projection would turn an unrelated object into an
empty match and make policy see a union member that the value does not match. Empty objects still
match members with no required fields, and free-form members still accept any object.
Array members apply this check to their elements through each array wrapper. Once a declared field
selects an object member, its nested open records use the ordinary projection.
An argument schema that combines `additionalProperties: false` with a reference or union without a
`type` field is refused during generation because the generator cannot preserve that combination.
The generator reads only root properties, so Box refuses root `anyOf` and `oneOf` alternatives
that introduce fields absent from the root's declarations. It preserves a root with nonempty
`properties` and no `$ref` when each alternative only uses `required`, `minProperties`,
`maxProperties`, `type`, `const`, `enum`, or `not` over those constraints, plus `title`, `description`,
and `$comment`. An alternative's `properties` may constrain fields already declared at the same
path. Below the root, Box trusts those declarations only in explicit `type: "object"` schemas
without `$ref`; references and unknown types can hide sibling properties from the generator.
Other alternative keywords are refused. These alternatives add no fields to discard; their
constraints are not evaluated by Box. Root unions with `$ref` remain refused because reference
normalization can erase the root properties.

The server receives the original arguments. Policy and per-tool history see only the declared
fields, so a rule cannot restrict arbitrary keys inside a free-form object. A rule can still
restrict declared sibling fields or test whether the object is present. Generated input objects are
records, so policies that use entity tag operations on these arguments fail validation.

During staging, Box adds the schema to the policy engine and validates the policy against it.
The engine then loads and enforces the rule above. A later list that changes the
tools replaces that source's accepted list, and an unchanged list commits nothing. For HTTP,
a source consists of the request address and MCP session. Each call uses that source's generated
schema. Box selects a validated request schema and checks the call under the same policy lock.
Selecting another unchanged catalog does not reinstall the policy or write a schema record.
All sources share one policy history. Box writes no separate schema file, so each run learns the tools again. To read a server's action names and argument types before
writing a rule, run `strands-box policy generate-schema`, which does the same generation offline. It
starts each stdio server in that server's own sandbox, as a run does, but with no network.

For the pages, the limits, and what happens when a server lists again, see [how Box discovers MCP
tools](./mcp-discovery.md).

### Open question: refusing undeclared arguments

This section lays out options for a maintainer to decide. It records no decision, and no option
described here is implemented. It answers the design follow-up in
[issue 759](https://github.com/strands-agents/box/issues/759).

#### The gap

On an open object, Box removes extra fields from the policy input and from per-tool history, and
the server still receives them. Two things follow for an operator:

- No rule can refuse every undeclared field on an otherwise open object.
- A rule on a declared `path` cannot constrain a server-specific alias such as `file_path`, because
  the alias never reaches policy.

Objects with `additionalProperties: false` already reject extras at the request gate, so the gap
exists only on open objects. Any answer has to leave three things unchanged: the default behavior
above, declared-field rules, and closed objects.

#### Constraints from the current design

- **The schema gate is exact in both directions.** Sending a context attribute that the action's
  schema does not declare, or omitting one that it does declare, is an `InternalFault` when Box
  builds the context. A new attribute therefore has to come from the action's own generated schema
  and never be added to every call.
- **Global rules need a guard.** An attribute declared only on some actions fails validation in a
  rule written for all of them, such as one on `Box::Action::"mcp:call"`. A rule would test
  `context has undeclared` before reading it.
- **History reads `input` and nothing else.** The event schema builds `request` and `response` from
  the action's inputs and outputs, and the temporal extension reads `input` only. A sibling context
  attribute is invisible to history unless the event spread names it.
- **The attacker chooses the argument JSON.** Whatever Box reports must have a fixed upper size.
- **Frozen surface.** Policy actions and attributes are interface-frozen, so every option that adds
  an attribute needs a maintainer's approval before code.

#### Questions every option answers

| Question | Candidate answer |
| --- | --- |
| Nested objects | Report the dotted path, such as `a.b`. |
| Arrays | Collapse elements into one path, such as `items[].x`. |
| Unions | A field is undeclared only when no matching member declares it. |
| References | Resolve `$ref` with the same step that projection uses, so the two cannot disagree. |
| Below an undeclared field | Do not descend. Once `file_path` is extra, its children add nothing. |
| Closed objects | Extras never enter the report, because the gate already refuses them. |
| Size | Cap path count, path length, and depth, and fail closed when a cap is hit. |
| History | Record names only, never values, in a field that cannot collide with a real argument. |
| Opt-in | Decided when the schema is generated, so the default schema is byte-for-byte unchanged. |

#### Option A: an `undeclared` set in the context

Tools that opt in get a required `undeclared: Set<String>` next to `input`, always sent and empty
when the call is clean. A rule reads it directly:

```cedar
forbid (principal, action, resource)
when { context has undeclared && !context.undeclared.isEmpty() };

forbid (principal, action == files::Action::"read_file", resource)
when { context has undeclared && context.undeclared.contains("file_path") };
```

- **For:** the smallest change to the policy vocabulary. The operator can refuse all extras or name
  one alias. Names, not values, enter policy, so the set holds no secret an argument might carry.
  Required, not optional, lets a rule call `isEmpty()` without a `has` guard once the tool opts in.
- **Against:** it adds a policy attribute, which is frozen. History needs a separate explicit field.
  Opt-in is per generated fragment, so an operator needs a way to request it, and that way is a
  second new surface.

#### Option B: a strict mode that refuses the call

Box refuses any call with an undeclared field before policy runs, as it does for closed objects.

- **For:** no new attribute and no new rule syntax.
- **Against:** policy stops being the only authorizer, which is a foundational premise. The refusal
  cannot be scoped by principal, action, or history. It cannot allow an alias on one tool and refuse
  it on another without a new per-tool setting. The issue asks for a way for policy to require
  declared fields, so this answers a different question.

#### Option C: undeclared values in the input

Keep the extras in `input` so rules can read `file_path` directly.

- **For:** a rule can constrain an alias's value, which A cannot do.
- **Against:** generated records cannot declare keys the server never listed, so the type system
  cannot validate rules over them. Values enter history, which grows with attacker input and can
  hold secrets. It reverses the behavior that the fix for issue 756 set, so it fails the
  requirement that the default stay as is.

#### Option D: do nothing

An operator who needs this today can ask the server's author to close the schema with
`additionalProperties: false`, which the gate already enforces. This costs nothing and adds no
surface, and it leaves the gap for servers the operator does not control.

#### Recommendation

Option A, because it is the only one that keeps policy as the authorizer, keeps the default
unchanged, and lets an operator target one alias. This is a recommendation for the maintainer to
accept or reject, not a decision. Names alone are enough: the aim is to refuse unknown fields, and
a rule that needs an alias's value can wait for evidence that operators want it.

If A is accepted, the work splits in two so each part can be reviewed alone. The first adds the
schema generation, the opt-in, the caps, and the request gate. The second adds the history field.
Both need these regression cases:

- An extra `file_path` alias is refused by `contains("file_path")` and by `!isEmpty()`.
- A rule on a declared `path` behaves the same with and without the extra field present.
- A closed object still fails at the gate, and its extras never enter the set.
- Nested, array, union, and `$ref` paths report the names in the table above.
- History holds names and no values, and a real argument named `undeclared` does not collide.
- Each cap fails closed.

#### Questions for the maintainer

- Is a new policy attribute acceptable, and if so, is a set of names the right shape?
- How does an operator request strictness: a `box.toml` key, a per-server setting, or a policy
  declaration? This document leaves the choice open.
- Should the set be reachable from history in the first change or a later one?
- Should a dedicated denial reason for invalid tool arguments come first? The issue treats it as
  separate work.

### Staged policy commits

A rule on a per-tool action can't load until its server's schema stages. A policy with no such rule
loads in one commit, and the engine is `Ready` at once. A policy with per-tool rules commits in stages.
[While discovery is pending, Box enforces the schema-independent
subset](decisions.md#discovery-serves-the-schema-independent-subset):

1. At load, the first commit holds every rule that validates against the built-in schema. This includes each
   `net:*`, `http:*`, `shell:*`, `fs:*`, and `mcp:call` rule. The per-tool rules are held back, and
   the engine is `Discovering`.
2. Each server whose schema stages adds one commit with its per-tool rules. The engine enforces
   them from that moment.
3. The last commit makes the engine `Ready` when the whole policy validates. If startup
   completes first, a per-tool rule still held back is inert. The servers it waits for are degraded,
   and the engine is `Ready`.

[How Box discovers MCP tools](./mcp-discovery.md) follows one server from its first `tools/list` to
its commit.

```mermaid
stateDiagram-v2
    [*] --> Ready: No per-tool rule
    [*] --> Discovering: First commit, per-tool rules held back
    Discovering --> Discovering: A schema stages, its rules committed
    Discovering --> Ready: The last schema stages
    Discovering --> Ready: Startup completes, a server degraded
    Ready --> Ready: A schema stages
```

While `Discovering`, the committed rules decide every request, so the agent, the model,
the shell, and every server's `tools/list` work from the start. A tool call can't reach a server
before its tool list is accepted, and that server's per-tool rules commit at the same moment, so Box cannot permit a call before enforcing its rule.

### When startup is complete

The broker and gateway report on their servers. [Box coordinates
discovery completion](decisions.md#the-box-coordinates-discovery-completion):

- The broker reports once every stdio server has an accepted, refused, or failed tool list.
- The gateway reports in the same way for http servers, only when `box.toml` declares one.
- The last report completes startup once, regardless of which part sends it.

Each server is then in one of four states:

| State | Its tools | Its per-tool rules |
|---|---|---|
| Ready | Its tool list was accepted, and its tools are callable. | Enforced from the moment its schema staged. |
| No tools | Policy refused its `tools/list`, so it has zero tools. | It has none. |
| Degraded | Policy refused its `tools/list`, so it has zero tools, and a call to a tool that one of those rules decides is refused. | A rule decides one of its tools, and it hasn't loaded. stderr names the server ([recovery after a denied tool list](decisions.md#a-server-whose-discovery-a-policy-denies-degrades-alone)). |
| Failed | Box couldn't read or stage its tool list. | Not loaded at startup, and a call to a tool that one of those rules decides is refused. stderr names the step that failed. |

The engine is then `Ready` for the rest of the run. It has loaded every rule that can load at startup.

A rule that didn't load leaves its tools refused, and that isn't always for the rest of the run. A
tool list can still arrive after startup, stage its schema, and complete the whole policy. Those
rules then load and enforce from that moment, and Box stops refusing their tools. Two things decide
whether that happens:

- **A later list has to get through.** It goes through the same decision and the same limits as the
  first, so a refusal doesn't have to repeat: a rule that reads history can refuse one `tools/list`
  and permit the next, and a server can replace a schema the policy refused with one it accepts. A
  Degraded server gets through this way whether it's stdio or http. A Failed server gets through
  only over http, because on stdio the failure stops the server: the connection whose list failed
  closes, Box stops every other connection open to that server, and it refuses a new one.
- **Its schema has to be the last thing the policy needs.** A late list is validated with the whole
  policy, so while another schema is missing or doesn't match its rules, the list is refused and its
  schema is dropped. How many servers have tools held doesn't decide it, and [how discovery
  finishes](./mcp-discovery.md#how-discovery-finishes) shows one late list recovering two servers.

The startup warning on stderr was true when it was printed, and nothing prints to say it no longer
is. Read it as a record of startup, not as the state of the run.

A degraded server has refusals for specific tools. Box holds back the tools that an inert rule
would decide. The rules that loaded still decide calls to other tools on that server, usually
through the server's `mcp:call` permit. A history reference to a tool does not decide calls to that
tool, so the reference alone does not hold it back.

For each inert rule, Box identifies two sets. It holds back the tools the rule would decide and
reports the servers the rule still needs. A rule can therefore hold back a tool on one server
while naming another server in its warning.

Every tool a rule mentions must be declared, whether the reference appears in its head, a condition,
or history. Box reports the server for each undeclared tool. If policy refused a server's
`tools/list`, that server declares no tools. An accepted catalog can also omit a tool because the
rule misspells its name or the server removed it.

A rule can remain pending even when every referenced tool is declared. For example, the server
can name an argument differently or give it another type. Box then reports every server the rule
mentions. This can include a server that is answering correctly. We accept the less precise warning
because the alternative would leave an inert rule without a warning. Box holds back a rule only
when it names at least one tool, so every inert rule has a server to report.

A rule can identify the tool it decides in its condition as well as its head. A rule headed by
`mcp:call` can pin `context.input.server` and `context.input.tool` to one quoted name each. Box
recognizes these pins and holds back that tool, just as it would for a tool named in the head.

A pin counts only when the rule cannot match without it. Box examines the tests joined by `&&`
in a `when` condition because all must hold. It accepts a test that compares exactly
`context.input.server` or `context.input.tool` with a quoted name. Other tests in the conjunction
do not invalidate these pins. For example, adding `&&
context.input.method != "tools/list"` or a choice between two methods keeps them valid.

Box does not accept pins nested under `||`, negation, or `if`, or compared with another comparison.
Such a condition could exclude the pinned pair, so holding that pair would refuse the wrong call.
An `unless` condition provides no pin because it identifies what stops the rule from matching.

A head that already names a tool also provides no condition pins. That head defines which tool
the rule decides. Reading another tool from the condition could hold back calls the rule can
never decide.

If a rule's head names no tool and its condition does not pin both a server and a tool, Box holds
back no calls for it. The warning still names the server the rule needs, so the operator can see
that the rule is inert.

This limit has different causes. A condition on `context.input.method` or an argument value can
apply to tools it never names. A rule with no narrowing condition can do the same. These rules
provide no fixed tool set to hold back. Other conditions do identify a set that Box does not yet
extract. A server-only pin covers every call to that server, and
`["a", "b"].contains(context.input.tool)` identifies a fixed set of pairs. Supporting these forms
would require holding calls at a level broader than a `(server, tool)` pair or expanding a named
set. Both would extend the current mechanism.

## How Box decides a tool call

Each `tools/call` to a server whose tool list was accepted passes four checks, and stops at the
first that refuses it. This can start for one server while others are still starting.

### Example: limit a GitHub search

Suppose `box.toml` declares `[mcp.github]` as an http server, and `policy.dw` holds the server's
`net:connect`, `http:request`, and `mcp:call` permits, plus the `perPage` rule from [per-tool
actions and their arguments](#per-tool-actions-and-their-arguments).

```mermaid
flowchart LR
    call["Agent calls<br/>search_repositories<br/>perPage 10"] --> transport{"1. net:connect<br/>and http:request"}
    transport -->|"permit"| coarse{"2. mcp:call"}
    coarse -->|"permit"| catalog{"3. Is the tool in<br/>the accepted tool list"}
    catalog -->|"yes"| tool{"4. github::Action::<br/>search_repositories"}
    tool -->|"forbid matches"| refused["Refused<br/>names the perPage rule"]
    tool -->|"no forbid matches"| allowed["Sent to the server"]
```

1. **Connect.** The gateway checks `net:connect` and `http:request` for `api.githubcopilot.com`.
   Both permit.
2. **Server.** `mcp:call` checks the server, the method, and the tool. The server's permit allows
   it.
3. **Tool list.** The gateway checks that `search_repositories` is in GitHub's accepted tool list,
   by its exact name. It is.
4. **Arguments.** `github::Action::"search_repositories"` checks the typed arguments. `perPage` is
   10, so the `forbid` matches.
5. **Result.** The gateway refuses the call with an HTTP 403 whose body is an MCP error naming the
   rule's `@id`, and the decision log records that rule as the decider.

If `perPage` is 5, no `forbid` matches. The `mcp:call` permit allows the call to reach the server. The decision log names the server's permit.

For a stdio server, the broker runs the same checks without the first, checks the tool list before
`mcp:call`, and refuses with an MCP error. A legacy stdio server's own requests, such as `roots/list`, reach
the harness, and the harness's reply is decided as `mcp:call` on the method of the request it answers, except a
reply to `ping`, which crosses with no decision. A server request that reuses the ID of a request the harness
has not answered gets an MCP error and does not reach the harness. So does a server request whose ID is a number
other than an integer of at most 2^53 - 1 in magnitude, which a harness that reads numbers as doubles can take
for another ID, as it takes `5.0` for `5`. See [the client's reply to a server's own request is
decided](decisions.md#a-client-reply-to-a-server-request-is-decided). For each refusal message and its cause, see
[troubleshooting](../user/mcp-policy.md#troubleshooting).

The broker keys each request and reply on a stdio connection, and each cancellation on a modern one,
by its ID. It accepts a string, or an integer of at most 2^53 - 1 in magnitude, and refuses any other
ID. Every JSON reader holds these values exactly, so a peer that reads numbers as doubles cannot take
two IDs that the broker keeps apart, such as `3` and `3.0`, for one.

## Modern stdio requests

The `2026-07-28` protocol uses per-request metadata instead of an initialization handshake.
The broker checks each request's version, capabilities, and ID before the existing catalog and
policy checks. Client identity is optional and grants no authority. A successful discovery
response selects the modern era, but does not validate later requests. A direct modern request
can select that era without discovery. A legacy error or an unanswered discovery probe permits
a legacy handshake on the same connection. After that handshake starts, modern requests are
refused.

Modern servers return requests for client input inside an `input_required` result. The broker
accepts the core roots, sampling, and elicitation methods only when the original client request
advertised the corresponding capability. It hashes the original method and canonical parameters
with the opaque server-supplied request state. This identity binds a retry to its original
parameters without retaining their text. It cannot distinguish identical parallel operations
with the same state. Distinct server-supplied states distinguish those operations. The broker remembers the input IDs and methods
under that identity.

Before forwarding a retry, the broker matches that identity and rejects unknown input IDs.
The outer call first meets its catalog and policy checks. Each answer then meets a separate
`mcp:call` decision on its requested method. An outer refusal creates no input-answer decisions.
A retry with matching state and valid input IDs consumes one continuation allowance before
policy admission. A denial sends none of the answers to the server. Identical input IDs and methods under the same identity accumulate separate
allowances. Conflicting input IDs or methods under that identity fail the connection.

The broker bounds both active modern requests and continuation allowances at 64 per connection.
Identical continuations each count toward this limit. A new continuation at capacity evicts
the oldest allowance. An evicted retry is refused without closing the connection.
Each continuation holds at most 64 input IDs, each at most 256 bytes. Continuations do not
survive a connection closing. A client that reconnects must repeat the initial operation.

A cancellation releases an active request slot and retains the request ID until its late reply
arrives or the connection closes. For an admitted item call, the broker records
`mcp:call::response` at cancellation because the server may have run it without sending a reply.
This is an indeterminate outcome under the
[recorded-history contract](decisions.md#temporal-rules-are-enforced-against-recorded-history).
The broker hides every late reply, and that reply adds no second event. A later `input_required`
reply cannot undo the earlier count, even when the operation did not finish.

The broker retains up to 1,024 cancelled requests separately from the active limit. Their request
ID copies and method names have a combined allocation limit of 16 MiB.
It closes the connection and stops the server before another cancellation exceeds either bound.
It records the cancelled call's outcome before checking these bounds.
Repeated cancellations for a retained ID do not consume more capacity.
Cancellation during catalog capture fails that capture. Modern server requests and client responses in the legacy JSON-RPC direction are
refused.

A valid `input_required` result received before cancellation leaves the operation incomplete,
so it does not record an `mcp:call::response` event. A terminal result or error records the response
against the admitted retry's request ID before the broker sends it to the client.
Each retry has its own request event and policy decision. Result types added by extensions are
refused until the broker can validate their meaning.

When a stdio connection ends, the broker stops its server and records each remaining admitted
item call as an indeterminate outcome. A failed or interrupted write can have sent part of a
request, so the broker cannot infer that the server did nothing. Client disconnection cannot
erase a terminal outcome or an unresolved admitted call from this accounting.

## See also

- [How Box discovers MCP tools](./mcp-discovery.md): the states a server moves through, and how its
  tool list becomes enforced rules.
- [Local MCP servers](./containment.md#local-mcp-servers): what a stdio server's sandbox
  can reach, and what `contain_egress` changes.
- [Policy](./policy.md): how the engine decides each request, and what refuses to load.
- [The `[mcp.<name>]` table](../user/mcp.md) and [write policy for an MCP
  server](../user/mcp-policy.md): configuring a server and writing its rules.
