# How Box controls outbound traffic

Each box has one egress gateway in its trusted process, outside every sandbox. The gateway asks
policy to decide outbound requests and forwards those that policy permits. It also adds credentials
bound to the destination, keeping the real secret outside the sandboxes. Contained processes use
this route unless the operator enables the network exception described below.

| The gateway | What it does |
|---|---|
| Requests policy decisions | `net:connect` for each destination before DNS and again for each address it connects to; `http:request` for each request, or `websocket:connect` for a WebSocket handshake; `mcp:call` for MCP requests whose host matches a configured HTTP MCP server, except the protocol methods that pass without an MCP decision. |
| Asks before the first `net:connect`, before `http:request`, and before releasing a response | Each `[enrichment.<name>]` helper program that a rule reads, about the destination's DNS name, about the request's whole body for a `"body"` subject, when the answer can change the decision, or about the response's whole body for a `"response"` subject that a `when temporal` clause reads. The answer is a fact on the request or its outcome, and policy decides. |
| Adds | The secret an `[egress.<name>]` route binds to the destination. |
| Removes | A copy of that secret from the response, before the process sees it. |

See [remote destination matching](../user/mcp.md#remote-destination-matching) for the host-based scope of MCP checks.

## How traffic reaches the gateway

Box sets the same proxy variables in the environments of the agent, each tool, and each stdio MCP
server:

| Variable | Value |
|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | `http://box:<token>@127.0.0.1:<gateway port>` |
| `NO_PROXY`, `no_proxy` | `127.0.0.1,localhost` |
| `NODE_USE_ENV_PROXY` | `1` |

`NODE_USE_ENV_PROXY` makes Node read the proxy variables. An operator can't set or override any of
these names. `box.toml` rejects them in an `env` table.

The gateway listens on a loopback port, and any process on the surrounding OS can connect to that
port. So each `box run` draws a token of 64 hexadecimal characters from the operating system's
random source. It puts the token in the proxy URL as the password. The common clients that read
the proxy variables send the user and the password as `Proxy-Authorization: Basic`, and the gateway
serves only a caller that presents them. It answers any other caller with `407` and
`Proxy-Authenticate: Basic realm="strands-box"`. It decides this on the request line and that
header alone, before any policy decision. It opens no connection and reads no request body. A
caller that presents other credentials leaves one denial in the decision log, for the destination
it named. A caller that presents none leaves no record: `git` and .NET's `HttpClient` send the
credentials only after that challenge, so a record there would show a denial for a command that
succeeds. A process outside the box that tries the port with no credentials is refused the same
way, and also leaves no record. Chromium can't answer the challenge from the proxy variables,
because it ignores the user and the password in them. See [clients that ignore the proxy
credentials](../user/egress.md#clients-that-ignore-the-proxy-credentials) for what such a client
needs.

The token separates the processes of the box from a process outside it that finds the port. It
doesn't separate the gateway-routed processes inside the box, which all hold it
([the box is the credential boundary](./decisions.md#the-box-is-the-credential-boundary)). A process
that can read the environment of a process of the box, or the arguments of the box's launcher, can
read the token. On Linux, the launcher keeps those arguments for the whole run, and by default
every local user can read them. So on Linux the token doesn't separate the box from another local
user. It does separate the box from a process that reaches the port and can't read those arguments,
such as a process in another container that shares the network namespace where the gateway listens.
On macOS, the launcher holds those arguments at each start of a process of the box, until it starts
the program. Another local user who lists the processes in that time can read the token. So on
macOS too, the token doesn't separate the box from a local user who watches the process list.
A server that gets the proxy URL as an argument holds the token in its arguments for as long as it
runs, and another local user can read the arguments of a process.
The check refuses a caller and permits nothing: policy still decides each request of a caller that
passes.

Each `box run` creates a new certificate authority in memory and writes only its certificate to
`<box_dir>/trust/cert.pem`. Six variables point each common runtime at that file: `SSL_CERT_FILE`,
`NODE_EXTRA_CA_CERTS`, `CODEX_CA_CERTIFICATE`, `AWS_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, and
`GIT_SSL_CAINFO`. The private key never leaves the box's trusted process, and a run refuses to start
if the certificate file holds private key material.

The kernel restricts a contained process to two local ports, the gateway and the telemetry
collector, so a client that ignores the proxy variables can't reach the network at all. See [macOS
network restrictions](./macos-enforcement.md#network-connections-and-local-services). A stdio MCP
server or declared tool with `contain_egress = false` connects directly. Its traffic bypasses the
gateway, and it gets none of the proxy variables or CA names above; its own table may set them.
See [local MCP servers](./containment.md#local-mcp-servers) and [a native-egress process keeps its own proxy and trust settings](./decisions.md#a-native-egress-process-keeps-its-own-proxy-and-trust-settings).

Strands Shell's `curl` and Monty's `fetch()` run in the box's trusted process, and both send their
requests through the same gateway, trusting only its certificate authority. Before they do, each
refuses a URL that isn't `http` or `https`, or that names `localhost` or a literal loopback,
private, link-local, or `0.0.0.0/8` address, or one of two cloud metadata addresses outside `169.254.0.0/16`, or an IPv4-mapped, IPv4-compatible, IPv4-translated, 6to4, Teredo, or `64:ff9b::/96` NAT64 address that carries one of these, or any `64:ff9b:1::/48` address. A NAT64 address under a network's own prefix is not covered.

```mermaid
flowchart LR
    subgraph boxes["Contained processes"]
        procs["Agent, tool, and stdio MCP<br/>sandboxes"]
        native["stdio MCP or tool sandbox<br/>contain_egress = false"]
    end
    subgraph trusted["Trusted process"]
        shell["Strands Shell and Monty"]
        gateway["Egress gateway"]
        policy["Policy engine"]
    end
    net[("Network")]

    procs -->|"HTTPS_PROXY"| gateway
    shell -->|"proxy"| gateway
    gateway -->|"each decision"| policy
    gateway --> net
    native -.->|"direct"| net
```

## How the gateway decides a request

A client sends either `CONNECT host:port` for HTTPS, or a plain HTTP request with an absolute
`http://` URL. See [plain HTTP takes the same governed
path](decisions.md#plain-http-takes-the-same-governed-path-as-https). Both pass the same decisions.
A plain request to port 80 of a host in `[gateway] upgrade_http` is decided as that host on port
443, and the gateway speaks TLS to the server itself. The workload's own leg stays plain, so it
carries no credential. See [a listed host's plain HTTP is upgraded to
HTTPS](decisions.md#a-listed-host-is-upgraded-from-plain-http-to-https-in-the-gateway).

```mermaid
flowchart TD
    req["CONNECT api.github.com:443"] --> c1{"net:connect<br/>host and port"}
    c1 -->|"deny"| r1["403, and no DNS query"]
    c1 -->|"permit"| dns["Resolve the host once,<br/>and pin its addresses"]
    dns --> c2{"net:connect<br/>host, port, and the address"}
    c2 -->|"deny"| r2["403, and no socket opened"]
    c2 -->|"permit"| tcp["Connect to the address,<br/>and answer 200 to the client"]
    tcp --> tls["Terminate the client's TLS<br/>with a minted certificate,<br/>and read the request"]
    tls --> cred{"Credential route:<br/>check the placeholder,<br/>and swap in the secret"}
    cred -->|"missing or wrong"| r3["403"]
    cred -->|"ok, or no route"| h{"http:request<br/>host, method, path"}
    h -->|"deny"| r4["403"]
    h -->|"permit"| fwd["Open TLS to the server,<br/>forward, and scrub the response"]
```

### `net:connect`, before and after DNS

`net:connect` sees the host and the port, and after DNS, the address.

1. Before DNS, the gateway decides `net:connect` on the host and port. A deny ends the request
   there, so the gateway never looks up a refused host.
2. The gateway resolves the host once and pins the addresses it gets. It connects only to those
   addresses, so a DNS answer that changes later can't redirect the connection. An empty answer or a
   resolver error fails the request with a 502. Policy permitted the host, so the failure is the
   outcome of that permit: the history gets a `net:connect` response with no address and
   `output.connected` false, and the decision record stays the permit, as for an address that
   refuses the dial.
3. Before it dials each pinned address, in order, the gateway decides `net:connect` again, with the
   address. A deny stops the request. The first permitted address that answers is the one the
   gateway uses, and it decides no later address.

The gateway represents addresses in two fields. `ip4` holds an IPv4 address in dotted-quad form.
`ip6` holds an IPv6 address in compressed lowercase form. Some IPv6 addresses also carry an IPv4
address. Box populates both fields for IPv4-mapped addresses such as `::ffff:169.254.169.254`, 6to4
and Teredo addresses, and addresses under the well-known NAT64 prefix. Policy can then check the
IPv4 endpoint and the IPv6 address used to reach it.

An IPv4 destination populates only `ip4`. Box can extract an IPv4 address from a recognized IPv6
prefix, but it cannot choose one IPv6 representation for an IPv4 address that has many. If Box does
not recognize the IPv6 encoding, `ip4` is absent and an `ip4` rule does not match.

A rule compares either field with `==` or `like`, guarded by `has` for that field. During policy
load, Box checks that address literals in `when` and `unless` conditions use the field's required
form. A refusal gives the expected form or names the other field when the literal belongs to the
other address family. See [a rule that cannot fire is refused at
load](decisions.md#a-rule-that-cannot-fire-is-refused-at-load-and-an-uncertain-one-warns). Box
rejects `context.input.ip` because no action provides that field.

Two cases do not require a whole canonical address. A `like` pattern with a wildcard can match
addresses that cannot be enumerated. A `when temporal` clause checks history, which retains the
spelling recorded with each event. A wildcard pattern must still use characters valid for its field.
Box rejects incorrect letter case and literals from the other family, as it does for hostnames.

IPv4-mapped IPv6 addresses require another check. Their wire representation is exactly `::ffff:`
followed by a dotted quad. Box rejects an `ip6` pattern that puts a dotted quad elsewhere, unless
the pattern starts with a wildcard and its matching addresses cannot be enumerated.

The gateway also canonicalizes the hostname. It converts it to lowercase and removes a trailing dot,
so `API.GitHub.com.` and `api.github.com` reach policy as the same host. Exact comparisons in policy
must use that spelling. Box checks hostname literals in `when` clauses at load and reports the
required form when it refuses one. See [a rule that cannot fire is refused at
load](decisions.md#a-rule-that-cannot-fire-is-refused-at-load-and-an-uncertain-one-warns).
Internationalized domains reach the gateway in punycode form, which rules must also use.

### Enrichment before the host decision

Before the first `net:connect` decision on a host, the policy engine, in the box's trusted
process, can ask each `[enrichment.<name>]` helper that some rule reads about the host's DNS
name. The helper is a host program that Box starts once per run, outside every sandbox, and speaks
JSON lines to over its stdin and stdout. Its program lies in the folder that `[enrichment] root`
names, which Box keeps from every workload as it keeps the box directory, so no workload can
change the program or anything else in that folder. It grants nothing: its answer is a fact on the request, and the authored policy
decides, including what an unanswered question means. See [every decision is local, and an
enrichment helper is the one outside call](decisions.md#every-decision-is-local-and-in-process).
[Ask an enrichment helper about each
host](../user/egress.md#ask-an-enrichment-helper-about-each-host) states what the request carries,
what Box asks, when, and what it keeps.

The gateway's policy adapter only builds the request for each decision, including the body the
gateway holds for an `http:request`, and passes it to the engine. The engine runs the whole step: it
checks whether an answer can change the decision, asks through Box's enricher outside the box's one
decision lock, decides, and records. The helpers are Box processes behind that enricher, so the
policy crate neither starts a helper nor talks to one.

The engine asks only when the answer can change the host decision. The host decision runs before
DNS so that a workload cannot carry data out in the labels of a name the gateway refuses, and a
question to a helper about such a name would carry those labels out anyway. So each time the engine
installs rules, it also sets apart the stateless rules that read no entry, which decide alike
whatever a helper answers. A rule that could see an entry is not among them: one that reads
`context`, `context.input`, or anything under `context.input.enrichment`, or tests one of them with
`has`. A stateless `forbid` that reads an entry adds each top-level `||` branch of its lone `when`
condition that reads none, as a `forbid` of its own, because that branch alone makes the whole
`forbid` hold. Dogwood lowers `unless { X }` to `when { !(X) }`, which has no such branch. A rule
with a temporal clause stays out, because history the screen does not read can change its result.
Before it asks, the engine decides the request on those rules alone, in plain Cedar, with no
history event. When one of their `forbid`s holds, or none of their `permit`s does and no other rule
can permit `net:connect`, the host is refused whatever the helper says. The engine then asks
nothing, and the engine decides and records the request as usual, with every entry unanswered, so
log-only mode still lets the denial through. When the rules that read no entry reach the same
verdict on their own, the record names only the determining rules they hold through, including a
`forbid` through a `||` branch that reads none, or the default refusal when none holds. A `forbid`
that holds only on `answered: false` would otherwise read as a broken helper. When those rules
cannot tell, or an allow would keep no rule, the record keeps the engine's rules. Each skipped
entry still reads `answered: false`, and a refusal's reason says that Box did not ask. When the engine cannot sort the rules, it prints a
`B0217` note, and asks about every name. When a `when temporal` clause reads an entry,
the engine sets nothing apart and asks about every name: a skipped question leaves an unanswered
event in history, and a later decision on that history could differ from the one a real answer
would give. Because this changes which names leave the box, [a reload may not change
it](policy.md#what-refuses-to-load).

Each per-address decision reads the answers its host decision read and asks nothing, so the
decisions of one connection agree even when the answer expires between them. The gateway makes one
connection's host decision and its per-address decisions on one thread, so the adapter keeps those
answers by thread, host, and port, for the latest 1024 host decisions, and no decision reads another
connection's answer. A per-address decision that finds none asks as a host decision would, so a
change in how the gateway schedules connections can cost a question, never a decision on another
connection's answer. Box also bounds how long a question waits, how many wait at once, and how many
answers each table keeps, because a helper can stall and the workload chooses the names.

The answer the decision read reaches history and telemetry too. Both `net:connect` events,
`::request` and `::response`, carry the same `input.enrichment` record, and the connection's
decision record states each table's `answered`, its labels, how Box got the answer, and how long the
question took. Each label is a Bool beside `answered`, rather than one set, so a `when temporal`
predicate can match a past label as `input.enrichment.threat.malware: true`: a predicate argument
cannot be a set. A policy that reads an entry's labels and not its `answered` loads, and lets an
unanswered host through; what an unanswered host means is the operator's rule.

Beside the `||` branches, the screen makes an exact check when no rule with a temporal clause reads
an entry: it evaluates the stateless rules once for each set of answers the read entries can give,
every combination of each entry's label Bools, answered or not, and asks nothing when every set gives the
same decision. It evaluates in plain Cedar and writes no history. With more than 512 such sets it
makes the branch check alone, because each set is one evaluation under the box's one policy lock: one
table with eight labels gives 257. A reload can install rules between the screen and the decision, so
the engine checks a skipped answer again under the same lock as the decision, and when the new rules
could decide differently, it asks and decides again, still outside that lock.

### Enrichment before the request decision

A table with `subject = "body"` asks about the body of an `http:request` rather than a host. The
gateway already holds a request's body, up to 16 MiB, before policy decides the request, so the
question adds no buffering, and a request no body entry reads streams as before. Box sends
the body whole or not at all: a body over the table's `max-body-bytes`, a body that streams unread
past the gateway's limit, and a body whose request names a content coding read unanswered, with
`large` or `encoded` as how. Sending part of a body would let a workload hide data past the cut.
The body is the one the gateway forwards: the workload's own bytes, or the canonical frame of an MCP message the gateway rewrote, so the helper judges what leaves. No credential edit changes a body. The question carries the body
alone, never the host, method, path, query, or a header, so the helper learns no more than policy
needs it to classify. The screen is the host
decision's, on `http:request`, so a request whose host a rule exempts is never asked about. Box
keeps no answer about a body, because two bodies rarely repeat and a kept body would be a second
copy of the workload's data. No record, log, or history holds the body; the history event and the
decision record carry only the answer. A WebSocket handshake is `websocket:connect`, and the frames
after it are not `http:request`, so no body entry reads them. A message to a remote MCP server is
an `http:request` whose body the gateway holds whole, so it is asked about like any other body.
Leaving it out would leave the request's declared entry absent, and the request would not
validate.

### Enrichment before a response is released

A table with a `"response"` subject asks about the body of an HTTP response. Its answer belongs to
the exchange's outcome, `http:request::response`, as `output.enrichment`, so only a `when temporal`
clause reads it: a response arrives after its request is decided, and what it can change is a later
decision. So the gateway asks only when the installed rules read a response entry from history, and
otherwise relays each response as before.

When it asks, the gateway holds the response. It reads the whole body after removing credential
values from it, asks each response entry's helper, records the answers with the request's outcome,
and only then releases the head and the body to the workload. The order matters: if the workload
received bytes before the labels reached history, it could send them on before a rule that reads
the labels could refuse it.

The gateway holds a response up to the largest response table's `max-body-bytes`, whatever its
framing: a chunked response is held frame by frame like one that states its length. A response that
passes the limit is released as soon as it does, with the bytes already held replayed first and the
rest streamed, and reads unanswered with `large`; so is one that states a longer length, without
waiting. An event stream (`text/event-stream`) is never held, because holding it would stall the
stream until it ended, and reads `streamed`. A table's `skip-hosts` keeps the gateway from holding
or asking about any body to or from the hosts it names, such as the model's own endpoint, so model
traffic is unheld by configuration rather than by its framing. So a held response costs at most one
bounded body, kept in one buffer that the helper and the workload both read, and the workload
cannot escape labelling by asking for chunked transfer. The gateway's per-request read bound already
lets each connection hold one such body on the request side, so the response hold adds no shared
budget.

Only a held response's answers reach history before its release. A response released unheld, past
the limit, encoded, or an event stream, records its unanswered entries with the request's outcome
when the response ends, as every outcome does. Until then a rule on `answered: false` cannot refuse
the workload's other requests. Recording that outcome early would record a response as complete
before it is, and the workload already holds the bytes such a rule would guard.

Content codings are not decoded. A decoder for gzip, deflate, and Brotli in the trusted process,
which holds the box's secrets, would add decompression code and its own size cap for each coding.
Instead, when the gateway may label a host's responses, it asks the upstream for
`Accept-Encoding: identity`, as it already does for MCP replies. A server that encodes anyway reads
`encoded`. Whether an unanswered response counts as sensitive is a rule the operator writes, as for
a host.

A range of a body is not its content either, and a helper that judged a fragment would label a
whole body it never saw. So, as a credential route already does, the gateway removes the range
fields from each `GET` or `HEAD` to a host whose responses it may label, and a response that is
still partial, by `Content-Range`, `multipart/byteranges`, or a `206`, reads unanswered with
`partial`. A ranged request with another method keeps its fields, and its partial reply reads the
same.

### TLS and `http:request`

Once a pinned address answers, the gateway acknowledges the `CONNECT` and completes the client's TLS
handshake with a certificate for that host, signed by the box's certificate authority. Every
`CONNECT` is intercepted, and the request inside must name the same host as the `CONNECT`.

Policy decides `http:request` for every request except a WebSocket handshake, which
[WebSocket](#websocket) describes. It sees the host, the port, the method, the path,
the body size, and whether the request came inside a `CONNECT`. The gateway puts the path in one
canonical form first. It decodes percent-escapes only for unreserved characters, leaving `%2F`
encoded. It removes `.` and `..` segments and omits the query from the policy path. The server
receives this form, and an AWS signature covers it.

The gateway reads the method in upper case, whatever letter case the request wrote it in, because
a server can act on `delete` as it does on `DELETE`. Rules, history, records, an AWS signature, and
the server get that one spelling. A WebSocket handshake written as `get` is a `GET` in the same way.
The exception is the `CONNECT` that opens a tunnel: the gateway answers 400 to one written with a
lower-case letter.

Rules, credential routes, history, and records read the path in a second form, because a server
reads `/%40a` and `/@a` as one name. In that form, each character that RFC 3986 lets a path segment
hold as itself, such as `@` or `:`, replaces its percent-escape. An escaped `;` keeps its escape,
because some servers split a path at `;` and not at `%3B`. The server never receives the second
form, because a server can also hold the two spellings apart, or check a signature that the workload
made over one of them.

For a canonical path that servers split in more than one way, such as one with `//`, `%2F`, `%5C`,
or `;`, the gateway checks whether credential selection, access to this destination, or a later
history rule that reads the recorded path depends on the path. It returns HTTP 403 before credential
edits if any of them requires a single interpretation. The policy check does not record a request.
At admission, Box checks the installed policy again in case it changed during preparation,
then records the usual decision. Host-wide access can preserve these forms. In log-only mode, only
credential selection refuses such a path: Box lets the request through where policy depends on the
path, and records the denial that an enforced policy makes.

The forwarded request retains its query, including an explicitly empty `?`. This applies to plain
HTTP and intercepted HTTPS: `/report?` reaches the origin as `/report?`, while `/report` remains
`/report`. Header or path edits preserve an empty query unless the replacement path supplies its
own query. Credential edits can add or remove query parameters. Removing the last parameter from
an originally nonempty query still removes the delimiter.

After `http:request` permits the request, the gateway opens TLS to the server. It verifies the
server's certificate against a compiled-in set of public root certificates and the roots the host
trusts, then forwards the request. Each connection carries one request.

The host's roots are read once, when the gateway starts, by `rustls-native-certs`. On macOS that is
the keychain's trusted roots, including an administrator's TLS-inspection root. On Linux it is the
system bundle that `openssl-probe` finds. When `box run` has `SSL_CERT_FILE` or `SSL_CERT_DIR` set,
only the paths they name are read, on either platform. A certificate that does not parse as a root
is skipped. Startup prints how many roots were added. The roots are not the per-run CA the workload
trusts, and they grant no reach: policy still decides every destination. A writable grant in any
table that reaches a path `SSL_CERT_FILE` or `SSL_CERT_DIR` names, or an entry of a named directory
or a link's target, stops the box at startup
([why](./decisions.md#the-gateway-trusts-the-hosts-roots-and-no-grant-writes-them)). The Shell and
Python refuse, whatever policy permits, a change to those paths, to a hard link to one of their
files, and to a directory that holds them. A `box.toml` grant over a hard link elsewhere to a root
file is not judged.

A request the gateway refuses gets a 403 with the header `x-strands-box-egress: refused`, and a body
that says why. A `net:connect` refusal of a `CONNECT` arrives before the `200`, so the client never
starts TLS. A policy refusal of a request to an HTTP MCP server gets a JSON-RPC error body. A
request inside a `CONNECT` that the gateway can't read gets a 400 with the same header.

A request the gateway doesn't refuse but can't complete gets a 502 with the header
`x-strands-box-egress: failed`, and a body of one word naming why, such as `did-not-resolve`, from
`FailureCategory`. The header says that the gateway wrote
the response. It doesn't say whether the request reached the server.

### WebSocket

A WebSocket handshake inside a `CONNECT` is one `websocket:connect`, in place of `http:request`. The
gateway answers 400 to a handshake that isn't an HTTP/1.1 `GET` with `Connection: upgrade`,
`Sec-WebSocket-Version: 13`, one `Sec-WebSocket-Key`, and no body. It answers 403 to a plain HTTP handshake, before any
decision, and to a handshake to an HTTP MCP server. It adds the credential to
the handshake and redacts the credential in the `101`, as for any request. It answers 502 to a
`101` that doesn't name `websocket` as its `Upgrade` or doesn't carry the `Sec-WebSocket-Accept`
for the handshake's key. It also answers 502 to a reply to a handshake that has no body framing,
because the upstream connection stays open after a handshake.

After the `101`, the gateway copies bytes both ways, unchanged, on every host, and asks policy
nothing more. It doesn't read WebSocket frames, so it doesn't redact a credential in a message. A
server refuses a key in its handshake reply. The gateway assumes that a server that has accepted the
key doesn't send it back, and a server that copies request headers into a message breaks that. When
one side closes, the gateway closes its write to the other side. After 300 seconds with no byte on
either leg, it ends both connections.

### Cloud instance metadata

For gateway traffic, policy provides the only check on metadata endpoints. The gateway has no
built-in block. Strands Shell `curl` and Monty `fetch()` also refuse some literal metadata addresses
before the request leaves, but a name that resolves to one reaches policy. A policy
needs two `forbid` rules on `net:connect`: one for the metadata hostnames `metadata.google.internal`
and `metadata.azure.internal`, and one for the metadata addresses `169.254.*`, `fd00:ec2::254`,
Azure WireServer `168.63.129.16`, Alibaba Cloud `100.100.100.200`, Volcengine `100.96.0.96`, and the
IPv6 link-local range.

### A service on the operator's machine

Inside a box, `localhost` is the box's own loopback, and `NO_PROXY` keeps it local. The reserved
name `host.box.internal` is the surrounding OS's loopback; it isn't in `NO_PROXY`, so it reaches the
gateway. The gateway decides `net:connect` on the name, maps it to `127.0.0.1` with no DNS lookup,
decides the address (`ip4 = "127.0.0.1"`), and dials it from its own process. So a loopback `ip4`
forbid also refuses the name, and a backend on the name still wins over the map. Shell `curl` and
Monty `fetch()` don't refuse the name, so policy decides their requests too. See
[`host.box.internal` names the surrounding OS's
loopback](decisions.md#host-box-internal-names-the-surrounding-oss-loopback).

Only `http://` works in practice: on `https://` the gateway checks the local service's
certificate for `host.box.internal` against its trusted roots, which a local service seldom passes.
Under a containerized Box, the name is the container's loopback.

The gateway also refuses, before policy, a dial to its own listening address in any local spelling,
because it would connect to itself. See [the gateway never dials its own
listener](decisions.md#the-gateway-never-dials-its-own-listener).

## How responses reach the workload

The gateway streams response bodies as they arrive, using bounded buffers. This includes
credentialed responses and HTTP MCP results. Header checks finish before delivery starts, and
credential redaction checks each body chunk before the workload receives it. It retains a
credential-sized tail between chunks, so a small event can wait for more bytes or clean completion.
Matches across chunk boundaries are redacted before delivery.

HTTP MCP `tools/list` keeps bounded capture for each page and the existing schema-staging order
([runtime tool discovery](decisions.md#remote-tool-schemas-are-discovered-at-runtime-in-memory)).
The gateway attaches the actual request's source identity and identifier to each captured page.
The policy hook matches the response and keeps its catalog separate from other addresses and MCP
sessions. See [separate HTTP catalog sources](mcp-discovery.md#separate-http-catalog-sources).
The default 16 MiB cap still applies to these catalog responses, and to every request body the
gateway reads whole. A `Content-Length` request body over the cap streams to the upstream instead,
after policy judges its declared length, when nothing before the upstream reads it: no credential
route matches the destination (a SigV4 route hashes the payload), no backend re-routes it, and it
is not an MCP server's frame. A chunked body over the cap is refused, because its length is unknown
when policy judges it.

For an HTTP MCP `tools/call`, the gateway asks the server for an uncompressed reply, and copies the
reply as it streams, after redaction, so policy history sees the bytes the workload saw. It hands the copy to the request's reply observer
once the reply matching the request's JSON-RPC id has passed, or when the stream ends. The copy is
capped at the same 16 MiB, and all copies held at once share 64 MiB, so concurrent tool calls can't
make the gateway hold a full copy for each connection. A longer reply, a reply over the shared
budget, a cut-off stream, or a compressed body is recorded as `indeterminate`
([how a tool call ended](./policy.md)).

One absolute upstream deadline covers request transmission and response receipt, with a default of
300 seconds. Chunks do not reset it. A later timeout or framing error closes the unfinished response,
so the workload can receive a processed prefix followed by an error. Box records the request outcome
when the upstream response completes, fails, or is abandoned, and records delivery completion
separately. Gateway shutdown closes the upstream connection of an exchange whose response head has
arrived, so a body that never ends, such as an event stream, fails at shutdown instead of at the
deadline. An exchange still waiting for its head keeps its connection until the head or the
deadline, because a later policy rule can read the status that the head brings.

### Re-routing to a backend

A destination can name a backend, and the gateway dials the backend instead of the destination. The
two `net:connect` checks split across the two hosts:

1. **The host check stays on the original destination.** The gateway decides `net:connect` on the
   host the agent named, before DNS. This is the agent's intent, and policy authorizes it exactly as
   it would a direct request. The re-route is the box's action, so it needs no rule of its own.
2. **The gateway resolves the backend,** not the original destination, and pins the backend's
   addresses. It never resolves or dials the original.
3. **The address check runs on each backend address,** with the original host and port still in the
   decision. Policy reads the backend address as `ip4` or `ip6`, so the same `forbid` rules on
   metadata and private ranges refuse a backend that resolves there. A backend that resolves to
   nothing fails the request, with no fallback to the original.

The gateway presents the backend as the real server on the upstream leg: it sets the TLS name and
the `Host` header to the backend host, and validates the backend's certificate against the backend
host. The original host rewrites to the backend only after the request's `Host` has been checked
against the `CONNECT` authority, so the agent cannot pivot. The original host stays in the
`http:request` decision and in the audit record; the connected address records the backend.

A backend URL can carry a **path prefix**, and the gateway puts it in front of the agent's request
path, so a request to `api.github.com/zen` with a backend of `https://gw.example.com/github` leaves
as `gw.example.com/github/zen`. This is origin substitution, not request rewriting: the prefix is
operator-authored, and it joins the agent's already-canonicalized path. The `http:request` decision
and the audit record keep the agent's own path, so policy judges `/zen`, and only the bytes to the
backend carry `/github/zen`.

The backend carries its own credential as `backends.auth`, which the agent never sees. An `env://`
token the box attaches to the backend connection with no placeholder. An `aws://` profile is
SigV4-signed over the **backend** host: the box signs the request after it rewrites the `Host` to the
backend, so the signature covers the bytes the backend receives, deriving the service and region from
the backend host (a Bedrock AgentCore Gateway signs as `bedrock-agentcore`). The entry may also keep
its own `env://` `secret`: the box provisions that placeholder to the workload and strips it from the
request, never injecting the real destination credential, because the backend handles the
destination's auth. The destination secret keys on the original destination and the backend token on
the backend host, so on the same header the box strips the destination placeholder first and the
backend credential wins, and no placeholder rides upstream. A `credsd://` backend credential is not
available, and a destination `secret` must be `env://`.

## How credentials are added

[How Box keeps credentials out of the box](./credentials.md) covers each source, the request path,
and credential handling for tools and local MCP servers.

An `[egress.<name>]` route binds a secret to a set of destinations. Policy decides whether to
forward each request. The route specifies which credential to add and grants no access itself.

> Every process in a box can use every route. The agent, each tool, each stdio MCP server, and the
> hosted Shell get every placeholder, and the gateway adds credentials based on the destination. It
> cannot identify which process opened a connection, so it cannot enforce a per-process credential
> list. A process that must not use a credential belongs in a separate box. [The box is the
> credential boundary](./decisions.md#the-box-is-the-credential-boundary) records the decision and
> its cost.

| Source | `secret.ref` | What the gateway does |
|---|---|---|
| An environment variable | `env://NAME` | Reads `NAME` from the environment of `box run` once, at startup, and swaps it in for a placeholder |
| An AWS profile | `aws://PROFILE` | Signs each request with SigV4, resolving the named profile through the AWS SDK |
| The AWS default chain | `aws://` (no profile) | Signs each request with SigV4, from the AWS SDK default credential provider chain (the host's ambient identity), with a [warning](../user/egress.md#credential-sources) |

### The placeholder swap

An `env://` route keeps the real secret in the box's trusted process and gives every contained
process, and the hosted Shell, a placeholder instead, which `box.toml` calls a phantom. See [the
workload holds a phantom, and the gateway holds the
secret](decisions.md#the-workload-holds-a-phantom-and-the-gateway-holds-the-secret).

```mermaid
flowchart LR
    proc["Agent<br/>GITHUB_TOKEN = strands_box_9f3c…"] -->|"Authorization: Bearer strands_box_9f3c…"| gw["Egress gateway"]
    gw -->|"Authorization: Bearer ghp_real…"| up["api.github.com"]
    up -->|"response"| gw
    gw -->|"response, any copy of<br/>ghp_real… redacted"| proc
```

1. At startup, Box reads `NAME` from its own environment, keeps the value, and creates a
   placeholder: `strands_box_`, or the route's `phantom_prefix`, followed by 64 random hex
   characters. Each process gets the placeholder as `NAME`.
2. The process sends the placeholder where it would send the real secret, for example in its
   `Authorization` header.
3. On a request to a bound destination, the gateway looks for the placeholder where the secret goes.
   With `inject = "phantom"`, the default, a request without it, or with a different value, is
   refused with a 403, before policy decides the request. With `inject = "always"`, the gateway adds
   the secret anyway and warns on stderr.
4. The gateway writes the real secret in place of the placeholder. Policy still sees the request as
   the process sent it, and the request goes out only if `http:request` permits it.
5. On the response, the gateway replaces each copy of the real secret in the headers and the body
   with `[REDACTED]`. On a credentialed request, and on any request to a host and port whose responses are
   scanned for an `env://` secret or a credsd token, it asks the server for an uncompressed response and refuses a
   compressed one, so that every copy of the secret can be found. For the same reason it
   [makes a `GET` or `HEAD` ask for the whole response and refuses a partial one](../user/egress.md#ranged-requests-on-a-credential-route),
   except on a request that only a signer edits.
   [Credentials](./credentials.md) says which those are. A WebSocket's messages
   after its `101` pass unchanged, as [WebSocket](#websocket) describes. When the
   gateway takes over the request's `Cookie` header for a route's or a backend's credential, it also
   removes every `Set-Cookie` header from the response, including a `101`, before the redaction. On
   these routes the gateway replaces or removes the whole `Cookie` header, or refuses the request,
   so the process cannot send a cookie of its own there. A request that skips a credential with
   `required = false` in `Cookie` carries no `Cookie` header, and its response keeps `Set-Cookie`.
   [Placement](../user/egress.md#placement) states what this does not cover.

A placeholder sent anywhere else authenticates nothing. The gateway forwards it unchanged to a
destination with no route. The random value reveals no real credential to the receiving server.

The gateway adds a secret only over TLS. It refuses a plain HTTP request to a bound destination
before it adds any credential, except to `host.box.internal` when every matching route names it
exactly, with a port that no `[[agent.ingress]]` entry uses, and no backend. See [credentials
require TLS](decisions.md#a-secret-rides-only-tls).

`secret.placement` selects a header, HTTP basic auth, or a query parameter for the secret. See
[placement keys](../user/egress.md#placement), [the operator selects the credential
placement](decisions.md#the-operator-selects-the-credential-placement). The gateway looks for the
placeholder in the same place.

### Signed routes

An `aws://` route signs each request. The gateway removes any signing headers the process sent, such
as `Authorization` and `X-Amz-Date`, and signs the request with SigV4. It reads the service and the
region from the host, for example `bedrock` and `us-west-2` from
`bedrock-runtime.us-west-2.amazonaws.com`, and refuses a host it can't read them from. The process
gets placeholder `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` values, so an AWS SDK builds its
request, and the gateway replaces the signature.

Both forms resolve through the AWS SDK: `aws://PROFILE` resolves only the named profile (never the
ambient env keys or instance metadata unless the profile, or a source profile of its role, names
the environment, the container endpoint or instance metadata as its `credential_source`, and a
missing profile is refused), and a bare `aws://` resolves the default chain, the host's ambient
identity, with a [warning](../user/egress.md#credential-sources). The decision
[Both aws:// forms resolve through the AWS SDK and share one risk](decisions.md#a-bare-aws-resolves-the-default-credential-chain)
states both forms and the writable-`~/.aws` cost.

## Example: a GitHub API request

Suppose `box.toml` has a route for `api.github.com` with `secret.ref = "env://GITHUB_TOKEN"`, and
`policy.dw` permits `net:connect` and `http:request` for that host. The agent runs `curl -H
"Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user`.

1. `curl` reads `HTTPS_PROXY` and sends `CONNECT api.github.com:443` to the gateway.
2. `net:connect` permits `api.github.com:443`, before any DNS query.
3. The gateway resolves the host once, `net:connect` permits the first address, and the gateway
   connects to it.
4. `curl` accepts the gateway's certificate for `api.github.com`, because `SSL_CERT_FILE` points at
   the box's certificate authority.
5. The request carries the placeholder in `Authorization`, so the gateway swaps in the real token.
6. `http:request` permits `GET /user` on `api.github.com`.
7. The gateway opens TLS to GitHub, verifies its certificate, and forwards the request.
8. The gateway scrubs any copy of the token from GitHub's reply, and `curl` gets the rest.

If `net:connect` refuses the host at step 2, `curl` gets the 403 in reply to its `CONNECT`.

## See also

- [The `[egress.<name>]` table](../user/egress.md): every route key, and what the box refuses at
  load.
- [How Box keeps credentials out of the box](./credentials.md): the vault, the placeholder swap,
  signed routes, and credentials for a tool or a local MCP server.
- [How Box runs MCP servers](./mcp.md): the `mcp:call` decision for an HTTP MCP server.
- [How Box contains a process](./containment.md): the two kinds of enforcement, and native egress.
- [Policy](./policy.md): how the engine decides each request.
