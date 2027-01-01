# How Box keeps credentials out of the box

An agent may need a model key, GitHub token, or AWS identity. Box keeps these credentials in the
trusted process because it treats the workload as hostile. The egress gateway adds each secret only
to requests for destinations the operator bound it to. No process inside a sandbox receives the real
credential through this mechanism.

| A process in the box holds | The box's trusted process holds |
|---|---|
| A placeholder for each `env://` secret and each secret of a declared source, or placeholder AWS keys for a signed route | The real secret, or the means to sign with it |
| The proxy variables and the box's certificate authority | The vault, the egress gateway, and the policy engine |

An `[egress.<name>]` route specifies the secret for requests to its destinations. It grants no
access. Policy must permit both the connection and the request before the gateway sends the
credential. See [a credential binding is configuration, not a policy
action](./decisions.md#a-credential-binding-is-configuration-not-a-policy-action).

Every process in a box can use every credential route. The gateway can't tell which process sent a
request, so it can't keep a credential from one process and give it to another. See [the box is the
credential boundary](./decisions.md#the-box-is-the-credential-boundary). A process that must not use
a credential belongs in a separate box.

[How Box controls outbound traffic](./egress.md) covers how a request reaches the gateway and how
policy decides it. This page covers what happens to the credential.

## Routes and their sources

A route names its destinations and one secret. `secret.ref` selects where the secret comes from. The
scheme determines how Box reads and uses the secret.

| | `env://NAME` | `aws://PROFILE` | `aws://` (no profile) |
|---|---|---|---|
| The secret comes from | The variable `NAME` in the environment of `box run` | The AWS profile `PROFILE`, resolved through the SDK (static keys, `credential_process`, assume-role, or web identity) | The AWS SDK default credential provider chain (the host's ambient identity) |
| Box reads it | Once, at startup | On each request | On each request |
| A process in the box gets | A placeholder in `NAME` | Placeholder `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` | The same placeholder AWS keys |
| The gateway | Swaps the placeholder for the secret | Signs the request with SigV4 | Signs with SigV4, with a [warning](../user/egress.md#credential-sources) that it uses the ambient identity |
| Where the secret goes | A header, HTTP basic auth, or a query parameter | The SigV4 headers | The SigV4 headers |
| The response | Every copy of the secret in an HTTP reply, and in a WebSocket's `101`, is redacted | Every copy of the credentials the request was signed with is redacted, in more forms in an error | The same |
| The usual failure | A request without the placeholder gets a 403 | The host names no AWS service and region | The chain resolves no credentials |

An HTTP MCP server, `[mcp.<name>] type = "http"`, takes the same `secret` keys. Its credential uses
the same route, and everything on this page applies to it as described in [the `[mcp.<name>]`
table](../user/mcp.md).

Box accepts the `env://`, `aws://`, and `credsd://` schemes, and a scheme that a
`[secret-source.<scheme>]` table declares. A route that names any other scheme is refused when the configuration loads. See [a
credential the box can't deliver is refused at
load](./decisions.md#an-undeliverable-credential-is-refused-at-load).

A `[secret-source.<scheme>]` table names a host program that reads a secret, such as the 1Password
CLI. Box checks the table and stores it in
the record when the configuration loads. A route in that scheme then works as an `env://NAME` route
does, with two differences: the program supplies the secret, and `secret.env` names the variable
that holds the placeholder.

When a run starts, Box opens the program file of each table and keeps its identity, as it does for a
configured tool. It prints one line for each table on stderr, with the program. It does both before
it stores the record of a new box directory, so a run that stops here leaves that directory empty.
It then runs the program once for each secret, outside every sandbox, before any workload starts. It
reads the secrets of telemetry targets first, because the collector needs them to open. It reads the
others after the startup checks that need no secret and come before the box opens: the policy, the
credential preflights, the tool commands, and the tool grammars. So the second read doesn't ask the
operator to sign in for a box that one of those checks stops. A check that Box makes when it opens
the box comes after that read, such as the refusal of a write grant over a tool command or over the
Box installation. One backend holds each secret that a program returned, so a telemetry target and a
route that name one secret share one run of the program. Each vault then takes its secret from that
backend, and the backend drops its copies. No later step can read through a declared source. A
program that returns no secret stops startup. The program's own words go to stderr alone, and the
refusal and the record name the configuration entry.

Between two runs, a workload must not replace the program. So Box treats the program as it treats
a configured tool command. It refuses a write grant that covers the path in `command`, the file
that the path resolves to, a symbolic link on the way, or a folder that holds one of them. The
interpreters refuse a change to them. Box makes that check before the program starts for the
first time, so a box that it refuses never runs the program. The check also covers each file that an
argument names and each interpreter in a `#!` line. It doesn't cover a file that the program loads by
itself.

A workload must not reach the vault around Box either. The table lists the vault's own paths in
`reads` and `deny`, and the variables that hold the vault's credential in `pass-secret-env`. In
that same early step, Box refuses a grant of the agent, a tool, or a local MCP server that names
one of those paths, a path inside it, or a folder that holds it, and a write grant over the
folder that holds a symbolic link on the way to one. A credential store that a grant can
otherwise name exactly, such as `~/.aws`, has no exception here. Each sandbox also denies
those paths. On macOS they stay closed when they appear after the box starts. On Linux a sandbox covers a path with an empty mount, and a mount needs a path that exists, so no sandbox denies an entry whose path is absent when the box starts, and Box names it on stderr. It refuses an entry whose path is not a folder or a regular file. Box gives the
operator's value of a `pass-secret-env` variable to the program alone. It doesn't look for that
value in a table's `env` or `command`. A workload gets no variable from the operator's shell
but `HOME` and `PATH`, so it holds the value only when the operator writes it in a table.
The protection of the `reads` and `deny` paths is for the sandboxes. The interpreters run in the
trusted process, and they don't refuse a read or a change at one of them, or a change of a
symbolic link on the way to one: policy decides it, because [no credential floor sits beneath
them](./decisions.md#no-credential-floor-sits-beneath-the-interpreters). So the operator keeps
each `fs:*` permit away from those paths, or writes a `forbid` rule for them.
[The limits page](./limitations.md#a-secret-source-runs-outside-every-sandbox) lists what
remains.

Box starts the program by its path, because macOS can't start a program from an open file. So the
runner compares the path with the checked file before it starts the program and again after the
program exits. If the path names another file at either point, the read fails. The check doesn't
close the interval between the first comparison and the start of the program.

When the configuration loads, Box also refuses an `env://NAME` or
`secret://NAME` reference on a route, a remote MCP server, a backend credential, or a telemetry
target when the table's `pass-secret-env` list names `NAME`. Those variables hold the vault's own
credential. A bare `aws://` route is the one exception: it signs with the ambient AWS identity,
even when the list names the AWS keys.

## The parts

```mermaid
flowchart LR
    subgraph box["The box"]
        agent["Agent<br/>GITHUB_TOKEN = placeholder"]
        leaf["Tools and stdio MCP servers<br/>the same placeholders"]
    end
    subgraph trusted["Trusted process"]
        gateway["Egress gateway"]
        vault["Vault<br/>one for each route"]
        policy["Policy engine"]
    end
    net[("Network")]

    agent -->|"request with a placeholder"| gateway
    leaf -->|"request with a placeholder"| gateway
    gateway -->|"which secret, and where"| vault
    gateway -->|"http:request"| policy
    gateway -->|"request with the secret"| net
```

| Part | What it does | What it holds |
|---|---|---|
| Vault | Reads each secret, creates each placeholder, finds the route for a request, and writes or signs the secret | The real secrets, in memory, wiped when the box stops |
| Egress gateway | Asks the vault for each request to a bound destination, applies what the vault returns, and scrubs the response | Nothing of its own |
| Policy engine | Decides `net:connect` and `http:request` | No credential |

The vault rejects empty secrets, whitespace-only secrets, and secrets containing control characters
when it reads them. Every source must pass this check. See [an unusable secret value is
unrepresentable](./decisions.md#an-unusable-secret-value-is-unrepresentable).

## `credsd://`: credentials from the daemon

A `credsd://NAME` route reads one credential from the credsd daemon, by its name in `creds list`,
over the daemon's Unix socket. `secret.type` says what kind of credential it is, and
[a credsd route declares its credential type](./decisions.md#a-credsd-route-declares-its-credential-type)
states why the configuration names it rather than Box asking the daemon.

| | `secret.type = "aws"`, or none | `secret.type = "token"` |
|---|---|---|
| Box reads it | On each request, as `aws://` | When the vault opens, and again near the expiry the daemon names |
| A process in the box gets | Placeholder AWS keys | A placeholder in `secret.env`, or nothing with `secret.inject = "always"` |
| The gateway | Signs the request with SigV4 | Attaches the token at the route's placement |
| Takes `placement`, `header`, `prefix`, `param`, `inject`, `phantom_prefix`, `secret.env` | No | Yes, as `env://` |

A token route reads the token before the workload starts. If the daemon names an expiry, the first
request near or past it reads the token again, and the workload keeps the same placeholder; a token
with no expiry is held for the run, as a declared secret source holds its secret
([a credsd token is read at startup and again near its expiry](./decisions.md#a-credsd-token-is-read-at-startup-and-near-its-expiry)).
A refresh before expiry runs in the background while requests keep the old token; after expiry,
concurrent requests wait for one shared refresh. A failed refresh keeps serving the old token until
it expires, and only then refuses the request. Box waits longer after each failed refresh, from 1
to 10 seconds, so a failing daemon is not called on every request. Each response is
scrubbed with the token its request carried, even after another request has refreshed it, and with
each token Box replaced or let expire, for 30 seconds past that token's expiry, because the issuer
can still accept it. [Credential sources](../user/egress.md#credential-sources) on the user page
states how long each token is replaced, which responses that covers, and how much of a streamed
response is held back. Every placement but `basic_auth` finds all of a route's tokens in one scan
of the original bytes, so the held tail is the longest form's length less one byte and a token
that starts with another is replaced whole; `basic_auth` keeps one pass for each form of each
token. Two
routes can read one token under two placeholder variables, with one read for each variable. A
`token_type` other than `Bearer` is refused, because Box cannot make a DPoP proof.

Neither `secret.env` nor a `[secret-source.<scheme>]` table needs a switch in
`[experimental-features]`: [the `secret-sources` key selects
nothing](./decisions.md#a-secret-source-loads-without-an-experimental-switch). A record that holds
either one stores its own record version, so an older build refuses it.

Before either read, the credential preflight lists the caller's credentials once and checks that
each named one exists with the kind its routes name. A telemetry target always signs, so it needs a
`session_credentials` credential. A route with no `secret.type` warns with `B0214`.

Two limits stay, each with a follow-up. `policy generate-schema` cannot read a credsd secret,
because its backend has no credsd source, so it refuses that server by name. A token route with no
placeholder logs an advisory line on each request, as an `env://` route with `inject = "always"`
does.

A credsd plugin, a `[secret-source]` table that runs `creds get`, could later replace the built-in
token reader. Today a plugin reads text once, can't say which kind of credential it returned, and
runs with a stripped environment that must be told where the socket is.

## At startup

Box prepares every route before the workload starts. A problem stops `box run` with an error that
names the route.

1. During configuration loading, Box refuses a route with no destinations, a destination that
   matches every host, an unknown scheme, or a key the scheme doesn't take. Two routes that match
   the same destination are refused too, so one request never has two candidate secrets.
2. Box checks each `env://` variable. The variable must be set and hold more than whitespace, and
   its name must not be one Box sets itself, such as `HTTPS_PROXY`.
3. Box runs the program of each declared secret source, once for each secret, and holds what it
   returns.
4. Box opens one vault for each credential and one for each signed route. Routes whose variables
   overlap share one vault, so a `secret.env` list and every route that names one of its variables
   hold one placeholder. An `env://` vault reads the variable that its reference names. A vault for
   a declared scheme takes the secret that step 3 holds. Each creates one placeholder, placed under
   every variable of its credential. A signed vault reads nothing yet.
5. The agent, each tool, each stdio MCP server, and the hosted Shell get every placeholder in their
   environments.

A placeholder starts with the route's `phantom_prefix`, or `strands_box_`, followed by 64 random hex
characters. `box.toml` calls it a phantom. The workload can read it and learn that a credential
exists, but cannot use it to authenticate outside Box.

**An `aws://` route has two forms, both resolved through the AWS SDK.** `aws://PROFILE` pins the
chain to one named profile; a bare `aws://` resolves the default chain, the host's ambient identity,
which the box warns about on every request. The decision
[Both aws:// forms resolve through the AWS SDK and share one risk](./decisions.md#a-bare-aws-resolves-the-default-credential-chain)
states both forms, the SDK placement, and the writable-`~/.aws` cost.

The box resolves a bare `aws://` chain once at `box run`, so a chain that cannot produce credentials
fails the start rather than the first request. A named `aws://PROFILE` resolves on each request only.

## On each request

```mermaid
flowchart TD
    req["Request from a process,<br/>after net:connect permits"] --> tls{"Over TLS?"}
    tls -->|"plain HTTP to a bound destination"| r1["403, and no secret added"]
    tls -->|"yes, or no route"| match{"Does a route's<br/>destination match?"}
    match -->|"no"| policy
    match -->|"signed route"| sign["Remove the process's signing headers,<br/>and sign with SigV4"]
    match -->|"env:// route"| ph{"Is the placeholder<br/>where the secret goes?"}
    ph -->|"yes"| swap["Write the real secret<br/>in its place"]
    ph -->|"no, inject = phantom"| r2["403, before policy"]
    ph -->|"no, inject = always"| warn["Add the secret,<br/>and warn on stderr"]
    sign --> policy{"http:request"}
    swap --> policy
    warn --> policy
    policy -->|"deny"| r3["403"]
    policy -->|"permit"| fwd["Forward, then<br/>check the response"]
```

1. The gateway adds a secret only to a request inside a `CONNECT` tunnel. It refuses a plain
   `http://` request to a bound destination before it adds anything, except for a route that
   names `host.box.internal` exactly. See [credentials
   require TLS](./decisions.md#a-secret-rides-only-tls).
2. The gateway gives the request to each route whose destination matches it. A route with
   [several credentials](#several-credentials-on-one-route) runs each of them. A request that
   matches no route goes on with no secret added. If an `env://` or credsd token route can send its secret to the
   request's host and port on some other path, the
   gateway still sets `Accept-Encoding: identity`, so that the response can be scanned. Whatever
   the gateway does to a request because its response is scanned, it does to every request to that
   host and port, not only to a request that matched a route.
3. An `env://` route replaces the placeholder. A signed route signs the request. Either way, the
   gateway also sets `Accept-Encoding: identity`, so the response arrives uncompressed, and removes
   `Accept-Charset`, so the server answers in its own charset. Unless the
   request is only signed, the gateway also makes a `GET` or `HEAD` [ask for the whole response](../user/egress.md#ranged-requests-on-a-credential-route).
4. Policy decides `http:request` using the request as the process sent it, without the secret. The
   request goes out only if policy permits it.
5. The gateway refuses a compressed response to a credentialed request, and to any request to a
   host and port an `env://` or credsd token route can send its secret to, because it can't scan one.
   For the same reason it refuses a response with a body whose `Content-Type` names
   [a charset the scan can't read](../user/egress.md#response-charset-on-a-credential-route), such
   as UTF-7 or an EBCDIC code page. A response in UTF-16 or UTF-32 is delivered: the scan also
   looks for each form with one and with three zero bytes between its characters, which is how
   those charsets write it in either byte order, and writes its marker the same way.
   Unless the request is only signed, it also refuses [a response that is a range of bytes](../user/egress.md#ranged-requests-on-a-credential-route).
   It replaces
   each copy of every `env://` secret, and of every token a credsd token route keeps, that a route can send to the response's host and port, on any
   path, in the header values and the body with `[REDACTED]`. A route with no port sends to ports 443
   and 80. A response from another port of the host is not scanned. The secrets a response is scanned for are one list,
   and every other check of that response reads the same list. A header name can't hold the marker, so a response whose header name holds a
   credential the response is scanned for, in any letter case, is refused with `403` after the
   request was sent. Names are checked against the same list of scrubbers as the values and the
   body, in the forms
   [the user page lists](../user/egress.md#a-credential-in-a-response-header-name).
   With `basic_auth`, the secret reaches the server in more than one form, so the gateway replaces
   [each form the user page lists](../user/egress.md#placement). With `query_param`, it also
   replaces [the encoded spellings the user page lists](../user/egress.md#placement). Each token a
   credsd token route keeps is replaced the same way.
   For a signed route, it replaces the session token, the access key ID, and the secret access key
   the request was signed with, which it keeps with the request until the response completes. In a
   response with status 400 or above it also replaces their percent-encoded forms and S3's
   space-separated hex bytes, because S3 echoes the canonical request, token included, in a
   `SignatureDoesNotMatch` error. A success response is scanned for the text forms only, so that a
   streamed reply waits for a tail of about 1 KB rather than about 10 KB.
   It scans body chunks before delivery, retaining a trailing window bounded by the credential
   length, or under `query_param` by the length of its longest spelling, across chunks. The window's size doesn't depend on how much of a secret the bytes match, so its release can't tell
   the workload how much of a secret a chunk ended with. It grows once, at the first zero byte of a
   body: from there the scan also looks for the forms with zero bytes between their characters,
   which are up to four times as long, and a chain of forms holds one window for each. A body
   with no zero byte waits for the window of the forms as written alone. Every response from such a host and port, on any
   path, waits for that window: a stream that sends one short event and then waits, such as a
   server-sent event or a long poll, holds the event's last bytes until more bytes or the end of
   the response arrive.

A refusal is an HTTP 403 with the header `x-strands-box-egress: refused`, and a body that says why.
See [the error table](../user/egress.md#errors-and-exit-codes).

## `env://`: the placeholder swap

The process sends the placeholder where it would send the real secret. The gateway finds it, clears
that location, and writes the real secret there. The gateway does not forward the placeholder
alongside the secret. See [the workload holds a
phantom](./decisions.md#the-workload-holds-a-phantom-and-the-gateway-holds-the-secret).

`secret.placement` says where the secret goes, and the gateway looks for the placeholder in the same
place. See [the operator selects the
placement](./decisions.md#the-operator-selects-the-credential-placement):

| `placement` | The process sends | The gateway sends |
|---|---|---|
| `header` | `<header>: <prefix><placeholder>` | `<header>: <prefix><secret>` |
| `basic_auth` | `Authorization: Basic` with the placeholder as the password, under any user name | `Authorization: Basic` of the secret, which is a whole `user:password` pair |
| `query_param` | `<param>=<placeholder>` | `<param>=<secret>` |

A placeholder sent elsewhere is forwarded as it is. A request to a destination with no route goes
out unchanged. The random placeholder reveals no real credential to the receiving server.

Set `phantom_prefix` for a client that checks the key's format. A client that refuses any key that
doesn't start with, for example, `sk-ant-` accepts a placeholder with that prefix. The cost is that
a reader of a log can no longer see that the value is a placeholder. See [a route may set the
phantom's prefix](./decisions.md#a-route-may-set-the-minted-phantoms-prefix).

### When the client sends no placeholder

`secret.inject` decides what the gateway does with a request to a bound destination that doesn't
carry the placeholder. See [a route may attach its secret
always](./decisions.md#a-route-may-set-the-phantom-check-to-advisory).

| `inject` | No placeholder, or a different value | What it proves |
|---|---|---|
| `phantom`, the default | 403, before policy decides the request | The request carries the value Box gave the box |
| `always` | The gateway adds the secret anyway, and warns on stderr for each request | Only that the sender presented this run's token |

`required = false` sits between them. A request with nothing where the placeholder goes, such as no
header of that name, goes on without this credential. A request with any other value there is still
refused, including one that does not fit the credential's format, such as `token <placeholder>` for
`Bearer {}`. A query key counts even with no value, and under every spelling the gateway strips,
such as `api%5Fkey`, since an upstream may read either as the credential's. It suits a credential that only some calls need, beside one that every call needs. The credentials crate calls
it `PhantomCheck::Optional`; `phantom` is `Strict` and `always` is `Advisory`.

Some clients wait for an authentication challenge. They send their first request with no credential,
wait for a `401` challenge, and only then send the credential. `git` over HTTPS works this way.
Under `phantom`, the gateway answers that first request with a 403, so the client never sees the
`401` and never sends the placeholder.

```mermaid
sequenceDiagram
    participant C as git
    participant G as Egress gateway
    participant S as github.com
    Note over C,S: inject = "phantom"
    C->>G: GET /info/refs, no Authorization
    G-->>C: 403, no placeholder
    Note over C,S: inject = "always"
    C->>G: GET /info/refs, no Authorization
    G->>S: GET /info/refs, Authorization with the secret
    S-->>G: 200
    G-->>C: 200, secret redacted
```
 There are two fixes:

- Send the placeholder up front. Configure the client to send its credential on the first request.
  For `git`, that is `http.extraHeader`. The route keeps the `phantom` check.
- Set `inject = "always"`. The client works unchanged. The gateway then adds the secret to every
  request to those destinations, from any process that presents this run's token (see
  [how traffic reaches the gateway](./egress.md#how-traffic-reaches-the-gateway)), with or without
  the placeholder.

An `always` route is no weaker inside the box than a `phantom` route, because every process holds
every placeholder anyway. `always` no longer proves that the request came through the box's own
binding. It records this only as a warning on stderr and an allow record.

## Several credentials on one route

Some APIs take two credentials on one request, such as an API key and an application key. A
`credential` table gives one route several credentials, each under an id of its own. `secret` is the
short form of one. Each credential opens its own vault on the route's destinations, so the gateway
runs one credential capability per credential on one destination pattern. Policy still decides the
request; the credentials only edit it.

```mermaid
flowchart LR
    req["Request that policy<br/>may permit"] --> a["Attach each header<br/>or query credential"]
    a --> s{"A signing<br/>credential?"}
    s -->|"yes"| sign["Sign last, over the<br/>attached headers"]
    s -->|"no"| out["Request with<br/>every credential"]
    sign --> out
```

The gateway applies every attaching credential to a staged copy of the request, then gives the
signing credential that copy, so the signature covers the headers the others attached. The load
refuses what the gateway could not apply in one order:

- Two credentials that attach at one header or query parameter, because one would overwrite the
  other.
- Two signing credentials, and an attaching credential at `Authorization` or an `x-amz-` header
  beside a signing one, because the signature writes those headers.
- Two credentials that hold their placeholders in one variable.
- A `credential` table beside a backend, whose destination secret is phantom-only.

The gateway's own check refuses one vault registered twice on one pattern, and edits from two
overlapping patterns still collide and refuse the request. The forced
`Accept-Encoding: identity` is written once per pattern, so two credentials of one route do not
collide on it. Their response scrubs write one edit per header value, masked against its original
text, so they do not collide there either.

A record that holds a `credential` table, a `secret.env` list, or `required` stores its own record
version, so an older build refuses it. A record without them keeps the version and content it had,
so an older build runs a box that this build configured.

## Signed routes: `aws://`

A signed route replaces the process's signature. The gateway removes each signing header the process
sent, `Authorization`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Content-Sha256`, and
`X-Amz-Signature`, and signs the request again with SigV4. It reads the service and the region from
the host, which must end in `.amazonaws.com` or `.api.aws`, and refuses a host it can't read.

The process gets placeholder AWS keys so that an AWS SDK builds and signs its own request. The
gateway replaces that signature, so the placeholder keys never reach AWS.

**Both forms resolve through the AWS SDK on a dedicated worker thread**, because the chain is async
and the signing path is synchronous. A bare `aws://` resolves the default chain (the host's ambient
identity). `aws://PROFILE` resolves only the named profile, through a profile-only provider: it
reads that profile's static keys, `credential_process`, assume-role, or web identity, never the
ambient `AWS_*` keys or instance metadata unless the profile, or a source profile of its role,
names the environment, the container endpoint or instance metadata as its `credential_source`, and
a missing profile is refused rather than falling through to the ambient identity. The worker owns a
current-thread runtime and a refresh cache keyed by profile: it serves a cached credential while
valid and resolves again near expiry. A failed refresh serves the cached credential until it
expires. A credential with no expiry is not cached: each request looks it up again, and a failed
lookup refuses the request. When the host was restored from a snapshot or cloned since a resolve,
the cache drops that credential and resolves again, because the old one belongs to the identity of
the machine that took the snapshot. Each resolve is bounded by a timeout, so a stuck request cannot
wedge the worker. The identity each form signs with, the SSO exclusion, and the writable-`~/.aws`
cost are stated in
[the decision](./decisions.md#a-bare-aws-resolves-the-default-credential-chain); the operator view
is in [the egress guide](../user/egress.md#credential-sources).

**Box runs each `credential_process` helper itself**, with the runner of a
[declared secret source](#routes-and-their-sources), and builds the SDK without its own. The SDK would find
`sh` on the `PATH` of `box run` and start it in the folder where `box run` started, which is often a
project that the workload can write. Box starts `/bin/sh` in `/`, with the operator's variables and with
the folders of the operator's `PATH` that no process of the box can write.

Before the first vault opens, the box crate judges each folder of that `PATH` against the write grants of
every process table (`HelperPath::judge`). It leaves out a folder that one meets. `deny_write` doesn't
keep a folder in: it holds for one run, and the folder can hold a file that a process of an earlier run
left there. A box with an active `.venv` in a writable project so starts without a change, and the helper
comes from the next folder. Box also leaves out a folder that is missing. The next run finds it when it
exists by then, so the Shell and Monty can't make it, as they can't change a folder that is left. They can
change a folder that a write grant meets, because the next run of the same configuration leaves it out
again.

`aws_helper_files` then takes the folders that are left, and answers which profile's helper runs for an
`aws://` reference and which files its line names. The runner starts that helper with the same folders. The
box crate refuses a write grant over one of those files, as over the program of a declared secret source.
The line can only be a program with its arguments. Shell syntax stops the box, also inside quotes, because
`sh -c` reads a quoted word again. So Box needs no shell parser of its own, and what it reads is what
`/bin/sh` runs. AWS documents the setting as a program with its arguments too, and a script holds the rest.
The AWS configuration can still gain a helper during the run, so the runner starts a
helper only when `aws_helper_files` answered for its profile and its line. The refusal sits there because
the AWS files are read again on each resolve, long after the write grants were judged.

When a helper outlasts the timeout, the resolve fails and the helper runs on, as it did under the SDK. A
sign-in that takes longer than the timeout can then finish, and the next resolve uses it. A declared
secret source is stopped instead.

The SDK still decides which profile answers: Box gives it one more profile file, in memory, that names
a Box provider as the source of each profile with a helper. So a role that takes its first credentials
from such a profile works as before.

<a id="credentials-in-a-leaf-box"></a>

## Credentials for a tool or a local MCP server

A tool and a stdio MCP server get the same credential environment as the agent, each in its own
sandbox. Box composes each environment in this order, and a later entry replaces an earlier one with
the same name:

1. Every route's placeholder.
2. The `env` table of the tool or server.
3. The names Box sets itself: the proxy variables and the six certificate variables. See [how
   traffic reaches the gateway](./egress.md#how-traffic-reaches-the-gateway).

A tool's `env` can therefore replace a placeholder. A value an operator writes there is a real value
in the tool's sandbox, and Box doesn't protect it.

### Example: `git` over HTTPS

A `git` tool that fetches from GitHub needs three things: the proxy, trust in the gateway, and a
credential. Box gives the tool's sandbox `https_proxy` and `GIT_SSL_CAINFO`, so `git` sends its
requests to the gateway and accepts its certificate. The credential is a `basic_auth` route for
`github.com`, whose secret is the pair `x-access-token:<token>`.

`git` waits for an authentication challenge, so the route needs one of the two fixes above. With
`phantom`, the agent runs `git` with an extra header that holds the placeholder as the password:

```sh
git -c http.extraHeader="Authorization: Basic $(printf 'x:%s' "$GIT_GITHUB" | base64)" \
    ls-remote https://github.com/owner/repo.git
```
 The gateway decodes the header, finds the placeholder in the password half, and sends the real pair
instead. With `always`, a plain `git ls-remote` works.

### Where the gateway adds nothing

| Case | Why |
|---|---|
| `git` over SSH, or any protocol other than HTTPS | The gateway carries only HTTP. A contained process can't open another connection. |
| A tool or MCP server with `contain_egress = false` | It connects directly, so its traffic never reaches the gateway. See [native egress](./containment.md#local-mcp-servers). A placeholder it holds authenticates nothing. |
| A client that ignores the proxy variables | The kernel lets a contained process connect only to the gateway, so the client can't connect at all. |

## The boundary

| Box guarantees | Box doesn't cover |
|---|---|
| No process in a box can read a real `env://` or `aws://` secret | A secret an operator writes into an `env` table |
| A signed route signs for an API Gateway or EC2 host only when it names that host | Which other AWS host under a wildcard signed route receives the signing headers |
| A secret goes only to its route's destinations | A credential file a filesystem grant exposes, such as `~/.aws/credentials`. See [containment](./containment.md) |
| A secret goes only over TLS, except to `host.box.internal` | Keeping one route from one process in the box. Every process gets every route. |
| A copy of an `env://` secret in a response is redacted, on every path of every host name and port its route can send it to | A short secret that also matches other text in a response: every match is replaced. Box warns at open about a short `basic_auth` secret; see [placement](../user/egress.md#placement). A copy in a response from another port of the host. The same server under another name or address, such as `127.0.0.1` for `host.box.internal`, another DNS name, an IP address, or a backend a route re-routes to reached by its own name. A signed route's credentials, echoed on another path of the host than the request that carried them. A server that returns the secret in a form the scrub can't match, for example re-encoded other than as the user page lists for `query_param`, in UTF-16 or UTF-32 when the secret holds a character at or above U+0100, in a charset the scan can't read that the response does not name, or inside a [WebSocket](./egress.md#websocket) message after its `101`. A copy that arrives in parts, in the partial responses to requests that only a signed route signs, which keep their range fields: each part is scanned on its own. In a response body, when two forms of a `basic_auth` credential, or two secrets one host and port can receive, overlap, part of one can pass. In a body, a password, or a user name when the password is empty, is also replaced where it matches text that overlaps a `[REDACTED]` marker the scrub already wrote, which reveals part or all of it. A header value has neither gap: the gateway finds every secret of the host and port in the original value and writes one marker over each stretch they cover. |
| A copy of a credsd token is redacted from a response from its route's host and port, on any path, while Box holds it, and until 30 seconds past the expiry the daemon gave for it | A token returned later than that: by an issuer whose clock is more than 30 seconds behind the daemon's, or by one that accepts a token past the expiry the daemon gave. A response from another port of the host, or from a host the token's route does not name. |
| A copy of the credentials a signed request carried is redacted from its response | A success response that echoes them percent-encoded or as hex bytes, and any other encoding of them |
| A request goes out only if policy permits it | What a permitted request does with the credential at the server |

## Failures

| Phase | What fails | What the operator sees |
|---|---|---|
| Configuration load | A bad route: no destinations, a match-all destination, two routes on one destination, an unknown scheme, a key the scheme doesn't take | `box run` exits before the workload starts, and the error names the route |
| Startup | An unset or blank `env://` variable, or a reserved name | `box run` exits before the workload starts |
| Each request | A plain `http://` request to a bound destination | 403, `credential not permitted on a plaintext request` |
| Each request | An `env://` request with no placeholder, or a different value, under `phantom` | 403, `blocked by egress control`, before policy |
| Each request | A signed request to a host with no readable service and region, or an AWS profile that doesn't resolve | 403, `blocked by egress control` |
| Each request | Policy refuses `http:request` | 403 that names the rule |
| Response | A compressed response to a credentialed request, or to any request to a host and port an `env://` or credsd token route can send its secret to | `response blocked by egress control` |
| Response | A response to such a request, with a body, whose `Content-Type` names a charset the scan can't read | `response blocked by egress control` |
| Response | A response header name that holds a credential the response is scanned for | 403, `response blocked by egress control: a header name holds a credential`, after the request was sent |

## Example: a coding agent with three credentials

An agent uses a model on Amazon Bedrock, calls the GitHub API, and runs `git` to fetch a repository.

```toml
[egress.bedrock]
destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
secret.ref   = "aws://agent-model"

[egress.github_api]
destinations = ["api.github.com"]
secret.ref   = "env://GITHUB_TOKEN"

[egress.github_git]
destinations     = ["github.com"]
secret.ref       = "env://GIT_GITHUB"
secret.placement = "basic_auth"
secret.inject    = "always"

[tool.git]
command = ["git"]
```
 `GITHUB_TOKEN` holds the token, and `GIT_GITHUB` holds `x-access-token:<token>`, in the host OS's
shell that runs `box run`.

```cedar
@id("bedrock")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "bedrock-runtime.us-west-2.amazonaws.com" };

@id("github_api_read")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.github.com" && context.input.method == "GET" };

@id("git_fetch")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "github.com" };

@id("git_spawn")
permit (principal, action == Box::Action::"shell:spawn", resource)
when {
  context.input.program == "git" &&
  context.input has arg1 &&
  ["ls-remote", "fetch"].contains(context.input.arg1)
};
```
 Each host also needs a `net:connect` permit on port 443, as in [the `[egress.<name>]`
table](../user/egress.md#example).

| Request | The process sends | The gateway | The result |
|---|---|---|---|
| The agent calls the model | A request signed with the placeholder AWS keys | Signs it again as `agent-model` | Permitted by `bedrock` |
| The agent reads an issue | `Authorization: Bearer <placeholder>` | Swaps in the token, redacts it from the reply | Permitted by `github_api_read` |
| The agent opens an issue | `POST`, with the placeholder | Swaps in the token | 403: no rule permits `POST` |
| The agent sends no `Authorization` to `api.github.com` | Nothing | Refuses: no placeholder, under `phantom` | 403, before policy |
| `git fetch` in the tool's sandbox | No `Authorization` on the first request | Adds the pair as basic auth, under `always` | Permitted by `git_fetch` |
| `curl` sends the placeholder to `example.com` | `Authorization: Bearer <placeholder>` | Adds nothing: no route | Decided by policy. The server gets a random value. |

`github_git` uses `always`, so any process in the box can reach `github.com` with the credential,
even with no placeholder. The agent could reach it too, through `curl`. `git_fetch` is the rule that
bounds what those requests can do.

## See also

- [The `[egress.<name>]` table](../user/egress.md): every route key, and every refusal.
- [How Box controls outbound traffic](./egress.md): routing, `net:connect`, and `http:request`.
- [How Box contains a process](./containment.md): the sandboxes for tools and local MCP servers,
  native egress, and filesystem grants.
- [Decisions: credentials](./decisions.md#credentials): why the design is the way it is.
