# Egress credential configuration

An `[egress.<name>]` table in `box.toml` binds a credential to a set of destinations. The box's
egress gateway adds the credential to each request to those destinations. Policy decides whether
each request goes out.

Audience: an operator with a working box from [getting started](./getting-started.md) who gives
the agent a credential for a service. For how the gateway decides and forwards each request, read
[how Box controls outbound traffic](../design/egress.md).

A tool or local MCP server with `network.contain_egress = false` can connect directly, outside
gateway policy. On Linux, this includes IPv4 access to reachable private networks, loopback
services, and instance metadata endpoints. On Linux, the program also reads the host's
`/etc/resolv.conf`, `/etc/hosts`, and `/etc/nsswitch.conf`, each when the host has it. For a tool,
the startup report lists them with its runtime minimum. If you list one of these files yourself,
name it as it is under `/etc`, such as `/etc/resolv.conf`, and not as the file a symbolic link there
leads to, such as `/run/systemd/resolve/stub-resolv.conf`. An entry for the link's target takes the
place of Box's own entry, and the program then has no `/etc/resolv.conf`. See [server network
settings](./mcp.md#network).

Such a program connects as it would on the host. Box sets no proxy variable and no CA file for it,
so it uses its own defaults and verifies the real server's certificate. Its table's `env` may set
`HTTPS_PROXY`, `SSL_CERT_FILE`, `GIT_SSL_CAINFO` and the other proxy and CA names, for a company
proxy or CA bundle; add a `read_file` entry for a file it names. On macOS, the program may ask the
system's certificate services (`trustd` and `SecurityServer`), and keychain files stay unreadable.
On Linux, a tool reads these paths where the machine has them, and nothing else under `/etc/ssl`:

- the files `/etc/ssl/cert.pem`, `/etc/ssl/openssl.cnf` and
  `/etc/crypto-policies/back-ends/opensslcnf.config`. Where one is a link, the tool also reads the one
  file it points to.
- the folders `/etc/ssl/openssl.conf.d`, `/etc/ssl/engines3.d` and `/etc/ssl/engdef3.d`.
- the folder `/etc/pki/tls/openssl.d`, only where it is a folder of its own.
- the folder `/etc/ssl/certs`, only where it is a folder of its own. Where it is a link, as on
  Fedora, Red Hat Enterprise Linux, Amazon Linux and openSUSE, a tool reads neither the link nor
  the folder it points to.

So on Fedora, Red Hat Enterprise Linux and Amazon Linux, a tool follows the system's crypto policy, also
when it uses the gateway. A strict policy can refuse the gateway: under `FUTURE` on Red Hat Enterprise
Linux 10, `curl` in such a tool stops with `alert handshake failure`.

If the program reads its certificates from another path, add an entry for it: a `read_file` entry
for a file such as `/etc/pki/tls/certs/ca-bundle.crt` on Amazon Linux and Fedora, or a `read` entry
for `/etc/ssl/certs` itself where it is a link, which also grants the folder it points to. The startup report shows a `native trust:` line for the program. See
[a native-egress process keeps its own proxy and trust settings](../design/decisions.md#a-native-egress-process-keeps-its-own-proxy-and-trust-settings).

## Example

A bearer token for GitHub, and an AWS profile for Bedrock:

```toml
[egress.github]
destinations = ["api.github.com"]
secret.ref   = "env://GITHUB_TOKEN"

[egress.bedrock]
destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
secret.ref   = "aws://my-profile"
```

`box run` reads `GITHUB_TOKEN` from its own environment. The agent gets a placeholder in
`GITHUB_TOKEN`, and sends it as it would send the token. The gateway replaces the placeholder with
the real token on each request to `api.github.com`.

> **Every process in the box can use every route.** The agent, each tool, each stdio MCP server, and
> the Shell that runs the agent's commands get the same placeholders, and the gateway adds the real
> credential to a request from any of them. The gateway can't tell which process sent a request, so
> no setting limits a route to one process. To keep a credential away from a tool or a server, run
> it in a separate box. [The box is the credential
> boundary](../design/decisions.md#the-box-is-the-credential-boundary) explains why.

To let the requests out, permit them in `policy.dw`:

```cedar
@id("github_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when { context.input.host == "api.github.com" && context.input.port == 443 };

@id("github_request")
permit (principal, action == Box::Action::"http:request", resource)
when { context.input.host == "api.github.com" };
```

## Keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `destinations` | string array | required | The destinations the credential goes to. See [Destinations](#destinations). |
| `secret.ref` | string | required, unless the entry declares a backend | Where the credential comes from: `env://NAME`, `aws://PROFILE`, a bare `aws://` for the default credential chain, `credsd://NAME` for a credential in the credentials daemon, or a reference in a declared scheme. See [Credential sources](#credential-sources). |
| `secret.type` | string | `aws`, with a warning | For `credsd://` only: the kind of credential that credsd serves under that name. `aws` signs each request with SigV4. `token` attaches an access token, as an `env://` route attaches its variable. Other schemes refuse the key, because the scheme sets the type. A later release requires the key. |
| `secret.env` | string or string array | `NAME` for `env://NAME` | The variable that holds the placeholder in the workload, or a list of variables that each hold the same placeholder. Required for a reference in a declared scheme. For `env://NAME` it is optional: one name must equal `NAME`, and a list must include `NAME`. Box reads only `NAME` from its own environment. Optional for a credsd token. Refused for `aws://` and a credsd AWS route. |
| `secret.required` | boolean | `true` | For `env://`, a declared scheme, and a credsd token: whether a request to the destinations must carry the placeholder. `true` refuses a request without it. `false` sends that request on without this credential. A request that carries another value where the placeholder goes is refused either way. Refused beside `inject = "always"`. |
| `credential.<id>` | table | none | One credential of a route that attaches several. Each takes the keys of `secret`. See [Several credentials on one route](#several-credentials-on-one-route). |
| `backends` | table array | none | A destination to re-route this entry's requests to. At most one. See [Backends](#backends). |
| `secret.placement` | string | `header` | For `env://`, a declared scheme, and a credsd token: where the credential goes. `header`, `basic_auth`, or `query_param`. |
| `secret.header` | string | `Authorization` | For `env://`, a declared scheme, and a credsd token, with `placement = "header"`: the header name. |
| `secret.prefix` | string | `Bearer ` on `Authorization`, empty on any other header | For `env://`, a declared scheme, and a credsd token, with `placement = "header"`: the text before the credential. |
| `secret.param` | string | none | For `env://`, a declared scheme, and a credsd token, with `placement = "query_param"`: the query parameter name. Required for that placement. |
| `secret.inject` | string | `phantom` | For `env://`, a declared scheme, and a credsd token: `phantom` adds the credential only to a request that carries the placeholder, and refuses any other request to the destinations. `always` adds it to every request to the destinations. Refused beside a backend, where the destination secret is phantom-only and the box injects nothing. |
| `secret.phantom_prefix` | string | `strands_box_` | For `env://`, a declared scheme, and a credsd token: the start of the placeholder, such as `sk-ant-` for a client that checks the key's format. 1 to 64 letters, digits, `-`, `_`, `.`, or `~`. |

### Placement

| `placement` | The request carries | The agent sends the placeholder as |
|---|---|---|
| `header` | `<header>: <prefix><credential>` | `<header>: <prefix><placeholder>` |
| `basic_auth` | `Authorization: Basic <base64 of the credential>`. The credential is `user:password`. | The password, in `Authorization: Basic <base64 of user:placeholder>` |
| `query_param` | `<param>=<credential>` in the query string | `<param>=<placeholder>` |

With `basic_auth`, the gateway replaces three forms of the credential with `[REDACTED]` in a
response from [the route's hosts and ports](#responses-from-a-routes-host): the whole `user:password` text, its base64 value, and the
password alone. When the password is empty, the gateway replaces the user name alone instead.
Otherwise it never replaces the user name alone. For an API that takes its key as the user name,
store the credential as `<key>:` with an empty password when the server accepts one. When it does
not, use `header` placement only if the API accepts the key in a header of its own. The gateway
replaces a short or common password wherever it appears in a response. On any other `basic_auth`
route whose server accepts any password, use a long one that does not occur in ordinary responses.

Box warns at open when a `basic_auth` password, the user name when the password is empty, or the
whole credential when it has no `:` or is `:` alone, is shorter than 16 characters. It counts
characters, not bytes, and checks nothing else about the value. The route still opens. The line names the
destination, so a route with two destinations prints two lines. Each line prints once in a
process, so an application that opens the same route again does not see it twice:

```
strands-box: warning[B0602]: api.example.com sends a basic_auth password shorter than 16 characters. The route still opens. A random value of at least 16 characters is recommended.
```

Only `basic_auth` is checked, on an egress route and on a
[telemetry target](telemetry.md#the-credential). A short secret with `header` or `query_param`
placement, and a `credsd://` token that has an expiry, get no warning. The gateway replaces a
route's secret wherever it appears in a response whatever the placement, so use a long random
value for each.

With `query_param`, the gateway replaces the credential as written and its percent-encoded form
in a response from [the route's hosts and ports](#responses-from-a-routes-host),
because the request carries it encoded. It encodes every byte except letters, digits, `-`, `_`,
`.`, and `~`. Each hex digit of that form matches in uppercase or lowercase, the form matches with
every space written as `+` instead of `%20`, and it matches when it is encoded once more (`%2B` as `%252B`), as a server
writes it when it puts the URL it received inside another URL. A credential made only of letters,
digits, `-`, `_`, `.`, and `~` has no encoded form, so the gateway looks for one spelling. For any
other, it looks for up to four, and keeps back the end of a streamed response, up to five times
the credential's length instead of its length, until more bytes arrive or the response ends.
A response that sends a short event and then waits, such as a server-sent event or a long poll,
delivers the end of that event late, when the next bytes arrive.

These are selected spellings, not every one a server can write. The gateway does not match a
credential that a server:

- encodes in only some places, or with a different set of bytes left as they are. For example,
  Java's `URLEncoder` writes `~` as `%7E` and leaves `*` as it is, and JavaScript's
  `encodeURIComponent` leaves `!`, `'`, `(`, `)`, and `*` as they are.
- writes some spaces as `%20` and others as `+`.
- encodes three or more times, or encodes once more after writing a space as `+`.
- decodes and then writes in another notation, such as JSON (`\/`, `\u002B`) or HTML (`&#x2F;`,
  `&amp;`). This applies to every placement.

The gateway removes every `Set-Cookie` header from a response, including a WebSocket `101`,
whenever it takes over the request's `Cookie` header. That is a route with
`secret.header = "Cookie"`, in any letter case, including a re-routed one whose placeholder the
gateway strips before the backend sees the request, and a backend whose `backends.auth.header` is
`Cookie`. It is also a route with [several credentials](#several-credentials-on-one-route) when one
of them has `header = "Cookie"`, whatever the others attach. On such a route no cookie of the
agent's own reaches the server, because the gateway replaces or removes the request's `Cookie`
header, or refuses the request. A request that goes on without a `required = false` credential in
`Cookie` has no `Cookie` header, and its response keeps `Set-Cookie`. A value that the server sends
only in `Set-Cookie`, such as a CSRF token that the agent copies into a request header, does not
reach the agent on such a route, so a request that needs that value fails, and no setting keeps the
header. A new credential can still reach the agent on a route that puts its credential elsewhere,
in a response body, in a `Location` URL, or in another header. The gateway does not carry forward a
session that the server rotates. The route keeps sending the value from `secret.ref`.

### A credential in a response header name

The gateway replaces a credential in a response's header values and body. A header name can't hold
`[REDACTED]`, so a response whose header name holds a credential the response is scanned for is
refused with `403`. The name matches in any letter case, with or without other text around the
credential. The body is `response blocked by egress control: a header name holds a credential`,
and it does not name the header.

The request has already been sent when the response is refused. A `POST` has taken effect on the
server, and a retry sends it again.

Names are checked for the same credentials as the values and the body of that response, in these
forms:

| Route | Forms a name is checked for |
|---|---|
| `basic_auth` | The whole `user:password` text and its base64 value. Not the password or the user name alone, which can be one letter. |
| `basic_auth` stored as `<key>:` | Those two forms, and the user name alone, which is the whole credential. |
| `basic_auth` stored as `:<key>` | Those two forms, and the password alone, which is the whole credential. |
| `query_param` | The credential as stored and each encoded spelling that [Placement](#placement) lists for the values and the body: percent-encoded, with a space written as `+`, and encoded once more. |
| Signed | The session token, the access key ID, and the secret access key, and their percent-encoded forms, on every status. |
| Any other | The credential as stored. |

For a credsd token route with an expiry, names are checked for the tokens the header values of
that response are replaced for: the token the request carried and each
[earlier token](#credential-sources) Box kept when the request was sent. Names are also checked
for each token Box keeps when the response headers arrive, which adds a token Box read after the
request was sent. Each is checked in the forms the table gives for the route. An earlier token
whose 30 seconds ended before the request was sent is not checked for.

Names are not checked for any other spelling of a credential, such as a percent-encoded, base64url,
or hex form of a `header` credential, a spelling of a `query_param` credential that Placement does
not list, or for a credential the response is not scanned for.

A credential that holds a character a header name can't, such as `:`, `/`, `=`, or a space, matches
a name only in an encoded form from the table. The whole `user:password` text holds `:`, so a name
never matches it, and a base64 value that ends in `=` never matches either.

A response that splits a credential across two header names, or across a name and its value, is
delivered.

A short credential can sit inside an ordinary header name, such as `x-request-id`, and every
response from [its route's host and port](#responses-from-a-routes-host) with such a name is
refused. That includes a short key stored as `<key>:`
or `:<key>`. The gateway does not warn about a short credential at startup. Use a longer one.

## Ranged requests on a credential route

The gateway scans a response on a credential route as one whole body. So on these routes a `GET`
or `HEAD` asks the server for the whole response, and the gateway refuses a response to any
request that is only a range of its bytes. The rows below apply to every method, except that the
gateway removes headers only from a `GET` or `HEAD`. Any other request, such as a `PUT` that
writes a range of a blob with `x-ms-range`, keeps all four headers.

| Request | What the gateway does |
|---|---|
| A route matches it, and it gets a credential or an [optional credential skips it](#a-credential-that-some-requests-skip) | Removes the `Range`, `If-Range`, `Request-Range`, and `x-ms-range` headers from a `GET` or `HEAD` before the request leaves. The server then answers `200` with the whole response. |
| The same request, when the server still answers with a range of bytes | Refuses the response with `response blocked by egress control`. A response is a range of bytes when a `Content-Range` header gives its range in `bytes`, when its `Content-Type` is `multipart/byteranges`, or when its status is `206` and it has no `Content-Range` header. This applies whether or not the request carried one of the four headers. The request has already reached the server. A response that also has [a credential in a header name](#a-credential-in-a-response-header-name) gets that refusal's text instead. |
| The same request, when the response has a `Content-Range` in another unit or with no unit, such as `items 0-24/319` or `0-24/*` | Delivers the response, with status `200` or `206`. The gateway takes such a range to count rows of a listing, not bytes, and scans the body as one. |
| Only an `aws://` route signs it | Keeps all four headers, signs them, and delivers a partial response. Box makes this exception so that S3 ranged reads work. |
| An `aws://` route signs it and another credential of the route goes on it | Removes the four headers from a `GET` or `HEAD` before it signs, and refuses a partial response. |
| A [backend](#backends) entry re-routes it, and the entry has a `secret` or a token `auth` | Removes the four headers from a `GET` or `HEAD` and refuses a partial response. With an `aws://` `auth` beside a `secret`, the gateway signs for the backend after it removes them. |
| A backend entry re-routes it, and the entry has only an `aws://` `auth` | Keeps all four headers, signs them, and delivers a partial response. When another route with an `env://` or declared-scheme credential, or a credsd token, names the same host and port, the gateway instead removes the four headers from a `GET` or `HEAD` before it signs for the backend, and refuses a partial response. |
| No route matches it, and it goes to [a host and port that a route with an `env://` or declared-scheme credential, or a credsd token, names](#responses-from-a-routes-host) | Removes the four headers from a `GET` or `HEAD` and refuses a partial response, as for a request that a route matches. |
| No route matches it, and no such route names its host and port | Changes nothing. |

The first time a `GET` or `HEAD` loses one of these headers, Box prints one warning for the
route's host. It names the headers and never a value:

```text
strands-box: warning[B0602]: api.example.com: a request on this credential route was sent without Range, so the server returns the whole response. A resumed or ranged download on this route fetches the whole body. Reported once for this host.
```

A request that no route matches, to a host and port a route names, prints a different line.
[Responses from a route's host](#responses-from-a-routes-host) lists which requests these are:

```text
strands-box: warning[B0602]: api.example.com: a request to a host and port a credential route names was sent without Range, so the server returns the whole response. A resumed or ranged download from this host and port fetches the whole body. Reported once for this host.
```

Both lines name the host as a route writes it, such as `*.example.com` for a wildcard route, so
the hosts under a wildcard route share its line. When several routes name the host of a request
that no route matches, the line names the exact host if a route writes it, and otherwise the
longest wildcard. Box prints each line once for the host it names. When both lines would name the
same host, it prints only the first.

What this costs on a credential route:

- A resumed download, such as `curl -C -` or `wget -c`, starts again from the first byte: curl
  stops with exit code 33, and wget downloads the whole file again.
- A download tool that fetches one file in parallel ranges gets the whole file for each range.
- A tool that reads part of a remote file with a token, such as fsspec, DuckDB `httpfs`, pyarrow,
  zarr, or a media or PDF reader, gets the whole file for each read. Some of these tools stop with
  an error instead.
- A large download with a token, such as a model file, a container registry layer, or a Git LFS
  object, can't resume. An interrupted download starts again.
- On a route with a header credential beside an `aws://` signer, an S3 ranged read gets the whole
  object.
- An API that pages a listing with a `Range` header, such as `Range: 0-24` with
  `Range-Unit: items`, returns the whole listing, up to the server's own limit. Page with the
  API's query parameters instead, such as `limit` and `offset`.

A download from a host and port that no credential route names keeps its ranges. That includes a storage or CDN host
that an API redirects a download to.

What this does not cover:

- A request that only an `aws://` route signs. The gateway scans each response to it as it
  arrives, one part at a time.
- A server that returns part of a resource chosen by a query or body parameter, by a header
  other than the four above, or by one of the four on a request other than a `GET` or `HEAD`,
  and marks the response in none of the three ways above. That includes a response whose
  `Content-Range` names a unit other than `bytes`, or no unit. The gateway can't tell that
  response from a whole one.

## Several credentials on one route

An API that takes two keys on one request gets one route with a `credential` table. Each entry is
one credential, under an id of your own, and takes the keys of `secret`:

```toml
[egress.datadog]
destinations = ["api.datadoghq.com"]

[egress.datadog.credential.api_key]
ref    = "env://DD_API_KEY"
header = "DD-API-KEY"

[egress.datadog.credential.app_key]
ref      = "env://DD_APP_KEY"
header   = "DD-APPLICATION-KEY"
required = false
```

The agent gets a placeholder in `DD_API_KEY` and another in `DD_APP_KEY`. The gateway replaces each
placeholder with its own key on each request to `api.datadoghq.com`. A call that needs only the API
key, such as submitting metrics, sends no `DD-APPLICATION-KEY` and goes out with `DD-API-KEY` alone,
because `app_key` sets `required = false`. Without it, the gateway refuses that call.

`secret` is the short form of one credential, and an entry uses `secret` or `credential.<id>`,
never both. Every Box release reads `secret`, and the `box` CLI keeps writing it for a route with
one credential. A `box.toml` that holds a `credential` table, a `secret.env` list, or `required` stores its
record at a version that an older Box refuses, and the older Box says so before the agent starts.

The credentials of one route follow five rules, and the load refuses a route that breaks one:

- Each credential names a secret of its own: two credentials can't share a `ref`.
- Each credential attaches at a place of its own: two credentials can't share a header or a query
  parameter.
- At most one credential signs, with `aws://` or a credsd AWS credential. It signs last, over the
  headers the others attach, so no other credential attaches at `Authorization` or an `x-amz-`
  header, which the signature writes.
- Each variable holds the placeholder of one credential.
- A route with a backend takes no `credential` table.

An id holds letters, digits, `_`, and `-`. A refusal of one of these rules, or of a credential's
`env`, `inject`, or `required`, names the credential's key, such as `credential.app_key`.

### One placeholder in several variables

A program that reads its key from a variable of its own gets the same placeholder in a list:

```toml
[egress.github]
destinations = ["api.github.com"]
secret.ref   = "env://GITHUB_TOKEN"
secret.env   = ["GITHUB_TOKEN", "GH_TOKEN"]
```

Box reads `GITHUB_TOKEN` from its own environment, and the workload gets one placeholder in both
`GITHUB_TOKEN` and `GH_TOKEN`. You don't set `GH_TOKEN`.

### A credential that some requests skip

A credential with `required = false` goes only on a request that carries its placeholder:

```toml
[egress.api.credential.user]
ref      = "env://USER_TOKEN"
required = false
```

A request without the placeholder goes on without this credential, and policy still decides it. A
request that carries another value where the placeholder goes is refused, as it is with `required =
true`. For a query parameter, a key with no value counts as a value there, and so does each spelling
of the key that the gateway strips, such as `api%5Fkey` for `api_key`.

## Responses from a route's host

The gateway replaces each copy of a credential that Box reads once when it starts, from `env://` or
a declared scheme, and of each token it keeps for a [credsd token route](#credential-sources),
with `[REDACTED]` in the headers and the body of a response. It does this for
every response from a host and port that a route's `destinations` name, on any path, and not
only for the response to a request that carried the credential. An entry with no port names ports
443 and 80, as it does for a request. Under a wildcard entry such as `*.example.com`, that is
every subdomain, and not `example.com` itself. A response from another port of the host is not
scanned.

So every request to such a host and port is treated the same way, whether or not its path matches
a route. No setting keeps one path of that host and port out of this; a route that names a
narrower host, or another port, keeps the others out.

For each such request:

- The gateway sets `Accept-Encoding: identity` on the request, so that it can read the response. A
  request whose own signature covers `Accept-Encoding` can then fail at the server.
- The gateway refuses a compressed response that has a body, with
  `response blocked by egress control`. A server that sends compressed files whatever the request
  asks for is refused on every path of that host and port.
- The gateway refuses a response whose
  [header name holds the credential](#a-credential-in-a-response-header-name).
- The gateway removes the range headers from a `GET` or `HEAD` and refuses a partial response,
  as [on a credential route](#ranged-requests-on-a-credential-route). A request that only an
  `aws://` route signs keeps its range headers and its partial response. A request that only a
  backend's `aws://` `auth` signs does not.
- A response with a body reaches the workload without the server's `Content-Length`: with
  `Transfer-Encoding: chunked` for an HTTP/1.1 request, and ended by the close of the connection
  for an HTTP/1.0 request.
- A streamed response holds back its last bytes until more bytes or the end of the response
  arrive: one byte fewer than the credential's length, for each credential the host and port are
  scanned for, and for each of its forms under `basic_auth`. For a `query_param` credential, it is the
  amount [Placement](#placement) gives, once for all its spellings. A stream that sends one short
  event and then waits, such as a server-sent event or a long poll, delivers the end of that event
  late.

The gateway does not scan for:

- A copy in a response from another port of the host.
- The same server under another name or address, such as `127.0.0.1` for `host.box.internal`,
  another DNS name, an IP address, or a [backend](#backends) reached by its own name.
- The credentials of a signed request, in a response on another path of the host. The gateway
  replaces these only in the response to the request that carried them.
- A copy that the server re-encoded, such as in base64, apart from the `basic_auth` forms and the
  `query_param` spellings under [Placement](#placement).
- A copy in a [WebSocket](../design/egress.md#websocket) message after the `101`.
- A copy that arrives in parts, in the partial responses to requests that only an `aws://` route
  signs. Those requests [keep their range headers](#ranged-requests-on-a-credential-route), and
  the gateway scans each part on its own.
- Part of a credential in a body, when two credentials of one host and port overlap: one ends with the text
  that the other starts with, or one contains the other. A header value has no such gap.

## Destinations

Each entry in `destinations` is a host, with an optional port and path.

| Entry | Matches |
|---|---|
| `api.github.com` | That host, on port 443 or 80 |
| `api.github.com:8443` | That host, on port 8443 |
| `*.example.com` | Every subdomain of `example.com`, on port 443 or 80. `example.com` itself needs its own entry. |
| `api.example.com/v1` | Paths under `/v1` on that host, by whole segment |
| `api.example.com/*/upload` | Paths on that host that end in `/upload` |

A host is matched in lowercase. Write it as the gateway sees it on a connection: ASCII letters,
digits, `.`, `-`, and `_`, with no empty label. Write an internationalized name in its punycode
form, such as `xn--bcher-kva.example` for `bücher.example`. The loader refuses another spelling,
such as `.api.example.com`, `api..example.com`, or `bücher.example`, because no connection could
match it. It also refuses a name that ends in a number, such as `10.5` or `0x7f.1`, because a
resolver reads it as an IPv4 address: write an IP address as four decimal numbers, such as
`10.0.0.5`. A label holds at most 63 bytes, and a name at most 253. The loader removes a trailing dot from a host, so `api.example.com.` loads as
`api.example.com`, as the gateway compares it. A path is matched case-sensitively, against the path in the
gateway's canonical form. Two routes, or two entries in one route, can't match the same
destination, and an http MCP server's host can't appear in a route.

A wildcard on a route that signs AWS requests, `aws://` or a `credsd://` credential that signs,
signs for every AWS host under it. Each of those hosts receives the signing headers, session token
included. Anyone can create an API Gateway host, such as
`abc123.execute-api.us-west-2.amazonaws.com`, and send what it receives to a server outside AWS.
Anyone can also run an EC2 instance named `ec2-<ip>.compute-1.amazonaws.com`. So the gateway signs
for either kind of host only when the route names it, and refuses the request otherwise. A route
can't hold a wildcard and a host under it, since both would match one destination. To sign for such
a host, replace the wildcard with the exact hosts to sign for, including that one. Name each host a signed route signs for, such as
`bedrock-runtime.us-west-2.amazonaws.com`. A wildcard signed route prints a warning when the box
starts:

```
strands-box: warning[B0602]: *.amazonaws.com signs AWS requests for every host under it. Box refuses to sign for an API Gateway or EC2 host it does not name, but each other AWS host under it receives the signing headers, session token included. Name each host to sign for, and let policy name the hosts the workload may reach.
```

A route decides which requests carry a credential, not which hosts the workload reaches. Policy
decides that. A policy that permits every host under `amazonaws.com` lets the workload send data to
a host someone else created, with or without a credential.

A path prefix matches by whole segment: `api.example.com/v1` covers `/v1/chat` and not `/v10/chat`.
It matches a character such as `@` or `:` in the request as itself or as its percent-escape:
`api.example.com/@team` covers `/%40team/chat`. The server receives the spelling that the workload
sent.
When a route names a path, Box refuses a request to that host and port whose path servers split in
more than one way, such as `/v1//chat` or `/v1%2Fchat`. A route that names only the host covers those
paths. [Forbid one URL path on a host](policy.md#forbid-one-url-path-on-a-host) lists the forms.

## Backends

A backend re-routes an entry's requests to a destination you control. The agent sends a request to
the destination, and the box sends it to the backend instead. Policy still decides the original
destination, not the backend: the re-route is the box's action, not the agent's.

```toml
[egress.github]
destinations = ["api.github.com"]

[[egress.github.backends]]
url      = "https://gateway-1.example.com/github"
auth.ref = "env://BOX_GW_TOKEN"
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `backends.url` | string | required | The backend to dial, as `scheme://host[:port][/prefix]`. `https` or `http`. An explicit port must be 1 to 65535. A path prefix is allowed; a query or fragment is not. A prefix adds a request-path restriction; see the note below. |
| `backends.auth.ref` | string | none | The backend's own credential: `env://NAME` or a reference in a declared scheme for a static token (takes `backends.auth.header`, `backends.auth.placement`, `backends.auth.prefix`, `backends.auth.param`, but no `env`, `inject`, or `phantom_prefix`), or `aws://PROFILE` to SigV4-sign the request over the backend host (requires `backends.auth.aws.service` and `backends.auth.aws.region`). |
| `backends.auth.aws.service` / `backends.auth.aws.region` | string | none | The SigV4 service (e.g. `bedrock-agentcore`) and region (e.g. `us-east-1`) to sign under. Each must be non-empty and only lowercase letters, digits, or `-`, because the signer uses the value verbatim. Required for an `aws://` auth, refused otherwise. |

The box dials the backend's host and port, presents the backend host for TLS and in the `Host`
header, and validates the backend's certificate against the backend host. If the `url` has a path
prefix, the box puts it in front of the agent's request path, so a request to `api.github.com/zen`
with a backend `url` of `https://gateway-1.example.com/github` leaves as
`gateway-1.example.com/github/zen`. The original destination and the agent's own path stay in policy
and in the audit record. The box checks the backend's address against policy before it connects, so
a `forbid` on a metadata or private address refuses a backend that resolves there.

A `secret` on the entry may sit beside a backend, but only as `env://`, and it is phantom-only: the
box provisions a placeholder in the named variable (so the agent's credential-shaped code works) and
strips it from the request, and never sends the real value. The backend handles the destination's
auth downstream. Because the box never reads the real value, the named variable may be unset, and
`secret.inject` is refused (there is nothing to inject). A signed destination `secret` (`aws://` or
`credsd://`) is refused beside a backend, because it mints no placeholder to strip. A destination
`secret` in a declared scheme is refused too, because the box never reads that secret.

When the backend `url` has a path prefix, the box refuses a request whose path a backend could fold
out of that prefix. It refuses a `;`, a segment that starts with two dots once each escaped space
(`%20`), plus sign (`+`), and escaped plus sign (`%2B`) is removed, such as `...`, `..%20`, `+..`,
`..+`, or `..b`, and a percent-escape of a slash (`%2F`), a backslash
(`%5C`), a percent sign (`%25`), a `;`, `?`, or `#` (`%3B`, `%3F`, `%23`), a control character, or a
byte at or above `%80`. Each one can change which path the backend sees after the prefix is joined, so the
box fails the request with `403` rather than risk a traversal. Other escapes, such as `%3A`, pass.
This rejects some legitimate requests, for example a GitLab path such as
`/api/v4/projects/1/repository/files/src%2FREADME.md`. If a destination needs these spellings,
give the backend a **dedicated host with no path prefix** (`url = "https://gw.example.com"`), which
carries no join and so no restriction.

A backend's `auth` rides an `https` backend. An `env://` token is attached as-is; an `aws://` profile
is SigV4-signed over the **backend** host. The box signs the request after it rewrites the `Host` to
the backend, so the signature covers the bytes the backend receives. The service and region are
**stated explicitly** in `backends.auth.aws` (e.g. `service = "bedrock-agentcore"`,
`region = "us-east-1"`); the box does not guess them from the host, because a gateway or custom-domain
host carries no standard AWS scope. A `credsd://` auth is refused.

```toml
[[egress.github.backends]]
url              = "https://my-gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com/github"
auth.ref         = "aws://default"
auth.aws.service = "bedrock-agentcore"
auth.aws.region  = "us-east-1"
```

An entry may keep its own `secret` beside a backend, and it must be `env://`. It is phantom-only: the
box provisions the placeholder to the workload (so the agent's credential-shaped code works) and
strips it from the request, and never injects the real destination credential. The backend handles
the destination's auth. Because the box never reads the real value, the named variable need not be
set; name it for the placeholder the workload expects. If the destination `secret` and the backend
`auth` name the same header, the backend token wins.

A backend entry names exactly one destination with an exact host: no path, no wildcard, and not
several destinations. The box presents the backend host on the wire, so distinct origins sent to one
backend would reach it as the same bytes with the agent's host lost. Write one entry per host.

A host that re-routes to a backend may be named by no other entry, on any port. The box matches a
re-route by host alone, so any other entry that covers the host would load and then be refused on
every request. That includes a direct entry on another port, a second backend, or a `*`/`*.suffix`
wildcard that spans it. The loader refuses the pair instead.

The box dials a backend host directly. So a backend `url` host may not be a host that another entry
re-routes to its own backend, or a remote MCP server's host. The loader refuses either pair, because
the dial would skip that entry's re-route or the server's `mcp:call` decisions. The backend `url`
host follows the same spelling rule as a destination host.

This version re-routes to one backend. More than one backend and routing rules are not yet
available.

A remote MCP server re-routes the same way: attach `[[mcp.<name>.backends]]` to a
`type = "http"` server. See [Backends in the MCP guide](./mcp.md#backends).

## Credential sources

| `secret.ref` | Read from | When |
|---|---|---|
| `env://NAME` | The variable `NAME` in the environment of `box run` | Once, when the box starts. The agent, each tool, each stdio MCP server, and the Shell get a placeholder in `NAME`. Every destination that names `NAME`, in one route or in several, accepts the same placeholder. |
| `aws://PROFILE` | The named profile `PROFILE`, resolved through the AWS SDK | On each request. The gateway signs the request with SigV4. |
| `aws://` (no profile) | The AWS SDK default credential provider chain on the host | On each request. The gateway signs the request with SigV4, under the host's ambient identity. |
| `credsd://NAME`, with `secret.type = "aws"` or no `secret.type` | The credential `NAME` in the [AWS Credential Daemon](https://github.com/aws/credential-daemon) (credsd), over its socket: `CREDSD_SOCKET`, or the [platform default](#the-credsd-socket) | On each request. The gateway signs the request with SigV4, using the credential's AWS session credentials, and never falls back to the host's ambient identity. Before the workload starts, `box run` checks that the daemon answers and lists `NAME`, and stops the box if it doesn't. Needs credsd 0.2.0 or later. With no `secret.type`, the box warns when it starts. |
| `credsd://NAME`, with `secret.type = "token"` | The access token that the credsd daemon serves as `NAME`, such as a token stored with `creds bootstrap --credential github static-secret` | At startup. If the token has an expiry, the first request near expiry starts a new read, and requests keep the old token until the new one arrives. If that read fails, Box keeps attaching the old token until it expires, and then refuses requests until a read succeeds. A token without an expiry stays in use for the run. With `secret.env`, the workload gets a placeholder in that variable. Without it, the workload holds none, and the route needs `secret.inject = "always"`. |
| `<scheme>://NAME[#FIELD]`, for a scheme that a [`[secret-source.<scheme>]`](config.md#secret-sourcescheme) table declares | The host program that the table names | Once, when the box starts: Box runs the program and reads the secret from its stdout. The agent, each tool, each stdio MCP server, and the Shell get a placeholder in the variable that `secret.env` names. You don't set that variable. See [how a run reads the secrets](config.md#how-a-run-reads-the-secrets). |

Box checks expiry when it attaches a token. It keeps the workload's placeholder and asks
the daemon for a token during the last fifth of the remaining lifetime measured at acquisition,
up to 60 seconds before expiry. Before the token expires, the read runs in the background, and no
request waits for it. After the token expires, a request waits for the read, and concurrent
requests share it. A request that has waited 20 seconds is refused. If credsd stops accepting
connections, the read gives up within 5 seconds and each waiting request is refused. After a failed read, Box waits 1 second before it reads again, and doubles the
wait after each further failure, up to 10 seconds. During the wait, a request that has no valid
token is refused without asking the daemon. Box counts time on both the system clock and a clock
that a clock change can't move, and treats a token as expired when either clock says so. Once a
route has an expiry, each replacement must include a valid future expiry.

The gateway replaces the token with `[REDACTED]` in a response from
[the route's host and port, on any path](#responses-from-a-routes-host). It
also replaces each earlier token of the route, until 30 seconds past the expiry the daemon gave for
that token on both clocks. This includes a response to a request that carried no placeholder on a
route with `secret.required = false`. It also includes a response that was still arriving when Box
read a new token, even if Box had no token to look for when that response began: the gateway looks
for the new token in the bytes it still keeps back and in every later one.

The gateway keeps back the end of a streamed response until more bytes arrive or the response ends.
It keeps back the length of the longest token it looks for, less one byte, or up to five times that
length with `query_param`. The number of tokens doesn't change that. With `basic_auth`, the gateway
looks for the pair, its base64 text, and the password one after another, and keeps back the length
of each of them, less one byte, for every token. A long event stream is delayed by that much.

Box keeps every earlier token for its 30 seconds, with no upper limit on their number, and warns
once with `B0602` when it keeps more than four for one credential. That happens when the daemon
gives tokens that live under about 10 seconds, so have it give tokens that live longer. Each kept
token adds one search to every response from the route's host and port. If the daemon gives again a token that Box
replaced and still keeps, that token is replaced until 30 seconds past the later of its two
expiries. Box keeps earlier tokens in memory only: a new `box run` looks for the token it reads at
startup and the ones it reads after that, and not for a token an earlier run held.

A response looks for the token its request carried until the response ends, also after that
token's 30 seconds. A response that is open when another token passes its 30 seconds stops looking
for that token when Box next reads one.

The gateway does not look for an earlier token after its 30 seconds. A server whose clock is more
than 30 seconds behind the daemon's, or one that accepts a token past the expiry the daemon gave,
can return that token unreplaced.

This route sends a GitHub token from credsd to `github.com` for Git over HTTPS.

```toml
[egress.github]
destinations = ["github.com"]
secret.ref = "credsd://github"
secret.type = "token"
secret.placement = "basic_auth"
secret.inject = "always"
```

With `basic_auth`, the credential is `user:password`, so the credsd secret holds
`x-access-token:<token>`. A credsd token route with no `secret.env` gives the workload no
placeholder to present, so it needs `secret.inject = "always"`.

Before the workload starts, the box checks that credsd serves each named credential, with the kind
that its routes name. The name is the credential's name in `creds list`.

An `aws://` route, or a `credsd://` route that signs, takes no placement, `header`, `prefix`, `param`, `inject`, or
`phantom_prefix`. The gateway signs each request to the destinations. The service and region come
from the host, which ends in `.amazonaws.com` or `.api.aws`: `<service>.<region>.amazonaws.com`, a
global `<service>.amazonaws.com` (signed for `us-east-1`), or an API Gateway
`<id>.execute-api.<region>.amazonaws.com` that the route names exactly, as
[Destinations](#destinations) explains. Any other shape, such as a PrivateLink (`vpce`) host or an
AgentCore gateway host, can't be signed, and the gateway refuses the request.

The gateway replaces the credentials it signed a request with, wherever they appear in the response,
with `[REDACTED]`. That covers the session token, the access key ID, and the secret access key, in
the headers and the body. In an error response, status 400 or above, it also replaces their
percent-encoded forms and the space-separated hex bytes that S3 writes in a
`SignatureDoesNotMatch` error. A streamed response from a signed route waits for a tail as long as
those credentials, about 1 KB for a session credential, before each chunk reaches the workload. This
applies to a [backend](#backends) signed with `aws://` too.

Both forms resolve through the AWS SDK, so they share one capability. A bare `aws://` resolves the
default credential provider chain, in order: the `AWS_*` environment variables, the profile files
(including `credential_process`), web identity, the ECS or EKS container endpoint, then EC2 instance
metadata: the host's **ambient** identity. `aws://PROFILE` resolves **only** the named profile: its
static keys, `credential_process`, assume-role, or web identity. It never reads the ambient `AWS_*`
keys, the container endpoint or instance metadata, unless the profile, or a source profile of its
role, names the environment, the container endpoint or instance metadata as its
`credential_source`. Like the AWS CLI's `--profile`, a missing profile is refused rather than
signing as the ambient identity. Naming a profile pins *which* identity signs; it does not avoid
`credential_process` (see the writable-`~/.aws` note below).

This build does **not** resolve **AWS SSO** or `aws login` profiles (the SDK's `sso` provider is
compiled out to keep the dependency surface small). Such a profile, named or default, is refused,
and the refusal names the missing provider. If your identity is SSO, log in with a tool that writes
static or session keys to `~/.aws/credentials`.

Because a bare `aws://` signs with whatever identity the host carries, the box prints a warning in
the startup disclosure, once for each destination that signs this way:

```
strands-box: warning[B0602]: aws:// for bedrock-runtime.us-west-2.amazonaws.com signs with this machine's AWS identity
```

The line names the destination as the route writes it, so a box with two such destinations prints
two lines.

Each request it signs that way still gets its own audit record. To pin which identity signs, name a
profile with `aws://PROFILE`, and grant the workload no write access to `~/.aws`.

Naming a profile with `aws://PROFILE` pins *which* identity signs and does not warn. The shipped box
has no setting that refuses a bare `aws://` outright. It always signs with a warning. So a
deployment that must pin the identity writes `aws://PROFILE` rather than a bare `aws://`.

### Hold an `aws://` route to one AWS source

Box has the two `aws://` forms above and no other. No reference names one source of the default
chain alone, such as the instance role without the environment keys. A bare `aws://` signs with the
first source in the chain that answers, and the warning doesn't say which source that was. So a
change outside `box.toml` can change who signs: an `AWS_ACCESS_KEY_ID` in the shell of `box run`, a
new `[default]` profile, or a move to a machine that has a role.

To hold a route to one source, write a profile that states only that source, and name it with
`aws://PROFILE`:

| To sign only with | The profile holds |
|---|---|
| Static keys | `aws_access_key_id` and `aws_secret_access_key` |
| A helper program | `credential_process` |
| The EC2 instance role | `credential_source = Ec2InstanceMetadata` |
| The ECS task role or EKS Pod Identity (the container endpoint) | `credential_source = EcsContainer` |
| A web identity token, such as EKS IAM Roles for Service Accounts | `role_arn` and `web_identity_token_file` |
| The `AWS_*` keys in the shell of `box run` | `credential_source = Environment` |

```ini
# ~/.aws/config
[profile instance-only]
credential_source = Ec2InstanceMetadata
```

```toml
[egress.model]
destinations = ["bedrock-runtime.us-west-2.amazonaws.com"]
secret.ref   = "aws://instance-only"
```

When that source gives no credentials, the request fails. For a
[telemetry target](telemetry.md), `box run` stops, because Box checks that credential before the
workload starts. Box doesn't try another source for a named profile.

Box accepts a profile that holds `credential_source` alone. The AWS CLI reads `credential_source`
only beside a `role_arn`. For a profile that holds it alone, the CLI goes on to its own sources, so
`aws sts get-caller-identity --profile PROFILE` can fail, or can name another identity, such as the
instance role on EC2 for a profile that says `Environment`. It doesn't show which identity Box
signs with. Box doesn't print that identity either. Where AWS CloudTrail records the call, its
entry names the identity that signed.

The profile is a file on your machine, so this holds only while the workload can't change the AWS
configuration files. The note below states that limit.

The shell of `box run` also decides what a held route reads. Among its variables:

- `HOME`, `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` decide where the configuration files
  are.
- `AWS_EC2_METADATA_SERVICE_ENDPOINT`, `AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE` and
  `AWS_EC2_METADATA_DISABLED` move or turn off the instance source.
- The `AWS_CONTAINER_CREDENTIALS_*` and `AWS_CONTAINER_AUTHORIZATION_TOKEN*` variables move the
  container source and set what Box sends to it.
- `AWS_REGION` decides where a profile with a role or a web identity token asks for its
  credentials.

Box reads these variables from its own environment, and the workload can't set them there.

Box runs a `credential_process` helper itself, through `/bin/sh`, outside the sandbox:

- The helper starts in `/`, and it gets no standard input. Write a full path or a path that starts
  with `~/` in the profile, for the helper and for each file that its arguments name. A path such as
  `./bin/helper` or `--config=../helper.toml` stops `box run`.
- The helper, and each program that it starts by name, comes from the folders in the `PATH` of
  `box run`, or from `/usr/bin` and `/bin` when none is left. Box decides when it starts which folders the
  helper gets. It leaves out each folder, also one of these two, that:
  - is not a full path,
  - doesn't exist, or
  - a process of the box can write: a write grant of any table lies in the folder, holds it, or holds a
    link on the way to it. `deny_write` and `deny` don't change that.
- So when the project's `.venv` is active and the agent can write the project, the box starts, and the
  helper comes from the next folder that has it. When only a folder that a process can write has it,
  `box run` stops, and the message names that folder.
- The Shell and Monty can't change a folder that the helper gets, or make one that doesn't exist,
  whatever policy permits. They can change a folder that a write grant reaches, when policy permits it,
  because no helper of this configuration looks there. After you make a missing folder yourself, start
  the box again.
- No process of the box can write a file that the `credential_process` line names: the helper, and a
  script, a settings file, or another file in its arguments. The same holds for `/bin/sh`, for each path in the
  `#!` line of such a file, for each link on the way, and for each other hard link of the file. When a
  write grant reaches one, `box run` stops before the helper runs, also when `deny_write` or `deny`
  keeps the file. Move the file, or narrow the grant. The Shell and Monty can't change such a file
  either, whatever policy permits.
- Box follows `source_profile` from the profile that `aws://` names to the helper that runs.
- The line can only be a program with its arguments, such as `"/Users/me/my tools/helper" --user dev`.
  `box run` stops when the line holds shell syntax, also inside quotes: `|`, `;`, `&`, `<`, `>`, `$`, a
  backquote, `(`, `*`, `?`, `[`, `{` or `!`. It also stops when the line sets a variable before the
  program, or names a path that starts with `~user`. Put such a line in a script, and write the full path
  of the script in the profile.
- A write grant that can change a path of the line stops the box. When the path is a folder, a grant on
  it or in it does the same, unless your whole home is in that folder. Box doesn't look for other hard
  links of the files in such a folder.
- Box doesn't check a file that only the helper itself knows, such as
  a module that it loads, a program that it starts through a link, or a path with a variable in its `#!`
  line, except for `${HOME}`, or a relative path after `env -C`. A startup file of a shell, such as
  for `bash -l` or `zsh`, can set another `PATH`, and Box doesn't see that. It also doesn't know what another box can write. Keep those where no box can write.
- Box reads which helper a profile names when the box starts, and runs no other helper until the box
  starts again. After you add a helper to the profile or change its `credential_process` line, start the
  box again. Until then, a request keeps the last credentials until they expire, or fails. Credentials
  with no expiry are not kept.
- The helper gets your other environment variables. One of them can still name code in the project,
  such as `PYTHONPATH`, and a helper that reads it loads that code.
- The helper has 5 seconds. After that the request fails, and at the start `box run` stops, but the
  helper runs on. So when a sign-in takes longer, finish it and try again.
- When the helper fails, the error on stderr holds the last words that the helper wrote to its own
  stderr, as they are. The shell can also print a part of the `credential_process` line there. So keep
  secrets out of both.

> **Writable `~/.aws` is a remote-code-execution path.** Both `aws://` forms read the profile files,
> which include the `credential_process` setting: a program that Box **executes** to obtain
> credentials. That program runs as a child of the box's trusted process, **outside** the sandbox. So if a
> filesystem list grants the workload (the agent, a tool, the interpreter, or the Shell) write
> access to `~/.aws` or any parent of it, the workload can write
> `credential_process = /path/to/its-own-program` and have the next start of a box run it outside
> containment. This covers a named profile as much as the bare form, since both resolve
> `credential_process`. **Grant write access to `~/.aws` only when every process that
> can write there is trusted**.

The gateway adds a credential only over HTTPS. A plain `http://` request to a destination a route
names is refused. The one exception is a service on your own machine, at `host.box.internal`; see
[a service on your machine](#a-service-on-your-machine).

### The credsd socket

A `credsd://` route connects to the socket that `CREDSD_SOCKET` names in the environment of
`box run`. It must be an absolute path. Without it, the box uses the platform default:

| Platform | Socket |
| --- | --- |
| macOS | `~/Library/Application Support/credsd/credsd.sock` when a socket exists there, which a user-scoped credsd install sets up. Otherwise `/var/run/credsd/credsd.sock`. |
| Linux | `$XDG_DATA_HOME/credsd/credsd.sock` when a socket exists there, which `credsd serve` sets up when you run it as your own user. Without `XDG_DATA_HOME`, or when it is empty or relative, that path is `~/.local/share/credsd/credsd.sock`. Otherwise `/run/credsd/credsd.sock`. |

Keep the folder that holds the per-user socket out of every `write` list, because a workload that
can write there can leave its own socket, and a later run would ask that socket for its credentials.
On Linux, `XDG_DATA_HOME` moves that folder, so don't set it to a path inside the project or another
folder the box can write.

## A service on your machine

Inside a box, `localhost` is the box itself. To reach a service on your machine's loopback, such as
a local LLM gateway on `127.0.0.1:4259`, point the agent at `http://host.box.internal:4259`. The
gateway sends the request to `127.0.0.1:4259`. No starter policy permits the name;
[reach a service on your machine](policy.md#reach-a-service-on-your-machine) shows the rules.

A route can add the service's key, also over plain `http://`:

```toml
[egress.local_llm]
destinations = ["host.box.internal:4259"]
secret.ref   = "env://LOCAL_LLM_KEY"
```

A secret rides a plain request only when every route that matches names `host.box.internal`
exactly, with a port, and no backend re-routes it. Plain HTTP doesn't check who answers, so the
secret goes to whatever process holds that port: start the service before the agent. The route
can't use an `[[agent.ingress]]` port, because that port leads back to the agent.

- Use `http://`. An `https://` request fails the gateway's certificate check, because a local
  service seldom has a trusted certificate for `host.box.internal`.
- The name is IPv4 `127.0.0.1` only, so a service on `::1` alone is out of reach.
- When Box runs in a container, the name reaches the container's loopback.

## Networks that re-sign TLS

Some company networks re-sign HTTPS traffic with their own root certificate. The gateway checks
each server's certificate against its built-in public roots and the roots your machine trusts, so a
root that your machine already trusts works in the box with no setting.

- On macOS, the gateway reads the trusted roots in the keychain, including one your administrator
  installed.
- On Linux, it reads the system bundle, such as `/etc/pki/tls/certs/ca-bundle.crt` or
  `/etc/ssl/certs/ca-certificates.crt`.
- When `box run` has `SSL_CERT_FILE` or `SSL_CERT_DIR` set, the gateway reads only the file and
  directories they name, on both platforms. On macOS that replaces the keychain.

The gateway reads the roots once, when the box starts, and stderr says how many it added:

```text
strands-box: note[B0204]: the egress gateway also trusts 136 root certificates from this host's trust store for upstream servers (0 ignored)
```

A trusted root can vouch for any server, and the network that re-signs the traffic reads every
request in plain text, including each credential the gateway adds. Policy still decides every
destination.

The box doesn't start when a `write` or `write_file` entry, in any table, reaches a file or
directory that `SSL_CERT_FILE` or `SSL_CERT_DIR` names. A root written there would be trusted by the
next run. Read access is fine. A common case is `SSL_CERT_FILE` set to Python's `certifi` bundle
inside a project's `.venv`, with the project writable: unset the variable for `box run`, or add a
`deny` entry for the bundle. The Shell and Python also refuse to change these paths, whatever your
policy permits.

## Upgrade plain HTTP to HTTPS

Some tools check certificates with the macOS platform verifier, which can't trust the box's CA.
rustup is one: `rustup toolchain install` in a box on macOS fails with `OSStatus -26276`. Such a
tool can send plain `http://` to the gateway instead, and the gateway makes the `https://` call
itself. List each host in the top-level `[gateway]` table:

```toml
[gateway]
upgrade_http = ["static.rust-lang.org"]
```

Then point the tool at the `http://` address, for rustup with
`[agent] env.RUSTUP_DIST_SERVER = "http://static.rust-lang.org"`.

A plain `http://` request to port 80 of a listed host is upgraded. The gateway decides it as
`https://` on port 443, exactly as it decides a `CONNECT` to that host: `net:connect` and
`http:request` see port 443, and the decision records name port 443. Permit it with the rules you
would write for HTTPS to that host. The gateway then connects with TLS and checks the server's
certificate against its usual roots, with the host as the server name. `Host` is the bare host.
Every other plain `http://` request is unchanged: an unlisted host, and any port other than 80 on a
listed host, go out as plain HTTP on their own port.

The hop from the tool to the gateway stays plain HTTP. It stays on the machine, but anything in the
box that can read that traffic can read the request. For the same reason the request's
`intercepted` attribute is `false`, and a credential is still never added to it: a request to an
upgraded host that a route's `destinations` match is refused with
`credential not permitted on a plaintext request`. Use `upgrade_http` only for hosts that need no
credential, such as a public download server. rustup still checks each package against the SHA-256
hash in its channel manifest.

The list applies to every process in the box. An entry is a host name alone: the box refuses a
scheme, a port, a path, a `*` wildcard, or an IP address when the configuration loads, with
``invalid Box configuration: `[gateway] upgrade_http` entry "<entry>" is not a host name: <reason>``.
The match ignores case and a trailing dot, and names one host: listing `static.rust-lang.org` does
not upgrade `rust-lang.org`.

A tool that takes its server address from a reply can't be pointed at `http://`. hf-xet, which
`huggingface_hub` uses to download model files, is one. In 1.3.0 and later it checks certificates
against the macOS keychain and ignores `SSL_CERT_FILE`, so each storage request from a box on macOS
fails with `OSStatus -26276` and is retried with backoff, and the download looks hung. Set
`[agent] env.HF_HUB_DISABLE_XET = "1"`, and `huggingface_hub` downloads the same files over HTTPS
through the gateway. The download then comes from `huggingface.co`, which redirects each Xet-backed
file to a CDN host under `hf.co` that changes by region, so the [policy](./policy.md) must permit
`huggingface.co` and `*.hf.co`. hf-xet 1.1.5 reads `SSL_CERT_FILE` and works in a box.

## Clients that ignore the proxy credentials

The gateway serves only a request that presents the run's token, and answers any other with
[an HTTP 407](#errors-and-exit-codes). The common clients send the token from the proxy variables.
Chromium and the JDK's own HTTP clients don't.

Chromium reads the proxy variables on Linux and ignores the user and the password in them. So it
gets the 407 for each request and can't load a page, and the decision log shows nothing for it. A
browser that Playwright drives reports `ERR_INVALID_AUTH_CREDENTIALS`. On macOS, Chromium reads no
proxy variable (measured with the headless shell of Chrome for Testing 151). It reaches no site from
a box, and the remedy is the same. Chromium's own `--proxy-server` option does not take a user and a
password either. Give the proxy URL to a program that answers the 407 for the browser. The
Playwright MCP server (measured with version 0.0.86) does that when its
`PLAYWRIGHT_MCP_PROXY_SERVER` variable holds the URL. The URL is new on each run, so the server's
`env` table can't hold it. Make the server's `command` a script of your own. The script copies the
URL from the server's own `HTTPS_PROXY`, and then starts the server with its arguments:

```sh
#!/bin/bash
export PLAYWRIGHT_MCP_PROXY_SERVER="$HTTPS_PROXY"
exec npx -y @playwright/mcp --headless --ignore-https-errors
```

```toml
[mcp.playwright]
type = "stdio"
command = ["/opt/mcp/bin/playwright-mcp.sh"]
```

With or without the token, Chromium doesn't trust the certificate that Box makes for each run. So
without `--ignore-https-errors`, a page fails with `ERR_CERT_AUTHORITY_INVALID`. On Linux, the
server's [filesystem lists](mcp.md#filesystem) must also cover the script's interpreter, for
example in `read_file`. Box refuses the server's start and names the file to add when no list
covers it: see [script commands on Linux](config.md#script-commands-on-linux). On macOS, Box grants
the interpreter itself. On both platforms, the lists must cover the programs that the script
starts. In the harness's MCP settings, the server's command is then `playwright-mcp.sh`, with no
arguments. [Connect the harness](mcp-policy.md#step-2-connect-the-harness) shows where. The server
also takes the URL as its `--proxy-server` argument. The token is then in the arguments of the
server's process, and another local user can read the arguments of a process.

The JDK's own HTTP clients, `HttpURLConnection` and `java.net.http.HttpClient`, do not read the
proxy variables. When you point a Java program at the port with the JDK's proxy properties, the
program must present the credentials through an `Authenticator`. The JVM also needs
`-Djdk.http.auth.tunneling.disabledSchemes=`, because the JDK does not answer a Basic challenge for
a tunnel by default (measured with JDK 8 to 25). A Java library that reads the proxy variables
itself was not measured.

<a id="ask-an-enrichment-helper-about-each-host"></a>
## Ask an enrichment helper about each host

To refuse a host by what a classifier says about it, declare a host program that asks the
classifier as an [`[enrichment.<name>]`](config.md#enrichmentname) helper, and write rules on its
answer. Before the gateway looks up the host's address, Box asks the helper about the host's DNS
name, when the answer can change the decision. The answer reaches that host's `net:connect` as
`context.input.enrichment.<name>`, with `answered` and a Bool for each label the table names, and
policy decides. [Rules on an enrichment answer](policy.md#rules-on-an-enrichment-answer) shows the rules.
Install the helper, and everything it runs on, in the folder that `[enrichment] root` names, which
no workload reaches; [`[enrichment.<name>]`](config.md#enrichmentname) states the rules.

What Box asks, and when:

- **Box asks about the name in lowercase, with one trailing dot removed.** `Evil.Example.` and
  `evil.example` are one name.
- **Box asks only a helper that a rule reads**, in a condition or in a `when temporal` clause. Box
  starts no helper for a table that no rule reads, and its entry reads `answered: false`. The startup
  line for each table says which it is.
- **Box asks only when the answer can change the decision.** It first decides the connection on
  the rules that read no entry and have no `when temporal` clause. A `forbid` with no such clause
  that reads an entry takes part through each `||` branch of its `when` that reads none, so
  `when { context.input.host like "*.exfil.example" || context.input.enrichment.threat.malware }`
  refuses `secret.exfil.example` with no question. When one of these forbids the connection, or
  none of them permits it and no other rule permits `net:connect`, the policy refuses the host
  whatever a helper answers. Box then asks no helper, and every entry reads `answered: false`, so a
  name the policy refuses anyway never leaves the box. A `forbid` with a `when temporal` clause
  takes no part, so Box asks about a name that only such a rule refuses. When Box cannot make this
  check, a `B0217` line says so, and Box asks about every name. Box also asks nothing when no rule
  with a `when temporal` clause reads an entry and the rules decide the connection alike for every
  answer the entries can give: every combination of its labels, answered or not, up to [a
  bound](../design/egress.md#enrichment-before-the-host-decision).
- **A rule that reads an answer from history makes Box ask about every name.** When a `when
  temporal` clause reads an entry, an answer that Box skipped could change a later decision, so Box
  skips no question while that rule is installed. [A reload cannot add or remove such a
  rule](policy.md#rules-on-an-enrichment-answer).
- **Box asks only on the decision before DNS.** The gateway decides `net:connect` on the host, then
  again on each address it resolved. The decisions on the addresses read the answer that the first
  decision got and ask nothing.
- **The first connection to a name waits for the answer**, for at most the table's `timeout`. When
  the helper doesn't answer in time, answers an error, or is not running, the entry reads
  `answered: false` with no labels. Box enforces the `timeout` itself, so a helper that hangs holds
  no connection longer. A helper that is down or starting again is not waited for, and while 64
  questions to one helper are still waiting, Box asks it nothing more and the entry reads
  `answered: false`. Box asks the tables a rule reads one after another, so with two such tables a
  first connection waits for at most the sum of their `timeout` values.
- **Box keeps an answer, never its absence.** It keeps an answer for the time the helper states, and
  at most `max-age`, so a later connection to the name in that time asks nothing. It keeps no
  missing answer, so the next connection to that name asks again.
- **Two connections at the same moment to a name that Box holds no answer for can each ask the
  helper.**
- **Only a label in `labels`, at `min-confidence` or above, reaches policy.** Box drops the rest.

Each `net:connect` decision record states what each table answered and how Box got the answer,
including `skipped` for a decision for which Box asked no helper, as above. Where the rules
that read no entry decide it on their own, a skipped decision names only those rules. So a host
that no rule permits names no rule, even when a `forbid` that reads `answered` also matches. A
skipped refusal's reason says that Box did not ask the table, because no answer could change the
decision. [A
decision](telemetry.md#a-decision) lists the keys.

<a id="a-connection-to-an-ip-address"></a>
### A connection to an IP address

Box asks no helper about an IP address, because an address is not a DNS name. A connection to
`203.0.113.7` or `[2001:db8::1]` reads `answered: false` on every entry, so a rule that refuses an
unanswered host also refuses every direct connection to an address. To let one address through,
put its exemption inside that `forbid`. A separate `permit` doesn't help, because a `forbid` beats
every `permit`:

```text
@id("require_answer")
forbid (principal, action == Box::Action::"net:connect", resource)
unless { context.input.enrichment.threat.answered || context.input.host == "203.0.113.7" };
```

## Ask an enrichment helper about each request body

To refuse a request by what a classifier says about its body, such as a body that carries a
government ID, declare an [`[enrichment.<name>]`](config.md#enrichmentname) table with
`subject = "body"`, and write rules on its answer on `http:request`. Before policy decides an HTTP
request the workload sends, Box asks the helper about the request's whole body, when the answer can
change the decision. Box sends the helper the body alone, never the host, method, path, query, or a
header. The answer reaches that request's
`http:request` as `context.input.enrichment.<name>`, and policy decides:

```text
@id("pii_out")
forbid (principal, action == Box::Action::"http:request", resource)
when { context.input.host != "model.example" && (context.input.enrichment.pii.secret || context.input.enrichment.pii.government_id) };

@id("pii_unanswered")
forbid (principal, action == Box::Action::"http:request", resource)
unless { context.input.host == "model.example" || context.input.enrichment.pii.answered };
```

Keep `pii_unanswered`: [a label rule alone lets an unanswered body
through](policy.md#rules-on-an-enrichment-answer).

A body table classifies the bytes the workload chooses to send. It catches what a careless or
misled agent sends, and it is no boundary against a workload that hides its data: one can encode
or encrypt a body itself, put the data in the query string or a header, which the helper is not
sent, or send it in WebSocket frames. To bound where data can go, permit only the destinations the
agent needs, on `net:connect` and `http:request`, and forbid `websocket:connect` unless the agent
needs it.

A body table follows the rules of [a host table](#ask-an-enrichment-helper-about-each-host), with
these differences:

- **Box sends a body only whole.** A body over the table's `max-body-bytes` (64 KiB unless it names
  one) reads `answered: false`, and so does a body over the gateway's 16 MiB read limit. Box never
  asks about part of a body. Box reads a chunked body to its end before it asks.
- **Box sends no encoded body.** A body whose request names a `Content-Encoding` other than
  `identity` reads `answered: false`, because its bytes are not its content.
- **Box keeps no answer about a body.** It asks about each body anew, whatever `ttl_seconds` the
  helper gives.
- **The rules decide first.** With the rules above, a request to `model.example` is never asked
  about, because neither rule can refuse it whatever the helper answers. When a `when temporal`
  clause reads a body entry, Box asks about every body.
- **A body entry rides `http:request` alone.** A `websocket:connect` handshake and the frames of a
  WebSocket carry no body entry. A message to a remote MCP server is an `http:request`, so its
  body is asked about like any other, before the MCP checks.
- **The body stays out of Box's records.** Box sends the body to the helper and keeps it nowhere: no
  decision record, log, or history holds it. The helper runs outside every sandbox, as the operator,
  and sees each body it is sent.

Each `http:request` decision record states what each table answered and how, as for a host, with
`large` for a body over a limit and `encoded` for a body with a content coding.

<a id="ask-an-enrichment-helper-about-each-response-body"></a>
## Ask an enrichment helper about each response body

To refuse later egress after the workload received something sensitive, such as a response that
carries a government ID, declare an [`[enrichment.<name>]`](config.md#enrichmentname) table with a
`"response"` subject, and write a `when temporal` rule on `http:request::response`. One table can
ask about request and response bodies alike:

```toml
[enrichment]
root = "/opt/box-helpers"

[enrichment.pii]
protocol = "box.enrichment.v1"
command = ["/opt/box-helpers/pii/pii-helper"]
subject = ["body", "response"]
labels = ["secret", "government_id"]
skip-hosts = ["model.example"]
```

Box holds each HTTP response it asks about until the helper answers, and records the answer with
the request's outcome before the workload receives any byte of it. A later decision then reads the
answer from history:

```text
@id("pii_seen_ends_egress")
forbid (principal, action == Box::Action::"net:connect", resource)
when { context.input.host != "model.example" }
when temporal {
  formerly within 3600s (Box::Action::"http:request"::response{ output.enrichment.pii.government_id: true })
};
```

After a response labelled `government_id`, this rule refuses each new connection except to
`model.example` for an hour. Exempt the model's host, so the agent can still reach its model and
finish its turn.

A response table follows the rules of [a body table](#ask-an-enrichment-helper-about-each-request-body),
with these differences:

- **Box asks only when a `when temporal` clause reads the entry.** A response entry is read from
  history alone. A box whose rules read no response entry holds no response and asks about none.
- **Box holds a response up to the table's `max-body-bytes`.** It holds a response whose whole
  body fits, whether it states its length or arrives chunked. A response that passes the limit
  reads `answered: false`, and Box releases it as soon as it passes, without waiting for the rest.
  An event stream (`text/event-stream`) is never held and reads `answered: false`.
- **Box holds every other response that streams.** A newline-delimited JSON stream or a long-poll
  reply reaches the workload only when it ends or passes `max-body-bytes`, so a client that reads
  it as it arrives waits. Name such a host in `skip-hosts`.
- **Box asks for the response unencoded.** When it may label a host's responses, Box sends that
  host `Accept-Encoding: identity`. A response with a `Content-Encoding` other than `identity`
  reads `answered: false`, and Box streams it on without waiting.
- **Box asks for the whole response.** When it may label a host's responses, Box removes the
  `Range`, `If-Range`, `Request-Range`, and `x-ms-range` fields from each `GET` or `HEAD` it sends
  that host. A response that is still a range of a larger body, such as a `206`, reads
  `answered: false`, because its bytes are not the whole content.
- **`skip-hosts` keeps a host's traffic unheld.** Name the model's host in the table's
  `skip-hosts`, so Box neither holds its responses nor asks about its bodies. A request body to
  that host reads `answered: false` with `skipped`. A response from a host that every response
  table skips carries no `enrichment` at all, so a rule on `answered: false` never matches it.
- **An unlabelled response reaches history when it ends.** Box releases a response it does not
  hold, such as one past the limit, encoded, or an event stream, as it streams. Its
  `answered: false` reaches history when the response ends, so until then a rule on
  `answered: false` does not refuse the workload's other requests.
- **A rule decides what an unanswered response means.** A rule on
  `output.enrichment.pii.answered: false` treats a response Box could not hold, or that the helper
  did not answer, as sensitive; leave it out to let such responses pass.
- **The helper sees the response as the workload would.** Box asks after it removes credential
  values from the response, so the helper never sees a secret the gateway injected.
- **A response entry rides `http:request::response` alone.** A WebSocket reply carries none, so
  data the workload receives in WebSocket frames is never asked about. Forbid `websocket:connect`
  unless the agent needs it.

History records what each response table answered on the `http:request` outcome, with
`answered` and a Bool for each label, and not why a response went unanswered. Telemetry exports
decisions, not outcomes, so it carries no response answer.

## Errors and exit codes

`box run` exits with an error before the agent starts when a route breaks a rule on this page.

| Cause | Fix |
|---|---|
| A route has no `destinations`, or an entry is empty, `*`, or has port `0` | Name each host the credential goes to. |
| A destination host or a `backends.url` host has an empty label, or a character other than an ASCII letter, a digit, `.`, `-`, or `_` | Write the host as a connection names it, such as `api.example.com`. Write an internationalized name in its punycode (`xn--`) form. |
| A destination host or a `backends.url` host ends in a number, such as `10.5` | Write an IPv4 address as four decimal numbers with no leading zero, such as `10.0.0.5`. |
| A destination host or a `backends.url` host is longer than DNS allows | Write a host whose labels hold at most 63 bytes, and whose name holds at most 253. |
| A `backends.url` host is a host that another entry re-routes, or a remote MCP server's host | Point the backend at a host that no other entry re-routes and that serves no declared MCP server. |
| A destination path holds the percent-escape of a character that a URL path can hold as itself, such as `%40` for `@` | Write the character, as in `api.example.com/@team`. The refusal gives the destination to write. |
| Two routes, or two entries in one route, match the same destination | Narrow one of them, for example by path or port. |
| A route names an http MCP server's host | Put the credential on the `[mcp.<name>]` table. |
| An entry declares more than one backend | Keep one backend. Routing across several is not yet available. |
| A `backends.url` has a query, fragment, no host, or a scheme other than `http`/`https` | Name the backend as `scheme://host[:port][/prefix]`. A path prefix is allowed; a query or fragment is not. |
| An entry has a backend, and its destination is not one exact host | A re-route is matched per connection, on host and port, and the box presents the backend host on the wire. Give a backend entry exactly one destination with an exact host (no path, no wildcard). Write one entry per host. |
| A host with a backend is also named by another entry (any port) | A re-route is matched by host alone, so a host that re-routes may name no other entry. Move the other destination to its own host, or drop it. |
| An entry has a backend and a signed (`aws://`/`credsd://`) `secret`, a credsd token, or one in a declared scheme | A re-routed destination secret is phantom-only, so it must be `env://`. |
| An entry has a backend and sets `secret.inject` | A re-routed destination secret is phantom-only: it is provisioned to the workload and stripped, never injected. So `inject` has no effect. Remove `secret.inject`. |
| A `backends.auth` uses `credsd://`, with any `secret.type`, or sits on an `http` backend | Use an `env://` token or an `aws://` profile on an `https` backend. |
| A `backends.auth` uses `aws://` without a valid `aws.service`/`aws.region` (or sets them on a non-`aws://` auth) | An `aws://` backend auth signs over the backend host, so state `backends.auth.aws.service` and `backends.auth.aws.region`, each non-empty and only lowercase letters, digits, or `-`. They are valid only on an `aws://` auth. |
| `secret.ref` has a scheme other than `env`, `aws`, or `credsd`, and no `[secret-source.<scheme>]` table declares it | Use one of the three schemes, or declare the [secret source](config.md#secret-sourcescheme). |
| A route in a declared scheme has no `secret.env` | Name the variable that holds the placeholder, such as `secret.env = "GH_TOKEN"`. |
| `secret.type` is set on a scheme other than `credsd://` | Remove it. The scheme sets the type. |
| `secret.type` is a value other than `aws` or `token` | Use `aws` or `token`. |
| A credsd token route has no `secret.env` and no `secret.inject = "always"` | Set `secret.inject = "always"`, or name the placeholder variable with `secret.env`. |
| At startup, `credsd credential "<name>" is "<kind>", but a route that reads it expects "<kind>"` | On an egress or MCP route, set `secret.type` to the credential's kind in `creds list`: `aws` for `session_credentials`, `token` for `access_token`. A telemetry target always signs, so name a `session_credentials` credential there. |
| At startup, a credsd token route reads a token whose type is not `Bearer` | Use a bearer token. The box can't make the proof that a DPoP token needs. |
| An expiring credsd token fails to load or refresh | The refusal gives the same reason and remedy as a failure at startup, such as the `creds login` or `creds revalidate` command to run. For re-authentication, the box warns on stderr once, and again only after a read succeeds and later fails for that reason. Each replacement must include a future RFC 3339 `expires_at`. Box reads again within 10 seconds after the source recovers. |
| A `credsd://` route has no `secret.type`, at startup (a warning) | Set `secret.type = "aws"`, or `"token"` for a token. A later release requires the key. |
| `secret.env` on an `env://NAME` route is not `NAME`, or an `aws://` route sets `secret.env` | Remove `secret.env`. |
| `secret.env` is a list on an `env://NAME` route and does not include `NAME` | Add `NAME` to the list. Box reads the key from `NAME`. |
| `env` is an empty list, or names one variable twice | Name each variable once. |
| An entry sets both `secret` and a `credential` table | Keep one. `secret` is the short form of one credential. |
| A `credential` id is empty, or holds a character other than a letter, a digit, `_`, or `-` | Rename the credential. |
| Two credentials of one route name one `ref` | Give each credential a secret of its own, or keep one credential. |
| Two credentials of one route attach at one header or query parameter | Give each credential a place of its own. |
| Two credentials of one route hold a placeholder in one variable | Give each credential a variable of its own. |
| Two credentials of one route sign the request, or one attaches at `Authorization` or an `x-amz-` header beside a signing credential | Keep one signing credential, and attach the others at headers the signature doesn't write. |
| An entry has a backend and a `credential` table, a `secret.env` list, or `required` | Keep the single `env://` `secret` that a backend takes. |
| `required` is set on a signed (`aws://`/`credsd://` AWS) route, or beside `inject = "always"` | Remove `required`. It applies only to a credential that mints a placeholder. |
| An older Box reads a box directory that a newer one configured with a `credential` table, a `secret.env` list, or `required` | Run the newer Box, or configure the box again without those keys. |
| Two entries hold a placeholder in one variable and name different secrets | Give one of them another variable. One placeholder variable holds one secret. |
| An entry holds a placeholder in `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` beside a signed (`aws://`/`credsd://`) route | Give the entry another variable. A signed route fills those two variables with its own placeholders. |
| `env://NAME` names a variable that a `pass-secret-env` list of a `[secret-source.<scheme>]` table names | Use another variable. No `env://` reference can read the credential of a declared source's vault. |
| `` `[egress.<name>] secret.ref` names a secret that the secret source `<scheme>` (<program>) did not return ``, at startup | Read the line before it on stderr, which holds the reason and the program's own words. Sign in to the vault or correct the reference, then start the box again. |
| `env://NAME` names a variable that is unset, blank, or reserved by the box | Set `NAME` in the host OS's shell that runs `box run`, or choose another name. |
| A bare `aws://` route whose default credential chain resolves no credentials at startup (no env keys, no default profile, no IMDS), or whose `credential_process` does not finish within the resolve timeout | Configure the host's AWS credentials, or name a profile with `aws://PROFILE`. The box validates a bare `aws://` chain once at startup, so a broken one stops `box run` rather than the first request. |
| `the credential_process of profile "<profile>" exited unsuccessfully (exit status: 127)`, with `not found` or `No such file or directory` in the text after it | The shell did not find the helper. Write its full path in the AWS profile, or add its folder to `PATH` as a full path. The folder must exist when the box starts, and no process of the box can have a write grant there. |
| `the credential_process of profile "<profile>" names "<name>", which only <folder> holds` | A process of the box can write that folder, so Box leaves it out of the `PATH` of the helper. Install the helper in another folder of `PATH`, or remove the write grant that the message names. |
| `Box can't tell which files the credential_process of profile "<profile>" runs` | Only a shell can read the line. Put it in a script, and write the full path of the script in the AWS profile. See what a line can't hold in [credential sources](#credential-sources). |
| An `aws://` route sets a placement, `header`, `prefix`, `param`, `inject`, or `phantom_prefix` | Remove the key. A signed route takes none. |
| `placement` is not `header`, `basic_auth`, or `query_param`, or is set with a key it does not take | Use one of the three, with only its own keys. |
| `placement = "query_param"` has no `param` | Name the query parameter. |
| `header` is not a valid header name, or `prefix` holds a control character or a brace | Use a plain header name and prefix. |
| `inject` is a value other than `phantom` or `always` | Use `phantom` or `always`. |
| `phantom_prefix` is empty, longer than 64 characters, or holds another character | Use 1 to 64 letters, digits, `-`, `_`, `.`, or `~`. |
| Two routes hold a placeholder in one variable with a different `phantom_prefix` | Set the same `phantom_prefix` on both. One variable holds one placeholder. |
| A `[gateway] upgrade_http` entry names a scheme, a port, a path, a `*` wildcard, or an IP address, or holds another character | Write the host name alone, such as `static.rust-lang.org`. |
| A `write` or `write_file` entry reaches a path that `SSL_CERT_FILE` or `SSL_CERT_DIR` names | Remove the write, subtract the path with a `deny` entry, or run `box run` without that variable. See [networks that re-sign TLS](#networks-that-re-sign-tls). |
| A secret on `host.box.internal` names no port, or an `[[agent.ingress]]` port | Name the service's own port, such as `host.box.internal:4259`. |

A request the gateway refuses while the box runs gets an HTTP 403 with the header
`x-strands-box-egress: refused`. The body says why:

| Body | Cause |
|---|---|
| The policy decision, naming the rule | `net:connect` or `http:request` refused the request. |
| `blocked by egress control` | A path that servers split in more than one way, such as one with `//`, `%2F`, or `;`, requires a path-dependent policy or credential decision. See [URL path rules](policy.md#forbid-one-url-path-on-a-host). A request to a route's destinations lacks the placeholder, carries a different value, or can't be signed. That includes an API Gateway or EC2 host that a signed route matches only by a wildcard. A bare `aws://` chain that resolved at startup but later stops (a rotated-away credential, a `credential_process` that begins to fail) can't be signed and refuses here; one that is already broken at startup stops `box run` instead. |
| `credential not permitted on a plaintext request` | A plain `http://` request went to a route's destination, including one the gateway [upgrades to HTTPS](#upgrade-plain-http-to-https). |
| `... the gateway's own listener ...` | The request named the gateway's own port. |
| `request authority rejected` | The request inside a `CONNECT` named a different host. |
| `response blocked by egress control` | The server sent a compressed response to a credentialed request, or to any request to [a host and port that a route with an `env://` or declared-scheme credential, or a credsd token, names](#responses-from-a-routes-host), or a [partial response](#ranged-requests-on-a-credential-route) to a request on a credential route, or to such a host and port, that no `aws://` route alone signs. A response that names a compression but has no body, such as one to `HEAD`, is not refused. |
| `response blocked by egress control: a header name holds a credential` | A response header name holds [a credential the response is scanned for](#a-credential-in-a-response-header-name). The request has already been sent. |

A request inside a `CONNECT` that the gateway can't read gets an HTTP 400 with the same header. The
body says why, such as `intercept error: malformed Connection header`. Nothing reaches the server.

The gateway reads a method in upper case, so a request written as `delete` is decided and sent as
`DELETE`. A reply to a `head` written in lower case reaches the workload with its status, no
body, and `Content-Length: 0` in place of the length the server named.

A request body over 16 MiB (16777216 bytes) reaches the server only when it declares its
`Content-Length`, and only to a destination that has no credential route, is not an MCP server,
and is not re-routed to a backend. The gateway forwards such a body as the workload sends it, and
`http:request` judges the declared length as `body_bytes`. Any other body over the limit reaches no
server, and gets a 400 unless an earlier refusal applies: a plain `http://` request to a
credential route gets the 403 `credential not permitted on a plaintext request` first. A body with a
`Content-Length` to one of those destinations reads, for example,
`request body length 20000000 exceeds limit 16777216 for a destination with a credential, which may
sign the body`. A chunked body over the limit reads
`intercept error: request body length exceeds limit 16777216` inside a `CONNECT`, and gets a 400 with
no body on a plain `http://` request.

A request with no proxy credentials, or with other credentials, gets an HTTP 407 with the header
`Proxy-Authenticate: Basic realm="strands-box"`. Nothing reaches the server. The decision log
records one denial for a request with other credentials, and nothing for a request with none. Each
`box run` puts a new token in the proxy variables, as the password of
`http://box:<token>@127.0.0.1:<port>`. The common clients that read `HTTPS_PROXY` send it. A client
that opens its own connection to the port must send the header
`Proxy-Authorization: Basic <credentials>`, where `<credentials>` is the base64 form of
`box:<token>`. A client that sends a large request body with no credentials can get a connection
error in place of the 407, because the gateway answers before it reads the body. See
[how traffic reaches the gateway](../design/egress.md#how-traffic-reaches-the-gateway) for what the
token separates.
[Clients that ignore the proxy credentials](#clients-that-ignore-the-proxy-credentials) covers
Chromium and the JDK's HTTP clients.

A request the gateway doesn't refuse but can't complete gets an HTTP 502 with the header
`x-strands-box-egress: failed`. The body is one word naming the category of the failure, never the
failure's own text, which can carry words the server chose:

| Body | Cause |
|---|---|
| `did-not-resolve` | The host's name did not resolve. |
| `connection-refused` | The host refused the connection. |
| `unreachable` | The network or host was unreachable. |
| `timed-out` | The connection, or the reply within the upstream deadline, took too long. A large upload shares the deadline with the reply. |
| `certificate-expired` | The server's certificate has expired. See [networks that re-sign TLS](#networks-that-re-sign-tls). |
| `certificate-wrong-name` | The server's certificate is for a different name. |
| `certificate-unknown-issuer` | The server's certificate chains to no root the gateway trusts. |
| `certificate-refused` | The server's certificate was refused for another reason. |
| `tls-handshake-failed` | The TLS handshake with the server failed. |
| `closed-without-reply` | The server closed the connection before it replied. |
| `dropped-mid-response` | The connection dropped part way through a reply the gateway had to read whole before relaying, such as an encoded reply on a credential route. When the reply is already on its way, Shell `curl` reports this itself. |
| `response-too-large` | The reply broke one of the gateway's limits. |
| `could-not-complete` | Any other failure, including the box's policy check failing. |

When several addresses of a host fail, the body names how the first one failed. Policy permitted
the request, so it may have reached the server; `could-not-complete` may also mean the policy
check itself failed. The box prints the full reason on stderr, naming the backend when the
destination re-routes to one:
`strands-box: warning[B0501]: egress request to <host>:<port> failed: <reason>`. When the host
doesn't resolve, the record is the permit, because policy permitted the host, and the reason is the
resolver's error: `upstream connect failed: resolving <host>: <reason>`.

A 502 without the `x-strands-box-egress` header comes from the server.

A WebSocket needs `wss://`, so it rides a `CONNECT`. The handshake is decided as
[`websocket:connect`](policy/actions.md#network), and the gateway adds the credential to it and
redacts the credential in the `101`, as for any request. After the `101`, the gateway copies bytes
both ways, unchanged, and asks policy nothing more. It doesn't redact a credential in a WebSocket
message. The handshake can be refused:

| Response | Cause |
|---|---|
| 400 `malformed WebSocket handshake` | The handshake isn't an HTTP/1.1 `GET`, in any letter case, with `Connection: upgrade`, `Sec-WebSocket-Version: 13`, one `Sec-WebSocket-Key`, and no body. |
| 403 `WebSocket requires TLS` | A plain `ws://` handshake, including to a host in `upgrade_http`. |
| 403 `WebSocket refused for an MCP server` | The handshake went to an HTTP MCP server's host. |
| 502 | The server's `101` doesn't name `websocket` as its `Upgrade`, or doesn't carry the `Sec-WebSocket-Accept` for the handshake's key. A reply other than `101` that has no `Content-Length` and isn't chunked also gets 502. |

The gateway ends both connections, with no Close frame, when no byte moves for 300 seconds.

Responses arrive progressively, including on credentialed routes. Credential redaction retains a
short tail until more bytes arrive or the response completes cleanly. HTTP MCP `tools/list`
responses, and request bodies that cannot stream, retain the default 16 MiB cap. The gateway's
300-second upstream deadline covers sending the request, including a streamed body, and complete
response receipt; expiry or a later transfer error closes an unfinished response.

While the workload runs, Ctrl-C sends it an interrupt. After the workload stops,
`strands-box run` restores the terminal before waiting for cleanup. While Box waits for
upstream exchanges or other work that produces policy records, Ctrl-C or the termination
signal `SIGTERM` ends `strands-box` immediately. This interruption path also applies during
the final history flush. The hangup signal `SIGHUP` also ends it, unless Box inherited that
signal as ignored, such as under `nohup`. Forced termination can lose pending history.
The later telemetry drain has a separate ten-second timeout and runs after Box restores
the signal handlers saved before these stages.

Without forced termination, Box waits for active upstream exchanges and other work that
produces policy records to finish before its final history flush. Box ends a response that is
still arriving, such as an event stream the agent left open, and records its outcome. A request
that has no response yet can keep cleanup waiting until the remaining part of the 300-second
exchange deadline expires. That deadline limits the upstream exchange, not the whole shutdown:
policy callbacks, history writes, and other shutdown work have no shared completion deadline.

## See also

- [How Box controls outbound traffic](../design/egress.md): routing, the connect and request
  decisions, and how the gateway adds a credential.
- [The `[mcp.<name>]` table](./mcp.md): a credential for an http MCP server.
