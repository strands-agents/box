# Credentials

The agent needs keys to do its work, such as its model key or a token for GitHub. Box keeps those
keys outside the box. A route, an `[egress.<name>]` table in a pack or your profile, names the hosts
that get a key, and its `secret.ref` names where the key comes from. Inside the box, the agent gets a
placeholder, and the box puts in the real key, or signs the request, as it leaves for one of the
route's hosts. [How Box works](how-box-works.md#credentials) has the picture.

This page explains each place a key can come from, and how to point a route at it.

## Credential sources

A key can come from one of four places. The scheme at the start of `secret.ref` picks it:

| | A variable in your shell | AWS credentials | The credentials daemon | A password manager or secret store |
| --- | --- | --- | --- | --- |
| `secret.ref` | `env://GH_TOKEN` | `aws://` or `aws://work` | `credsd://work` | `op://Personal/GitHub/token` |
| Read | Once, when the box starts | On each request | On each AWS request. For tokens, at startup and near expiry | Once, when the box starts |
| The agent gets | A placeholder in `GH_TOKEN` | Placeholder AWS keys | Placeholder AWS keys, or for a token, the placeholder that `secret.env` names | A placeholder in the variable `secret.env` names |
| Works for | Any HTTPS host | AWS service hosts | AWS service hosts, or any HTTPS host for a token | Any HTTPS host |
| Long-lived key kept in | Your shell | `~/.aws` | The daemon's keystore | Your password manager |

A pack's route already names a source, such as `aws://` for Bedrock. To use another one, set
`secret.ref` on that route in your profile. `box profile show <name> --full` names the routes, and
shows the `box.toml` with the source each one uses.

## A variable in your shell

An `env://` route reads a variable from the shell where you run `box run`:

```toml
[egress.github-api]
destinations = ["api.github.com"]
secret.ref = "env://GH_TOKEN"   # export GH_TOKEN before box run
```

Inside the box, `GH_TOKEN` holds a placeholder. The box swaps in the real token on each request to
`api.github.com` that carries the placeholder. [Hosts and credentials](profiles.md#hosts-and-credentials)
shows more routes, such as one for `git push`.

### A key saved in the agent

Some agents save the keys that you give them. When the agent's pack says where, `box run` brings in
each provider that has a key there and a route in the profile, and you export nothing:

```text
box: optional routes: groq (GROQ_API_KEY), openrouter (saved login); 328 more without a key here
```

The agent in the box gets a placeholder, as for a variable. A saved key wins over a variable for the
same provider, also for a provider that the profile always needs, and the line names it. A key that you save while a box runs comes in with the next run.

`box` only reads the agent's database, with `/usr/bin/sqlite3`, version 3.31 or later. macOS has that
program. On Linux, install its package: `sqlite3` on Debian and Ubuntu, `sqlite` on Amazon Linux, Fedora,
and Red Hat. In each run of that agent, the box's shell and Python can't read or change the database's
folder, also while policy is off. Only a project of yours in that folder stays open. When a saved key
comes in, nothing else in the box can read the database either.

Some logins stay out, and the run says which ones and why:

- **A login from a browser**, such as a ChatGPT or GitHub Copilot account. It isn't a key.
- **A provider with no route in the profile, or whose route your profile changes.** A saved key goes only
  to the hosts that ship with `box`, and to the address in [your own settings of the
  agent](#a-provider-in-the-agents-settings). For another host, name the key in the route's `secret.ref`.
- **One of two providers that use one variable**, such as `ZHIPU_API_KEY` for both of Z.AI's plans. The
  agent finds one placeholder in a variable, so the box takes one key for it: a saved key before a
  variable, then the first one by name.
- **All of them, when the box can reach the folder of the database**, through a grant or because the
  folder is in your project. A box that can change that file could choose the keys.

### A provider in the agent's settings

Some agents let you add a model provider in their settings, such as your company's gateway. When the agent's
pack [says where](packs-reference.md#model-providers-in-a-pack), `box run` brings in each one that you have
in your own settings, and you change nothing:

```text
box: optional routes: groq (GROQ_API_KEY), your provider work (WORK_KEY) at llm.example.com; 329 more without a key here
```

The key is the one that you saved in the agent for this provider, or else the variable that the settings
name. The line says which. The agent gets a placeholder, and the box puts the real key in only on a request
to the address beside the provider in your settings, with its port and its path. For
`https://llm.example.com/v1`, `/v1/chat` gets the key, and `/v10` and `/admin` get the placeholder. So if a
project's settings, or the agent, point the same provider at another address, that server gets the
placeholder. A change to your settings comes in at the next `box run`.

When the address has a path, the box also refuses each request to that host whose path servers can split in
more than one way, such as one with `//` or `%2F` ([Destinations](../user/egress.md#destinations)).

A provider that the agent knows works the same way when you give it only another address, such as a proxy in
front of the Anthropic API. It takes the key that the provider has in the agent.

Some providers stay out, and the run says which ones and why. The agent then doesn't know that provider, and
it can start with another model. These are the reasons to look for:

- **Its key stands in the settings as text or a number, or in a file.** Save the key in the agent, or put it
  in a variable and name that. The line names the field. The text can stay where the agent has another key that
  comes first. Any other text that the box doesn't know, such as a second token, keeps the provider out too.
- **None of its variables is set in this terminal**, and the agent saved no key for it.
- **Its address starts with `http://`.** The box sends a key only over `https://`. A provider with an
  `http://` address and no key comes in.
- **It's a server on your machine**, such as `http://localhost:11434`.
- **The box could change your settings file**, because the file is in a folder that the box can write, is
  reached through a link there, or has a second name (a hard link). Then every provider in it stays out.
- **Its address has a path that servers can read in more than one way**, such as one with `//`, `..`, `;`,
  `+`, or a `%`.
- **Something else has its address**: a route of your profile or another of your providers with another key
  for the same path, or an MCP server on the same host. A provider with no key needs the whole host. When a
  route there has the same key in the same header, the provider comes in and uses it.

A short key, such as `none`, works, but the box hides a key wherever a server's answer repeats it. An answer
with that word in it then has `[REDACTED]` in its place.

If the key is a part of the address itself, such as `https://llm.example.com/<key>/v1`, the agent does get
it, because the address goes in as you wrote it. The run's `box.toml` and `box profile show --full` hold it
too.

## AWS credentials

An `aws://` route signs each request to an AWS host with SigV4, outside the box. Every program in the
box gets placeholder `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` values, so the AWS CLI and SDKs
build their requests as usual, and the box signs them again with your real credentials.

```toml
[egress.bedrock.secret]
ref = "aws://work"   # the AWS profile `work`; `aws://` alone uses your default identity
```

`aws://<PROFILE>` signs as that AWS profile. `aws://` with no profile name signs with the first
credentials that the AWS SDK finds outside the box, starting with the `AWS_*` variables in the shell
where you run `box run`. So on a cloud machine, `aws://` can sign as the machine's own role, and the
box prints a warning about it. Box's [credential sources](../user/egress.md#credential-sources)
lists the profile forms and the full order.

Neither form signs with an AWS SSO or `aws login` profile. To sign in that way, keep the sign-in in
[the credentials daemon](#the-credentials-daemon), or export its temporary keys
([AWS credentials resolve to nothing](troubleshooting.md#aws-credentials-resolve-to-nothing)).

Both `aws://` forms run any `credential_process` in your AWS configuration outside the box. The box
can't write `~/.aws`, but if you move that configuration with `AWS_CONFIG_FILE` or
`AWS_SHARED_CREDENTIALS_FILE`, keep the new place out of your project and every other folder the box
can write. Give the full path of the `credential_process` program, because it starts in `/`, where a
relative path doesn't find it. It has 5 seconds, so sign in before you start the box. After you change
`credential_process`, start the box again.

When the profile has a `credential_process`, a box doesn't start if it can write a file that this line
names, because Box runs that program outside the box. When the line holds a name and no path, Box looks
for the program only in the folders on your `PATH` that the box can't write. So the `.venv/bin` of a
project with an active virtual environment is passed over.

## The credentials daemon

The [AWS Credential Daemon](https://github.com/aws/credential-daemon) (credsd) is a local service
that holds your long-lived AWS sign-in, such as an IAM Identity Center (SSO) session or an IAM user's
keys, sealed in a hardware or OS keystore. It gives out short-lived session credentials over a local
socket and refreshes them for you. A signed `credsd://` route asks it for credentials on each request, so
an SSO sign-in works without exporting temporary keys, and the sign-in itself stays in the daemon.

`credsd://` names a credential you set up in the daemon. This profile signs Bedrock requests with the
credential `work`:

```toml
[egress.bedrock.secret]
ref = "credsd://work"   # a credential that `creds bootstrap --credential work` created
type = "aws"
```

### Set up a credential

Install credsd and create the credential once, outside the box.
[Getting started with credsd](https://github.com/aws/credential-daemon/blob/main/docs/getting-started.md)
covers each platform. For an IAM Identity Center sign-in:

```sh
creds bootstrap --credential work aws-idc-sso \
  --start-url https://myorg.awsapps.com/start \
  --sso-region us-east-1
```

Box needs credsd 0.2.0 or later. A route signs with AWS credentials unless it says otherwise, so
the credential must be one of the AWS types, such as `aws-idc-sso`, `aws-iam-user`, or `aws-login`.
Set `secret.type = "aws"` on such a route: a route without the key still signs, and `box run`
warns that a later release requires it.

### Use a token from credsd

A token credential, such as one from `creds bootstrap --credential github static-secret`, works like
a key in your shell. Set `secret.type = "token"`, and the route takes the same keys as an `env://`
route:

```toml
[egress.github]
destinations = ["github.com"]
secret.ref = "credsd://github"
secret.type = "token"
secret.placement = "basic_auth"   # the credsd secret holds x-access-token:<token>
secret.inject = "always"
```

The box reads a token at startup. If the daemon supplies an expiry, the first request near or
past expiry asks the daemon again. The agent keeps the same placeholder. Without `secret.env`,
the agent holds no placeholder, so the route needs `secret.inject = "always"`.

### What the box checks

Before the agent starts, the box asks the daemon whether it's running, whether it lists each
credential the profile names, and whether each one is the kind its route's `secret.type` says. If a
check fails, the run stops with a message that names the problem ([credsd errors](troubleshooting.md#the-credentials-daemon-refuses-the-run)). A profile with
no `credsd://` route never contacts the daemon.

After that, a signed route asks the daemon for the credential on each request and doesn't cache it
between requests, so a credential you sign in to again mid-run works on the next request. A `credsd://`
route never falls back to your default AWS identity: when the daemon can't give a credential, the
request fails with a 403.

### Where the box finds the daemon

The box connects to the socket that credsd's own install sets up. If your daemon listens somewhere
else, set `CREDSD_SOCKET` to its full path in the shell where you run `box run`.

Keep the folder that holds credsd's per-user socket out of every folder the box can write.
[The credsd socket](../user/egress.md#the-credsd-socket) lists the default socket on each system and
says why.

## A password manager or secret store

A [plugin](plugins.md) reads a key from a password manager or secret store, such as 1Password or AWS
Secrets Manager, when the box starts. It runs the vault's own program on your machine, outside the
box, with your sign-in:

```toml
plugins = ["@box/1password"]

[egress.github]
destinations = ["api.github.com"]
secret.ref = "op://Personal/GitHub/token"
secret.env = "GH_TOKEN"   # the variable that holds the placeholder in the box
```

[Use a plugin](plugins.md#use-a-plugin) shows how to list one and name the item.

## Rules for signed routes

An `aws://` or `credsd://` route signs each request for the AWS service and region its host names,
such as `bedrock-runtime.us-west-2.amazonaws.com`. So its hosts must be AWS service hosts, and it
can't have `[[egress.<name>.backends]]`. It also takes none of the `secret` keys that place a
token. Box's [credential sources](../user/egress.md#credential-sources) has the full rules.
