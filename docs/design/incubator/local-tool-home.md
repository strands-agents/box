# Which home should Box give local tools?

Box Core design proposal · Kevin Orellana · AI-assisted draft · December 8, 2026

## The problem during an agent run

An operator can configure a home directory for an agent, then start a tool from Strands Shell and
find that the tool uses a different profile. The operator is the person or service that starts Box.
Box takes the operator’s home from the `HOME` environment variable of the Box process.

Suppose Box starts with `HOME=/home/sam`. In `box.toml`, the operator sets `env.HOME` to
`/work/agent-home` under `[agent]` and puts a tool’s settings there. The agent and Shell receive
`/work/agent-home`. When Shell launches a registered tool, Box gives the tool `/home/sam` by default.
Box uses that same default for a local server that provides tools to the agent.

A program that looks in `HOME` can therefore load the operator’s profile, miss the agent’s settings,
or save preferences in the operator’s directory if it has write permission. Today the operator must
repeat `/work/agent-home` for each tool and server that should use it, including when that path moves.

## Proposed default and overrides

**Set the agent’s home once.** Box would use that directory for each registered tool and local server
unless the operator selects another home for it in `box.toml`. This excerpt shows how an operator
would select a separate profile for one publishing tool.

```toml
[agent]
env.HOME = "/work/agent-home"

[tool.publish]
env.HOME = "/work/publish-home"
```

With the proposed default, Shell and a local server without an override would receive `/work/agent-home`.
The registered `publish` tool would receive `/work/publish-home`, including when the agent calls it
from Shell. Without a custom agent home, both Shell and a tool without an override use the operator’s home.
A remote server runs on another host and selects its own settings there.

`HOME` tells a program where to look. The operator grants file access separately. For example, a local
server named `catalog` can read `/work/agent-home/catalog.toml` when its `[mcp.catalog.filesystem]`
`read_file` list includes that file. Each program keeps its working directory and other environment
settings. In Box filesystem grants, `~` still refers to the operator’s home. When two paths name the
same file, Box must apply the same access rules to both.

## What changes for existing configurations

A tool that relies on a profile in the operator’s home could stop finding it on upgrade. Before
changing the default, Box would warn the operator which tools would switch directories and introduce
`env.HOME = "~"` as a per-tool or per-server choice to keep using the operator’s home. The files stay
in place. An explicit tool home takes precedence, subject to the shared-settings checks below.

Shared settings also need protection. A tool can have permissions the agent lacks. If the agent can
edit settings the tool trusts, it can influence what the tool does with those permissions. For example,
the tutorial grants the agent write access to its home. Under the proposed default, Box would reject
that configuration before startup if a tool inherited the writable home. The operator could give that
tool a separate trusted home or keep shared settings read-only and store writable session data elsewhere.

## Use the same home when listing a server’s tools

A local server can choose which tools to offer from its settings file. Suppose the operator sets
`env.HOME = "/work/agent-home"` under `[mcp.catalog]`. During `box run`, Box honors that setting.
Today, when the operator runs `box policy generate-schema` to save the tool names and argument types,
Box starts the same server outside its sandbox with the operator’s `HOME`.
If only `/work/agent-home/catalog.toml` enables search, the saved list can omit a tool
that works during the run. If only `/home/sam/catalog.toml` enables search, the list can advertise a
tool the server does not offer during the run.

Box would start the server with the same home, configured environment, and file restrictions for both
operations. Before a run, Box would block outgoing connections because the live network gateway is
unavailable. If a server needs a download to start, the operator must preinstall it to generate the
list offline. On failure Box would preserve the previous schema files, including `actions.cedarschema`.

**Review and rollout.** Review the inheritance rule, the operator-home override, and the effect on
existing profiles together. Box can first fix standalone listing for homes that operators already set.
Before enabling the default, check the upgrade with an operator who repeats home paths today and
verify protection for shared settings on Linux and macOS.

<details>
<summary>Home settings, permissions, and upgrade</summary>

In `box.toml`, an operator can set `env.HOME` under `[tool.<name>]` for a registered tool or under
`[mcp.<name>]` for a local server. The proposed rules below select the value Box passes as `HOME`.
The operator configures file permissions and the working directory separately. Box moves no files.

| Tool setting | Proposed home |
| --- | --- |
| Omitted, no custom agent home | The operator’s home. |
| Omitted, custom agent home | The agent’s home if Box can protect its settings from writes. Otherwise Box rejects the configuration before starting the agent. |
| Absolute path | The selected folder. Box rejects a configured path inside or enclosing its private state directory. The write checks below also apply if the tool shares the agent’s custom home. |
| `env.HOME = "~"` | The operator’s home. Only this exact value in a tool or local server setting gains this meaning. |

### Shared settings

Here, a shared home is a directory that the agent and a tool or local server both use as `HOME`.
These write checks apply when that directory differs from the operator’s home. When the agent uses the operator’s home, omitting the tool setting and
selecting `"~"` both use the operator’s home without introducing a shared-home write restriction.

The operator creates a clean folder, supplies trusted settings, and stores writable session data
elsewhere. Removing write permission from a folder cannot establish who wrote existing files. The
operator protects the folder from other boxes and host processes and protects external files that
the settings load.

At startup, Box would check the permissions it grants every program in the box. It would reject the
configuration if any grant allows a program to create, edit, rename, or replace shared settings. Box
would check writable parent folders and alternate names for the same file. It would also reject an
explicit tool home inside the agent’s writable custom home. The startup error would name the tool,
path, and conflicting permission.

During a run, Box would reject individual writes and replacements that Shell or another program asks
Box to perform on shared settings, even if policy permits the operation. Reads still follow policy.
Box would report the protected home and affected programs at startup and name the path in a refused
write. Protection must hold through the server’s lifetime and on restart, even if a path changes
identity. Policy text alone cannot establish which files a program can modify.
[Existing Box write protections](../decisions.md#the-deny-only-floors-run-beneath-every-backend)

### Upgrade and rollback

The default needs separate approval for configuration syntax, the process environment, and write
protections. If the checks exclude the intended users, document today’s explicit override. If either
Linux or macOS cannot protect the folder, keep the current default on both platforms.
[Current home selection](../decisions.md#home-is-the-operators-own-home-and-a-home-grants-no-reach)

Box would ship the `"~"` option first and warn operators which tools would change homes. The warning
would show both paths and the override for each tool. For example, a file grant for `~/.aws` still
refers to the operator’s home. A tool whose `HOME` changes may stop finding its profile there. Setting
`env.HOME = "~"` on that tool keeps the original lookup, even when the operator’s home contains the
private state directory selected by `box_dir`. Box rejects a literal home path that contains that directory.

To roll back, restore the configuration and matching state directory saved before upgrade. Or remove
the selector and use the newer binary to write a compatible record first. Check that the older binary
reads the record and policy history. Editing `box.toml` alone does not update the record.
[Stored configuration and rollback](../../user/native-filesystem-policy.md#stored-configuration-and-rollback)

### Checks on Linux and macOS

- Register Git with its normal global settings lookup and grant it read access to the test profiles.
  The bundled Git pack disables global settings. Use a distinct preference in each home. For every
  table row, check Shell’s `$HOME` and the value the tool reads when called from Shell. Include missing
  and unreadable settings. Check the working directory and file permissions.
- Verify Box rejects the configuration at startup when a program can modify shared settings through
  a writable home, parent folder, individual file, or alternate name. During a run, request a write
  that policy permits and verify Box refuses it and leaves the file intact. Repeat after a path
  replacement or retry.
- Upgrade the tutorial configuration with a tool profile found only in the operator’s home. Verify the
  warning, the per-tool override, and rollback. Test a literal path and `"~"` with `box_dir` inside and
  outside the operator’s home.

</details>

<details>
<summary>Local tool listing and first-run checks</summary>

For a local Model Context Protocol (MCP) server, schema generation currently discards the server’s
configured environment. Box passes the operator’s home and the `PATH` from the Box process (or
`/usr/bin:/bin` if `PATH` is unset). The proposal reuses the server launcher from `box run`, including
the program, arguments, working directory, environment, and file restrictions. Until the default changes,
the operator selects any custom server home explicitly.

The operator’s command authorizes Box to list tools for the selected local servers. Box invokes no tool
and uses no credentials from a running agent. The operator can start with `box.toml` alone or regenerate
after adding a server unknown to the current policy. During `box run`, policy still decides whether
the agent may start a server. The proposal applies only to servers that Box starts locally.

During schema generation, Box would block outgoing connections on every launch and retry, even for
servers allowed direct network access during a run. If Box could not enforce the file or network
restrictions, it would stop before launching the server. If generation failed, Box would report the
server name and cause and preserve existing schema files.

With an empty cache, `npx -y @playwright/mcp` needs a download. Report that offline listing blocked it.
If installing the server changes the program or arguments, update its `command` in `box.toml`, the
agent’s matching launch entry, and policy rules that name the old command. An absolute executable path
requires stored record version 28 or newer. A server may offer different tools when the network is
available. Listing tools during `box run` does not update `actions.cedarschema`. [Executable selection and rollback](../../user/mcp.md#select-an-executable-by-path)

On Linux and macOS, generate a first list, add a server, then regenerate. Compare the server’s settings
file and environment variable during listing, a live call, and after restart. Verify that a missing
restriction prevents launch. Update and test the [first-run instructions](../../user/mcp-policy.md#step-3-find-the-tool-and-argument-names)
with an empty cache and with the server preinstalled. Check that failure preserves the previous schema files.

</details>
