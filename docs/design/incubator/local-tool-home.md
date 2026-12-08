# Where local tools read their settings

Box Core design proposal · Kevin Orellana · AI-assisted draft · December 8, 2026

## The challenge

The operator is the person or service that starts Box. Box reads the operator’s home directory from
`HOME` in the Box process environment. In `box.toml`, the operator can set `env.HOME` under `[agent]`
to select a different directory for the agent and Strands Shell. During `box run`, Box still passes
the operator’s `HOME` to each registered tool and each local tool server it starts, unless the
operator sets `env.HOME` for that tool or server.

Suppose the operator starts Box with `HOME=/home/sam`. A local server called `catalog` looks for
`catalog.toml` in the directory named by its `HOME`. It offers a search tool only if that file
enables search. The operator enables search in `/work/agent-home/catalog.toml`. In this `box.toml`
excerpt, `env.HOME` selects the directory and `read_file` lets the server read its settings file.

```toml
[agent]
env.HOME = "/work/agent-home"

[mcp.catalog]
env.HOME = "/work/agent-home"

[mcp.catalog.filesystem]
read_file = ["/work/agent-home/catalog.toml"]
```

During `box run`, the server reads `/work/agent-home/catalog.toml` and offers search. When the operator
runs `box policy generate-schema` to save the tool names and argument types, Box starts the same server
outside its sandbox with `HOME=/home/sam`. If `/home/sam/catalog.toml` disables search, Box omits
search from the saved `actions.cedarschema` file even though the agent can use it during `box run`.

## Proposed solution for tool listing

`box policy generate-schema` would start the server with the same configured home and file restrictions
as `box run`. In the example, the server would read `/work/agent-home/catalog.toml` on both launches.
Changing only `HOME` would still let the server read files outside its configured permissions during
schema generation.

Box would block outgoing connections during schema generation because the live network gateway is
unavailable before `box run`. If the server needs a package download to start, generation would fail
and preserve the previous schema files. The operator can preinstall the server to generate those files
offline. A live run can still list tools if its network rules permit the download.

## Why the home default is a separate decision

Schema generation can honor a home the operator already selected. A separate proposal would let the
operator set the agent’s home once and override it for individual tools and local servers. Moving the
folder would then require fewer configuration edits.

A tool can have permissions the agent lacks. If the agent can edit settings the tool reads, the agent
can influence how the tool uses those permissions. For example, the tutorial’s `[agent.filesystem]`
`write` list includes the agent’s home. Under the proposed default, Box would reject that configuration
before starting the workload if a tool inherited that home. The operator could select a separate,
trusted home for the tool.

This review asks whether Box should generate tool schemas inside each local server’s sandbox with
outgoing connections blocked. Before adopting the home default, reviewers need a deployment where
repeating home paths causes a problem and a review of the write protections on Linux and macOS.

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

- Put a Git preference in the agent’s read-only home. For every table row, check Shell’s `$HOME` and
  the preference read by the registered Git tool. Typing `git` in Shell selects that same tool. Include
  missing or unreadable settings. Check the working directory and file permissions.
- Verify Box rejects the configuration at startup when a program can modify shared settings through
  a writable home, parent folder, individual file, or alternate name. During a run, request a write
  that policy permits and verify Box refuses it and leaves the file intact. Repeat after a path
  replacement or retry.
- Upgrade the tutorial configuration with a tool profile found only in the operator’s home. Verify the
  warning, the per-tool override, and rollback. Test a literal path and `"~"` with `box_dir` inside and
  outside the operator’s home.

</details>
