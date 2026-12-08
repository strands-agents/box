# Where local tools read their settings

Box Core design proposal · Kevin Orellana · AI-assisted draft · December 8, 2026

## The challenge

You give an agent its own home folder so it can use different settings from yours. Box honors that
choice in Shell. Local tools still look in your home unless you set their home too. For a local tool
server, even an explicit setting works differently before and during a run.

Suppose a server offers a search tool only when its settings enable it. You enable search in the
agent’s home and tell Box to use that folder for the server. During a run, the server reads those
settings and offers search. When you ask Box to list the tools beforehand, it starts the same server
outside its sandbox and gives it your home. If your settings leave search off, the saved list omits
a tool the agent can use.

## Proposed solution for tool listing

Start the server in its usual sandbox with the settings you chose. In the example, the server would
find the setting that enables search both times. Changing only the home folder would still leave the
server’s startup code running outside its file restrictions.

We propose blocking outgoing connections while Box generates the list. The gateway that limits where
a server can connect during a run is unavailable at this point. If a server needs to download a
package to start, install it first to generate the list offline. It can still list its tools during
a run if the network rules permit the download.

## Why the home default is a separate decision

Tool listing can honor a folder you already chose. Picking that folder by default also means picking
whose settings a tool trusts. A tool may have permissions the agent lacks. If the agent can edit the
tool’s settings, it can influence how the tool uses those permissions.

Today, moving the agent’s folder means updating each tool that uses it. The proposed default would
let you set the home once, with an override for each tool. Sharing would require trusted settings
that Box can protect from changes by programs in the box.
With the tutorial’s writable agent home, you would need to give the tool a separate, trusted folder
before Box could start.

This review asks whether Box should list tools inside the sandbox with outgoing connections blocked.
Before adopting the home default, find a deployment where repeating the path causes a problem and
review the proposed write protections for Linux and macOS.

<details>
<summary>Local tool listing and first-run checks</summary>

Box’s `box policy generate-schema` command saves tool descriptions from local Model Context Protocol
(MCP) servers. Today it uses your `HOME` and `PATH` and drops the server’s configured environment.
Use the live launcher with its program, arguments, working directory, environment, and file restrictions.
Use your home when the server has no home setting. You choose which explicit homes to trust.

Your command authorizes listing for the configured local servers. It calls no tools and needs no
running agent’s credentials. You can start with `box.toml` alone or add a server unknown to the current
policy. An agent still needs permission to start a server. Remote servers keep their existing rules.

Block outgoing connections on every launch and retry, even for servers allowed direct network access
during a run. If Box cannot enforce the file or network restrictions, stop before launch. On failure, name
the server, explain the cause, and preserve the existing list.

With an empty cache, `npx -y @playwright/mcp` needs a download. Report that offline listing blocked it.
If installing the server changes the program or arguments, update its `command` in `box.toml`, the
agent’s matching launch entry, and policy rules that name the old command. An absolute executable path
requires stored record version 28 or newer. A live `box run` can list different tools when the network
is available. It does not save the list to disk. [Executable selection and rollback](../../user/mcp.md#select-an-executable-by-path)

On Linux and macOS, generate a first list, add a server, then regenerate. Compare the server’s settings
file and environment variable during listing, a live call, and after restart. Verify that a missing
restriction prevents launch. Update and test the [first-run instructions](../../user/mcp-policy.md#step-3-find-the-tool-and-argument-names)
with an empty cache and with the server preinstalled. Check that failure preserves the previous files.

</details>

<details>
<summary>Home settings, permissions, and upgrade</summary>

In `box.toml`, `[agent].env.HOME` selects the agent’s home. For each named tool or local server,
its own `env.HOME` would select a settings folder. This choice moves no files and grants no access.
The working directory stays the same.

| Tool setting | Proposed home |
| --- | --- |
| Omitted, no custom agent home | Your home. |
| Omitted, custom agent home | The agent’s home if Box can protect it. Otherwise Box refuses to start. |
| Absolute path | The selected folder, subject to the existing Box state-directory checks. |
| `env.HOME = "~"` | Your home. Only this exact value in a tool or local server setting gains this meaning. |

### Shared settings

A tool shares the agent’s home when both use the same custom folder and it differs from your home.
If both use your ordinary home, omitting the tool setting or selecting `"~"` has the same effect.

For a shared home, start with a clean folder and trusted settings. Files left by an earlier workload remain untrusted
after write access ends. Keep writable session data elsewhere. You protect the folder from other
boxes and host processes. You also protect external files the settings load.

At each start, Box checks the file and directory permissions it grants every program. Reject any shared
home where a program can create, edit, rename, or replace settings. Include writable parents, alternate
names for the same file, and explicit overrides inside an agent-writable home. The checks apply to
any setting that resolves to the shared folder, including `"~"`. Name the tool, path, and conflicting
permission on rejection.

During a run, Box also handles file operations for Shell and other programs. Refuse writes and
replacements before they take effect, even when policy permits them. Reads still follow policy. Show
the protected home and affected programs at startup. Name the path on refusal. Check actual permissions
and file identities throughout the server’s lifetime and on restart. Policy text cannot predict writes.
[Existing Box write protections](../decisions.md#the-deny-only-floors-run-beneath-every-backend)

### Upgrade and rollback

The default needs separate approval for configuration syntax, the process environment, and write
protections. If the checks exclude the intended users, document today’s explicit override. If either
Linux or macOS cannot protect the folder, keep the current default on both platforms.
[Current home selection](../decisions.md#home-is-the-operators-own-home-and-a-home-grants-no-reach)

Ship the `"~"` option before changing the default. Warn users which tools would change homes, show both
paths, and explain how to keep current settings. A tool can have permission to read `~/.aws` and still
miss its profile after its home changes. Choosing `"~"` keeps that lookup, even if your home contains
`box_dir`, Box’s private state directory. Box rejects a literal home path that contains that directory.

To roll back, restore the configuration and matching state directory saved before upgrade. Or remove
the selector and use the newer binary to write a compatible record first. Check that the older binary
reads the record and policy history. Editing `box.toml` alone does not update the record.
[Stored configuration and rollback](../../user/native-filesystem-policy.md#stored-configuration-and-rollback)

### Checks on Linux and macOS

- Put a Git preference in the agent’s read-only home. For every table row, check Shell’s `$HOME` and
  the preference read by the registered Git tool. Typing `git` in Shell selects that same tool. Include
  missing or unreadable settings. Check the working directory and file permissions.
- Verify startup rejects writable homes, parent folders, individual files, and alternate names that
  permit writes. Verify a write through Box still fails when policy permits it. Verify the file stays intact after refusal. Repeat after a path replacement or retry.
- Upgrade the tutorial’s writable home with a tool profile found only in your home. Check the warning,
  separate tool home, and rollback. Test a literal path and `"~"` with `box_dir` inside and outside your home.

</details>
