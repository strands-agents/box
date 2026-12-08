# Choosing a home for local tools

**Box Core design proposal** · Kevin Orellana · AI-assisted draft · December 8, 2026

If you give your agent its own home folder, Strands Shell looks there for settings. A registered tool
such as Git can still look in your home. Box also uses your home when it asks a local server which tools it offers before a
run, even if you chose a different folder for that server.

## For this review: should Box list local tools inside the sandbox?

Today, Box starts the server outside its sandbox to list tools before a run. It can read different
settings there and return a tool list that differs from the one you get during a run.

**Proposal.** Start the server inside its usual sandbox with its configured settings. Block outgoing
connections because the network gateway that checks destinations during a run is unavailable for this
check.

**What could break?** A server that needs to download software at startup could fail to list its tools.
To save the list to disk, install the server first. For use during a normal run, Box can still ask the
server under its usual network rules.

<details>
<summary>How the standalone command would work</summary>

The Box command `box policy generate-schema` saves descriptions of the tools a server offers. A local
Model Context Protocol (MCP) server is a program that offers tools to Box. Today the command gives that
program your `HOME` and `PATH` and drops the environment set for the server in `box.toml`.

- **Startup.** Launch only the local servers in the selected configuration. Reuse the launcher,
  executable, arguments, working directory, environment, and filesystem sandbox from a normal run. Use
  your home if the server has no explicit `env.HOME`. You are responsible for trusting any home you
  select explicitly.
- **Permission.** Running the command yourself authorizes Box to list tools. You can generate the first
  list from `box.toml` alone, even before a Box state directory or policy file exists. You can also
  regenerate the list after adding a server that the existing policy does not mention.
- **Scope.** The command lists tools without calling them or using a running agent’s credentials.
  An agent starting a server during a run still needs the usual permission. This proposal covers local
  servers only.
- **Failure.** Block outgoing connections on every launch and retry, including for servers allowed
  direct network access during a run. If Box cannot enforce the file or network restrictions, stop
  before starting that server. Name the server, explain the failure, and preserve existing tool lists.
- **Package downloads.** With an empty cache, `npx -y @playwright/mcp` needs to download its package.
  Explain that offline discovery blocked the connection. A server may advertise different tools when it
  has network access. Listing tools during `box run` does not save the standalone files.
- **Switching to an installed server.** If the executable or arguments change, update the server’s
  `command` in `box.toml`, the agent software’s matching launch entry, and any policy rule that names
  the old command. Using an absolute executable path requires a Box configuration record at version 28
  or newer. [Executable selection and rollback](../../user/mcp.md#select-an-executable-by-path)

</details>

## For later review: should tools use the agent’s home by default?

Today you can give each tool the same absolute home path. If you move that folder, you must update
every copy. We propose letting tools use the agent’s configured home by default, with an override for
each tool or local server.

**What if the agent can write there?** It could change settings that a tool with more permissions will
follow. Box would accept a shared folder only if it contains trusted settings and Box can prevent
programs in the box from changing them. With the tutorial’s writable agent home, you would need to
choose a separate, trusted home for the tool before Box could start.

<details>
<summary>Which folder each setting would select</summary>

For example, Shell can report the agent’s home while Git misses a preference stored there in
`.gitconfig`. Typing `git` in Shell selects the registered Git tool when one is configured. This
example shows where Git looks for settings. How often users need to share settings still needs
investigation.

In `box.toml`, `[agent].env.HOME` selects the agent’s home. The table shows how `env.HOME` would work
in a named tool or local server’s configuration.

| Tool or server setting | Agent home | Where the tool looks for settings |
| --- | --- | --- |
| Omitted | No custom home | Your home, as today. |
| Omitted | Custom home | The agent’s home, if Box can protect it. Otherwise Box rejects the configuration and names the tool, path, and conflicting access. |
| Absolute path | Either | The folder you selected, subject to Box’s state-directory checks. A path that selects the agent’s home must pass the same protection checks as the default. Box also rejects paths inside an agent-writable home. |
| `env.HOME = "~"` | Either | Your home. If that is also the agent’s home, the protection checks still apply. |

Only the exact value `"~"` in a tool or local server’s home setting would gain this meaning. Selecting
a home changes where the tool looks. File permissions, existing files, the working directory, and the
agent’s own home syntax keep their current behavior.

</details>

<details>
<summary>Who protects the settings, and what Box must check</summary>

1. **When you set up the folder,** use a clean directory and trusted settings. Removing write
   permission cannot make files left by an earlier workload trustworthy. Keep writable session data
   elsewhere. Protect the folder from changes by other boxes and host processes. Also protect any
   external files the settings load, such as files included by Git. You choose which other explicit
   homes to trust.
2. **At every start,** Box would check the actual file and directory permissions it grants each program
   in this box. Reject any grant that allows creating, editing, renaming, or replacing shared settings,
   including through a writable parent or another name for the same file. Resolve the file identities
   again on restart. Reading the settings is expected.
3. **During a run,** Box would also protect the shared home whenever it performs file operations for
   Shell or another program. Refuse writes and replacements before they take effect, even when a policy
   rule permits them. Keep reads subject to policy. Report the protected home and affected programs at
   startup, and name the path on a refused write. [Existing Box write
   protections](../decisions.md#the-deny-only-floors-run-beneath-every-backend)

These rules depend on the actual grants and file operations. Reading policy text cannot predict future
writes. If the platform cannot protect the folder for the server’s lifetime, including when a path
changes identity, Box must reject the shared home.

</details>

## Before changing the default

Find a deployment where copying home paths causes a problem. Before implementing the new default, get
separate approval for the configuration syntax, the settings Box passes to each process, and the write
protections. If the checks exclude the intended users, document today’s override. If either Linux or macOS cannot protect the shared home, ship the
tool-list change alone and keep the current default on both platforms. [Why Box currently uses your
home](../decisions.md#home-is-the-operators-own-home-and-a-home-grants-no-reach)

<details>
<summary>Upgrade and rollback</summary>

- **Before switching defaults,** ship the `"~"` override and a warning that names each affected tool or
  server, its old and proposed homes, and how to keep its settings. For example, `read = ["~/.aws"]`
  still grants access to files in your home. A tool using a different home may stop finding that
  profile. Selecting `env.HOME = "~"` keeps the old lookup.
- **Why the override matters.** In `box.toml`, `box_dir` selects the private Box state directory. Box
  rejects a literal home path that contains that directory. The proposed `"~"` selector can choose your
  home even when the Box state directory sits beneath it.
- **To roll back,** restore a matching configuration and Box state directory saved before the upgrade.
  Alternatively, remove the selector and use the newer Box binary to write a compatible record before
  switching binaries. Verify that the older binary reads the record and policy history. Editing
  `box.toml` alone does not update the stored record. [Stored configuration and
  rollback](../../user/native-filesystem-policy.md#stored-configuration-and-rollback)

</details>

<details>
<summary>Acceptance tests for Linux and macOS</summary>

| Scenario | What the implementation must show |
| --- | --- |
| First list and later updates | Generate the first list from `box.toml` alone. Add a server unknown to the existing policy and generate again. A local server that uses a settings file and an environment variable sees the same values during listing and a live call, including after restart. |
| Offline startup | Try the documented `npx -y` server with an empty cache. Verify that Box blocks the registry connection, names the server, and preserves the prior list. Repeat with the server installed and readable, and verify listing succeeds. Update and check the [first-run instructions](../../user/mcp-policy.md#step-3-find-the-tool-and-argument-names). |
| Sandbox unavailable | Verify that no server process starts and the prior files stay intact if a required restriction cannot be enforced. |
| Home selection | Exercise each configuration row with a trusted read-only home and a harmless Git preference. Check Shell’s `$HOME`, Git’s lookup, the working directory, and effective file permissions. Include a missing or unreadable settings file. |
| Protecting shared settings | Check writable homes, parents, individual files, and alternate names. Verify rejection before launch. A write through Box must still fail when policy permits it, name the path, and leave the file intact. Repeat after a path replacement or retry. |
| Upgrade and rollback | Use the tutorial’s writable agent home and a profile found only in your home. Check the warning, the separate tool home, and rollback with `box_dir` inside and outside your home. Test both the `"~"` selector and a literal path. |

</details>
