# Choosing a home for local tools

**Status:** Design review for Box Core. The decision requested now is whether to sandbox local
server discovery with outbound network access disabled. Home inheritance is a direction for
separate review before implementation.

**Design owner:** Kevin Orellana. AI-assisted review draft, December 8, 2026.

Box can give an agent a separate settings folder through `[agent].env.HOME` in `box.toml`.
Strands Shell uses that folder. A named tool with no home setting uses the operator's home.
For example, Shell can report the agent's home in `$HOME` while a named Git tool misses a
preference stored only in that home's `.gitconfig`. Typing `git` in Shell also selects the named
tool when it is configured. Operators can already set the same absolute home on each tool at runtime. Every copy must be updated when the operator moves the agent's home.

A local Model Context Protocol (MCP) server provides tools through a child process. A second
problem affects `box policy generate-schema`, which starts the server to list those tools.
Today that command starts a host process with the operator's `HOME` and `PATH`. It drops the
server's declared environment. The list it generates can therefore disagree with a live server
that reads its settings from the configured home. Remote servers run on a different machine.

## First decision: sandbox local discovery

When an operator runs `box policy generate-schema`, Box should launch only the local servers in
that command's selected configuration and ask them to list their tools. Use the live server's
contained launcher, selected program, arguments, working directory, declared environment and
filesystem sandbox. Keep the existing operator-home default for a server that omits `env.HOME`.
For standalone discovery, deny outbound connections from the local server on every launch and
retry, including for servers configured for native network access during a live run. This mode
has no live gateway or policy engine to restrict destinations. Direct network access could let a
server send the contents of files it can read to an unapproved destination. If Box cannot enforce
the filesystem and network sandbox,
report the server name and stop before launching it. Never fall back to a host process.

This changes today's network behavior and needs approval before implementation. For example,
`npx -y @playwright/mcp` can download its package today. With an empty cache the proposed
sandbox would start `npx`, deny the registry connection, and fail discovery if the server cannot
provide its tool list. Show which server failed, explain that offline discovery disables network
access, and preserve existing schemas. A network-dependent server can still advertise its tools
during `box run` under the live network policy. Live discovery does not write the standalone
schema files. Matching `HOME` makes local settings lookup consistent. Network availability can
still affect the list a server advertises.

For standalone schema files, use an installed server that can list its tools offline. If switching
from `npx` changes the executable name or arguments, update the server's `command`, the matching
entry in the agent harness, and any policy rule that names the old launch command. An absolute
executable path requires stored record version 28 or newer. Follow the [executable selection and
rollback rules](../../user/mcp.md#select-an-executable-by-path). The implementation should update
the [MCP policy walkthrough](../../user/mcp-policy.md#step-3-find-the-tool-and-argument-names)
and verify its first-run instructions on an empty cache.

The operator's explicit command authorizes discovery. The live check that authorizes an agent
to start a server still applies to agent requests. Standalone discovery needs neither that agent
permission nor a prior schema, policy file, or existing Box state directory (`box_dir`). An
operator can generate the first schema or regenerate it after adding a server whose tools the
current policy does not yet know. Discovery lists tools without invoking them or borrowing
credentials from a running agent. Remote discovery keeps its current rules.

This first stage can ship under today's default. It can honor a server's explicitly declared
settings under the same sandbox as live execution. An operator who sets an explicit home is
responsible for trusting that directory, as at runtime today. The second stage below addresses
the additional risk of Box choosing a shared home automatically.

## Proposed direction for home inheritance

For a named tool or local server with no `env.HOME`, use the configured agent home by default
only if its settings can be trusted by that process. A tool can have credentials, network access,
or file access that the agent lacks. Its own sandbox still permits it to exercise those powers
when it reads instructions from a settings file. A shared home therefore needs an integrity check.

| Setting in the tool or local server's `box.toml` table | Proposed result |
| --- | --- |
| Omit `env.HOME` and omit the agent's home | Keep the existing operator-home default. |
| Omit `env.HOME` and configure the agent's home | Use that home if it passes the shared-home check. Otherwise reject the configuration and name the tool, the path, and the conflicting access. |
| Set `env.HOME` to an absolute path | Use the selected home after the existing Box state checks. Selecting the shared home explicitly must pass the same integrity check as inheriting it. |
| Set `env.HOME = "~"` | Select the operator's home. Only this exact value in a named tool or local server table has this new meaning. |

The operator must provision shared settings from a trusted source outside the workloads. For a
new shared home, use a clean directory. Files left by a previous workload stay untrusted after
its write permission is removed. Keep writable session data in a separate directory. Operators
who need an agent-writable home can select a separate, trusted home for each tool that needs one.

The operator owns the initial contents. Box is responsible for preventing subsequent writes from workloads in this box. The operator
protects these files from other boxes and host processes. The operator also controls any external
files a tool's settings choose to load, such as files included from Git configuration.

Box would enforce this rule when it loads the configuration and when a workload writes a file.

- When loading the configuration, check the resolved filesystem grants for every workload in this
  box. Refuse a shared home if any effective directory or individual file grant can create,
  modify, rename, or replace settings there. Include writable ancestors and aliases for the same
  file or directory. Read-only access to the home is expected. Recheck identities at each start.
- At runtime, add the selected shared home to Box's write protections for brokered file operations.
  Refuse writes and replacements before the effect, even if Shell or another broker client has a
  policy permit. Read permissions still come from policy. Show the protected home and affected
  workloads in the startup report. A refused operation identifies the protected path. This
  extends the [existing deny-only protections](../decisions.md#the-deny-only-floors-run-beneath-every-backend).

Box would check declared grants and enforce protected paths. It would never infer future writes
by inspecting the policy text. Protection must hold through later reads and restarts, including
when a path changes identity. If a backend cannot enforce it for the full server lifetime, refuse
the shared home. Another spelling of the same directory, including `"~"` when it resolves there,
must give the same result. Reject an absolute override inside the agent's writable home as well.
For other explicit homes the operator is responsible for choosing a trusted settings directory.

For example, the getting-started configuration grants the agent write access to its settings
directory. With the new default, adding a named tool with no home override would cause Box to
reject that configuration. An operator could keep those session files where they are and select
`env.HOME = "~"` for that tool if the operator's home is a separate, trusted directory.

## Compatibility and rollout

The [current decision](../decisions.md#home-is-the-operators-own-home-and-a-home-grants-no-reach)
uses the operator's home so local servers can find the operator's session. The second stage would
supersede that default for tools and local servers with a custom agent home. Review the discovery
change first. Before proceeding with inheritance, identify a real deployment where repeating an
absolute path causes a problem. The Git example demonstrates lookup behavior only. Get separate
approval for the `box.toml`, process environment, and new write protections before implementing
that stage. Retaining today's
default and documenting the absolute-path override remains an option if the safety condition
rules out the use cases that motivate inheritance. If either platform cannot protect a shared
home, ship discovery on its own and keep the current default on both platforms.

The absolute override can express sharing on one machine, but cannot always select the operator’s
home. Box rejects an absolute path that encloses `box_dir`. This is why the proposal adds a selector.

Ship the operator-home selector and an advance diagnostic while the old default still applies.
For each affected tool or server, name the old home, proposed home, and how to keep its settings.
A file grant such as `read = ["~/.aws"]` continues to point at the operator's folder. A tool whose `HOME` moves may stop finding its
profile even with that grant. Choose `env.HOME = "~"` on the tool to retain the old lookup.
Before the upgrade, preserve a matching configuration and Box state directory. For rollback,
restore that pair, or remove the selector and write a compatible stored record with the newer
binary before switching. Verify that the older binary can read both the record and policy
history. Editing `box.toml` alone cannot update a record.
[Stored configuration and rollback](../../user/native-filesystem-policy.md#stored-configuration-and-rollback).

Box would leave files in place. Choosing a home grants no file access and does not move the
workspace. Absolute homes must still pass the existing checks for Box's state directory,
`box_dir`. The operator-home selector preserves today's default even when that directory is
below the operator's home. Remote servers and the agent's own home syntax keep their existing rules.

## Acceptance tests for implementation

1. On Linux and macOS, use a harmless server whose tool list depends on a settings file and a
   declared environment variable. Verify the tool list and a live call read the same values,
   including after restart. Generate the first schema with `box.toml` alone, then add a second
   server and regenerate with an existing policy that names the first server’s tools. If the
   sandbox or a required restriction is unavailable, verify that no child starts and the prior
   schema files retain their contents. With an empty package cache, try the documented `npx -y`
   server and verify the registry connection is denied and discovery reports the server by name.
   Repeat with the same server preinstalled and available under its file grants. Verify its
   local tool list succeeds.
2. Give the agent a trusted read-only home with a harmless Git preference. Read `$HOME` with a Shell
   builtin and the preference with the named Git tool. Exercise each table row, including
   an absent or unreadable settings file. Inspect the selected home, working directory, and effective file permissions.
3. Try a shared home the agent can write, a writable ancestor, an individual writable settings
   file, and a second name for the same object. Verify rejection before any process starts.
   Permit a brokered write in policy and verify that the protected-home check refuses it, names
   the path, and leaves the file intact. Check that a later replacement or retry cannot make
   a tool consume mutable settings.
4. Start with the tutorial's writable agent home and an operator-only tool profile. Verify the
   advance diagnostic, the upgrade with a separate home, and rollback. Put `box_dir` both inside
   and outside the operator's home. Verify the selector and literal-path checks in each layout.
