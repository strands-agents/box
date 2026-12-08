# Choosing a home for local tools

**Status:** Proposal for Box Core. Implementation requires a separate decision.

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

## Put discovery inside the server's sandbox first

Use the live server's contained launcher and configuration to start local servers for standalone
discovery. Use the same program, arguments, working directory, environment, file permissions,
network and credential restrictions, and start authorization. Apply those controls before any
server code runs, on the initial start and each retry. If discovery cannot establish them,
stop before starting the server, identify it in the error, and leave the existing schemas in place.

Today, discovery can work with `box.toml` alone. Requiring permission to launch a local server
changes that command's contract and needs approval. For first-time discovery, the operator would
supply the configured policy file with a start rule that works with Box's built-in schema. The first run should work before
Box creates `box_dir`, the directory that holds its state. Use a fresh, isolated discovery context
with the configured policy. If that policy is missing, depends on unavailable history, or cannot
authorize the launch before the tool list exists, report the missing prerequisite. Do not weaken
the policy to make discovery run. Remote-only discovery keeps its existing prerequisites.
This repair can ship independently under today's operator-home default. Passing a different `HOME`
to the current host launcher would let a host process consume settings the agent can change.

## When a tool can inherit the agent's home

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

Before accepting a shared home, Box must establish that the agent and other untrusted workloads
cannot create, change, or replace its settings. Check effective write access to the directory,
its descendants (including individual files), and paths that could replace or redirect them.
Include direct and broker-mediated writes. Check the actual filesystem objects, including aliases,
and keep that protection in force through launch, later reads, and restart. A path-prefix test
or a one-time check of directory permissions is insufficient. When Box cannot establish this
protection, it must refuse the shared home. Reuse the file identities and protected paths Box
already enforces for its own state only where they cover the same operations. Verify that coverage
on each platform before changing the default. Selecting the same directory by another spelling,
including `"~"` when it resolves there, must give the same result. A separate absolute override
is an operator-selected trust decision. If that directory sits inside the agent's writable home,
Box must also reject it. Document that overrides used for privileged settings must be protected
from workload writes.

For example, the getting-started configuration grants the agent write access to its settings
directory. With the new default, adding a named tool with no home override would cause Box to
reject that configuration. An operator could keep those session files where they are and select
`env.HOME = "~"` for that tool if the operator's home is a separate, trusted directory.

## Compatibility and rollout

The [current decision](../decisions.md#home-is-the-operators-own-home-and-a-home-grants-no-reach)
uses the operator's home so local servers can find the operator's session. The second stage would
supersede that default for tools and local servers with a custom agent home. Get explicit approval
for the `box.toml` and process environment changes before implementation. Retaining today's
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
   including after restart. Test a first run without a prior state directory and a missing policy.
   If sandbox setup or start authorization fails, verify that no child starts and existing schema files retain their
   contents.
2. Give the agent a trusted read-only home with a harmless Git preference. Read `$HOME` with a Shell
   builtin and the preference with the named Git tool. Exercise each table row, including
   an absent or unreadable settings file. Inspect the selected home, working directory, and effective file permissions.
3. Try a shared home the agent can write, a writable ancestor, an individual writable settings
   file, and a second name for the same object. Verify rejection before any process starts.
   Check that a later path replacement or retry cannot make a tool consume mutable settings.
4. Start with the tutorial's writable agent home and an operator-only tool profile. Verify the
   advance diagnostic, the upgrade with a separate home, and rollback. Put `box_dir` both inside
   and outside the operator's home. Verify the selector and literal-path checks in each layout.
