# Use the agent's home for local tools

**Status:** Proposed for Box Core, December 8, 2026

**Author:** Kevin Orellana (AI-assisted draft)

## Why change the default?

An operator can set `env.HOME` in the `[agent]` table of `box.toml` to give the agent its own
settings directory. Strands Shell sees the agent's home. Today, a named tool or a local Model
Context Protocol (MCP) server with no home setting receives the operator's home. A shell command
and a named tool can therefore look for the same settings file in different directories. The
standalone `policy generate-schema` command also uses the operator's home when it starts a local
server to list its tools, even if the server has an explicit home.

## How Box would choose the home

Give named tools and local servers the agent's configured home by default. The operator could
choose a different home for a single process in its `[tool.<name>]` or `[mcp.<name>]` table.

| Setting on the tool or local server | Home the process would receive |
| --- | --- |
| Omit `env.HOME` | The agent's configured home. If the agent also omits `env.HOME`, both use the operator's home. |
| Set `env.HOME` to an absolute path | The specified directory, after Box applies its existing checks for a declared home. |
| Set `env.HOME = "~"` | The operator's home on this machine. The exact value `"~"` is proposed syntax for this choice. |

For example, if the operator sets the agent's home to `/home/alex/agent`, a tool with no override
would look for home-relative settings there. A local server with `env.HOME = "~"` would still
look in `/home/alex`, assuming that is the operator's home. Remote servers choose their home on
the remote machine.

### Discovery and execution

Box would resolve each process's home from the trusted configuration when it loads `box.toml`.
Standalone discovery and normal execution would use the same rule, including when Box restarts
a server or retries discovery. A server that chooses its tools from a settings file would look
in the same directory when it lists tools and when the agent calls one. Discovery must apply
the server's file permissions before the server reads those settings.
[How Box discovers local server tools](../mcp-discovery.md#a-stdio-server)

### File permissions

Choosing a home grants no file access. Each process keeps its own file permissions, working
directory, and other environment settings. Filesystem permission lists still interpret `~` as
the operator's home. If a tool relies on settings that only the operator should control, keep
those settings outside the directories the agent can write.
[Current home and file-access rules](../containment.md#the-process-specification)

## Upgrading existing configurations

Ship the default and override together. A tool that relies on settings in the operator's home
could start with fresh settings or write new files under the agent's home. Box would leave the
existing files in place. To keep the old lookup for one tool, select `"~"` when upgrading.
Remove that selector before rolling back to a version that requires an absolute path.

The existing absolute-path override cannot preserve the old behavior on every machine. Box
rejects an explicit home inside or enclosing `box_dir`, the configured directory for Box's state.
The proposed `"~"` selector would use today's operator-home default even when `box_dir` is below
it. Box would continue to protect its state and apply its existing checks to literal paths.

## Checks before implementation ships

1. On Linux and macOS, exercise all three table rows with both a default and a custom agent home.
   Read the actual `HOME` in the named tool and local server. Check that Shell still sees the agent's home.
2. Put distinct, readable settings in the two homes. Check which tools the local server advertises
   during standalone discovery and which settings it reads on a live call. Repeat after a restart.
3. Check a missing settings file and one the process lacks permission to read. Verify that the
   home selection grants no additional access and leaves other environment variables and the working directory intact.
4. Put `box_dir` first inside and then outside the operator's home. Verify that the proposed
   selector preserves the old lookup in both layouts and that explicit paths retain their existing checks.
