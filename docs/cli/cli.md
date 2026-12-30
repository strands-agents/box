# box command reference

This page lists every `box` command, its flags, and the output you use. `box <command> --help`, or
`box help <command>`, prints the same flags in short form. For what profiles, packs, and policies
are, see [How Box works](how-box-works.md).

```sh
box run claude
```

## Commands

| Command | Use it to |
| --- | --- |
| [`box run`](#box-run) | Start an agent in a box, in the current folder. |
| [`box profile create`](#box-profile-create) | Make a profile for an agent. |
| [`box profile edit`](#box-profile-edit) | Change the answers you gave when you made a profile. |
| [`box profile show`](#box-profile-show) | Check what a run will get, before you run it. |
| [`box profile list`](#box-profile-list) | See your profiles, and the starters you can make one from. |
| [`box profile clean`](#box-profile-clean) | Remove the boxes a profile owns. |
| [`box profile reset`](#box-profile-reset) | Start a profile's agent fresh, without its settings and sessions. |
| [`box profile delete`](#box-profile-delete) | Delete a profile, with its boxes and storage. |
| [`box runs list`](#box-runs-list) | Find an earlier run and its box ID. |
| [`box runs history`](#box-runs-history) | See what the box allowed and denied in a run. |
| [`box explain`](#box-explain) | Look up the code in a Box message, and what to do about it. |
| [`box feedback`](#box-feedback) | Review the reports your agent drafted about trouble with Box, and send the ones you approve. |
| [`box telemetry`](#box-telemetry) | Turn usage telemetry on or off. |
| [`box help agent`](#box-help-agent) | Give a coding agent on your host the guide to make or change a profile. |

The [environment variables](#environment-variables) and [exit status](#exit-status) are at the end.

## box run

Start an agent in a box. It works on the project in the folder you run it from, and each run gets
a box of its own, so you can run one profile in several terminals at once.

```sh
cd ~/src/my-app
box run claude
```

Set up the model's sign-in in the same shell first, such as your AWS credentials or a key.
`box profile create` told you which when you made the profile.

```text
box run [<profile>] [--box-id <box ID>] [--no-ask] [--banner | --no-banner] [-- <agent arguments>...]
```

| Flag | What it does |
| --- | --- |
| `<profile>` | The profile to run: a name, or the path of a profile file, such as `../box/profile.toml` ([Run a profile file](#run-a-profile-file)). Leave it out at a terminal to pick one. If you have no profile with that name but `box` has a starter for it, such as `claude`, `box` makes the profile first. |
| `--box-id <box ID>` | Run in an earlier run's box, so rules that count over time keep counting ([Run in the same box again](#run-in-the-same-box-again)). |
| `--no-ask` | Run a profile file by its path without asking first, for a script or CI where you trust it ([Run a profile file](#run-a-profile-file)). |
| `--no-banner` | Give the agent the whole terminal, without the [activity banner](#the-activity-banner). |
| `--banner` | Show the banner, even when the profile or `~/.strands/box/config.toml` turns it off. |
| `-- <agent arguments>` | Pass the rest of the line to the agent. `box run claude -- --continue` continues Claude Code's last conversation. |

If an earlier box could write a file that this run uses, such as a script it runs or the profile file
itself, `box` names the file and asks before it starts. Without a terminal it stops, unless you
already said yes to these contents ([An earlier box could write a file this run uses](troubleshooting.md#an-earlier-box-could-write-a-file-this-run-uses)).

Once the terminal session starts, with or without the banner, `box` shows recent Box errors on exit,
then a short summary of the run:

```text
box: run b-5b8e3d70c92f14ab ended
  startup disclosure · 0 more messages
  log      /Users/you/.strands/box/r/b-5b8e3d70c92f14ab/box.log
  history  box runs history b-5b8e3d70c92f14ab
  reuse    box run claude --box-id b-5b8e3d70c92f14ab
  explain  box explain B0102
```

Box Core's startup disclosure, which names every grant the box gives the agent and its tools, is in
the [log](files.md#profile-storage-and-runs). The messages are the other Box lines in the log that
the summary didn't show. The `explain` line appears when an error it showed has a code, and names
the last one ([`box explain`](#box-explain)). A new run that fails before its box starts shows only
the errors, then that command:

```text
box: recent log output
  strands-box: error[B0102]: `[agent]` filesystem entry "/Users/you/.kiro-runtime" is refused: /Users/you/.kiro-runtime is not there
box: to see what to do, run: box explain B0102
```

If input or output is redirected, including stderr, or `TERM=dumb`, `box` prints the box ID and
these commands at startup:

```text
box: running profile claude with box ID b-5b8e3d70c92f14ab (records: /Users/you/.strands/box/r/b-5b8e3d70c92f14ab/records.jsonl)
box: to reuse this box run: box run claude --box-id b-5b8e3d70c92f14ab
box: policy history: box runs history b-5b8e3d70c92f14ab
```

The `box:` lines before these are notes about something the run leaves out, such as
`box: skipped tool pnpm (@box/pnpm): pnpm is not on PATH`. [`box profile show`](#box-profile-show)
prints the same notes, with `!`, before you run.

The agent reads and writes a redirected file through a pipe, and needs no grant for it. See
[redirected input and output](../user/config.md#redirected-input-and-output).

### The activity banner

While the agent runs, a one-line banner below it shows the profile, your project, and what the
box just allowed or denied. A new denial stays highlighted for five seconds.

| Press | To |
| --- | --- |
| **Ctrl+]** | Open or close the banner's full view, with the latest denials and operations. |
| **Ctrl+Alt+R** | Apply a policy edit you just saved, without restarting the agent. The banner says **UPDATE READY** when one is waiting. |
| **Ctrl+\\** | Turn policy off or on, without restarting the agent. [What a box does not protect](limitations.md#before-turning-permission-prompts-off) says what policy off still limits. |

Click **Config File** or **Policy File** in the banner to copy that file's path. An edit to a
folder or a program the agent can use takes effect on the next run.

The full view's table shortens long reasons and shows only the latest rows. Its bottom edge shows
the [`box runs history`](#box-runs-history) command for this run, which lists every decision in
full, even while the run goes on. Click the command to copy it, and run it in another terminal.
When `BOX_HOME` moves the box home, the command starts with `BOX_HOME=<path>`, so it works in a
terminal that doesn't set it.

The banner's display doesn't pass through clipboard reads or terminal graphics, so turn it off for
an agent that needs them: add `--no-banner` for one run, set
[`[banner] enabled = false`](profiles-reference.md#what-a-profile-holds) in a profile for its
runs, or set it in [`config.toml`](config.md#banner) for every profile.

### Run a profile file

A project can keep its profile beside its source. Give `box run` the file's path: a value that
holds `/` or ends in `.toml` is a path.

```sh
cd ~/src/my-agent/app
box run ../box/profile.toml
```

The file names its profile in a `[profile]` table:

```toml
packs = ["@box/base", "@box/bedrock"]

[profile]
name = "weather-agent"
```

Keep the file, and its `policies` files, where the agent can't change them: outside the project you
run in, or in the project's `.box` folder, and outside every write grant. `box` also refuses a file
in `~/.strands/box/storage` or `~/.strands/box/r`, where agents and tools keep files of their own.
With `BOX_HOME` set, it checks those two folders in both places. The profile can't use a link that
can have come with its project, because its text doesn't show where the link leads.

The file can list a [plugin](plugins.md), but it can't declare a secret source of its own, and [the plugin reference](plugins-reference.md#a-profile-file-that-runs-by-its-path) says which plugins it can list and which of their inputs it can set. It still chooses which secret goes to which host ([Packs get the same trust as the profile](limitations.md#packs-get-the-same-trust-as-the-profile)).

`box` asks before it runs a profile file by its path, and asks again when the file, one of its `policies` files, or a hooks or MCP settings file that came with it changes ([A profile file needs your yes](troubleshooting.md#a-profile-file-needs-your-yes)). Without a terminal, such as in CI, a run of a version that you haven't said yes to stops. If you trust the file, add `--no-ask`:

```sh
box run --no-ask ../box/profile.toml
```

`box` doesn't remember `--no-ask` as a yes, so the next run at a terminal still asks. The run still stops for [a file that an earlier box could write](troubleshooting.md#an-earlier-box-could-write-a-file-this-run-uses), unless you said yes to its contents. For a scheduled job on your own machine, leave it out: say yes once at a terminal, and the job runs until a file changes.

### Run in the same box again

Each run gets a new box, so a rule such as "at most 50 model calls an hour" starts counting from
zero. To keep counting, pass the box ID of an earlier run of the same profile, from the run's
output or [`box runs list`](#box-runs-list). A box ID doesn't name its profile, so match the
`PROFILE` column before you copy the `BOX ID`:

```sh
box run claude --box-id b-5b8e3d70c92f14ab
```

This doesn't resume the agent's conversation. To do that too, pass the agent's own flag, such as
`-- --resume <session ID>` for Claude Code. Only one run can use a box ID at a time. A box ID also
works from another project: its history counts across both, and the run gets the files of the
folder you run it from.

## box profile create

Make a [profile](profiles.md) for an agent. `box` asks a few questions, such as the model
provider's region and which policy the agent starts with, and writes the profile to
`~/.strands/box/profiles/<name>/`.

```sh
box profile create claude --with claude,bedrock
```

```text
box profile create [<name>] [--with <packs>] [--option <name>=<value>]... [--policy <policy>]
    [--tools <list>] [--force]
```

| Flag | What it does |
| --- | --- |
| `<name>` | The profile name: 1 to 64 letters, digits, `.`, `_`, and `-`, not starting with `.` or `-`, not ending in `.toml`, and not `base` or `box`. When it's a starter's name, such as `claude`, that starter asks what the profile needs. Leave it out at a terminal to pick an agent. |
| `--with <packs>` | The starter and packs to use, separated by commas, such as `claude,bedrock`. A short name such as `claude` means your own starter or pack of that name when you have one, else the one that comes with `box`. Write `@box/claude` for the one that comes with `box`. |
| `--option <name>=<value>` | Answer a question ahead of time, such as `--option bedrock.region=us-east-1`. Repeat it for more. |
| `--policy <policy>` | The policy the agent starts with, such as `open` or `scoped` ([Pick the agent's policy](starters.md#pick-the-agents-policy)). |
| `--tools <list>` | The toolchains the agent can use, such as `git,cargo`. Without it, a profile gets `cargo`, `git`, `node`, `npm`, `pnpm`, and `yarn`, and a run skips any your machine doesn't have. |
| `--force` | Replace a profile that already exists. Your edits to `profile.toml` and `policy.dw` are lost, and `policies` lists only `policy.dw` again, so put back any rule file you added and any `[agent] command` you wrote. |

[Starters](starters.md#create-a-profile) walks through the questions, and
[Answer the questions without a prompt](starters.md#answer-the-questions-without-a-prompt) shows a
command for a script.

## box profile edit

Change the answers you gave when you made a profile. `box` asks the questions again, with your
saved answers picked, and keeps your other edits to `profile.toml`.

```sh
box profile edit claude
```

```text
box profile edit <name>
```

| Flag | What it does |
| --- | --- |
| `<name>` | The profile to change. |

## box profile show

Check what a run will get, before you run it: the packs, each option and where its value came
from, and notes about anything the run leaves out. Run it in your project folder, not your home folder, because some values
depend on the folder you're in. It starts no box and changes nothing in storage.

```sh
cd ~/src/my-app
box profile show claude
```

```text
box profile show <profile> [--full] [--format <text|json>]
```

| Flag | What it does |
| --- | --- |
| `<profile>` | The profile to check: a name, or the path of a profile file. |
| `--full` | Also print the whole configuration and policy the run gets. It includes any key your profile passes to an MCP server, so be careful where you paste it. |
| `--format <text\|json>` | Print the text report, or the same report as one JSON document ([JSON output](#json-output)). |

Example output, shortened:

```text
box: Profile claude

✓ Resolves for this directory
  packs     @box/claude 1, @box/base 1, @box/bedrock 1, @box/git 1, @box/pnpm 1
  policies  policy.dw
  storage   /Users/you/.strands/box/storage/claude/default
  project   read and write

Options
  claude.host              "bedrock"  (your profile)
  bedrock.region           "us-east-1"  (your profile)
  ...
  ! skipped tool pnpm (@box/pnpm): pnpm is not on PATH
  copy ~/.claude/CLAUDE.md -> agent/config/CLAUDE.md (will copy)
  mcp      fetch declared from ~/.claude.json
```

A line that starts with `!` is a note: the run goes on without what it names, and the note says
why. Each option shows its source: `your profile`, `default`, `env:<NAME>` for a variable in your
shell, or `search` for a program `box` found. A profile that lists a
[plugin](plugins.md) also gets a `plugins` line. Each secret source, from a plugin or the profile, gets a `source` line: its scheme, such as `op://`, the program that runs on your machine, outside the box, and the plugin that declares it, or `your profile`. A `copy` line is a file of yours that comes into the
profile's storage, and [Copy status](packs-reference.md#copy-status) explains each status.

### JSON output

With `--format json`, standard output holds one JSON document on one line and nothing else. An
error goes to standard error as `box: error: <reason>`, with status `1`, and standard output stays
empty.

```sh
box profile show claude --format json --full
```

```text
{"profile":"claude","packs":[{"name":"@box/claude","version":"1"},...],"policies":["policy.dw"],"storage":"/Users/you/.strands/box/storage/claude/default","project":{"access":"write"},"inputs":[{"name":"agent.skip-permissions","value":"false","source":"default"},...],...,"box_toml":{"name":"claude-preview","box_dir":"/Users/you/.strands/box/r/claude-preview/box","policy":"policy.dw",...},"policy":"..."}
```

The document holds what the text report prints, and `--full` adds `box_toml` and `policy`.

| Key | What it holds |
| --- | --- |
| `profile` | The profile name, as you typed it. |
| `packs` | `name` and `version` of each pack on the `packs` line, in the same order. |
| `plugins` | `name` and `version` of each plugin on the `plugins` line, in the same order. |
| `sources` | `scheme` (such as `op`), `program`, and `plugin` of each `source` line. `plugin` is `null` for a source that your profile declares. |
| `policies` | Each file on the `policies` line. |
| `storage` | The `storage` folder. |
| `project` | `access` from `[project]`: `none`, `read`, or `write`. It's `null` when the profile has no `[project]`. |
| `inputs` | `name`, `value`, and `source` of each option and variable. |
| `skipped` | `tool` (the toolchain and its pack) and `reason` of each `skipped tool` line. |
| `dropped` | `tool` and `path` of each folder or helper program that a toolchain's pack names and this machine lacks. |
| `limits_ignored` | The text after `ignored` on the line for the `[limits] workload.*` caps that this platform leaves out, such as `[limits] workload.memory: only Linux caps a box's processes, memory, and CPU`. It's `null` on Linux, or when the profile sets no cap. |
| `open_routes` | `route` and `destinations` (a list of its hosts) of each `route` line. |
| `copies` | `source`, `target`, and `action` (such as `will copy`) of each `copy` line. |
| `links` | `link` and `action` of each `link` line. |
| `parts` | `what` (`keeps`, `drops`, `missing`, `sets`, or `fills`), `target`, and `names` (a list with each name as a list of keys, as in a `keep` entry, such as `[["env", "GITHUB_TOKEN"], ["model"]]`). |
| `mcp.unstarted` | `server` and `reason` of each `no permit to start MCP server` line. |
| `mcp.servers` | `server`, `file`, and `detail` (the end of the `mcp` line, such as `, with the key in GITHUB_TOKEN`, or empty). |
| `mcp.dropped` | `variable`, `server`, `file`, and `reason` of each variable that an MCP server goes without. |
| `mcp.unchecked` | `variable`, `server`, and `file` of each `did not check` line: a variable of a declared MCP server whose value opens as options do, which `box` doesn't read. |
| `mcp.path_dropped` | The text after `dropped` for each folder on your `PATH` that isn't a full path. |
| `mcp.skipped` | `server`, `file`, and `reason` of each `no automatic MCP declaration for` line. |
| `mcp.unread` | `file` and `reason` of each `did not read` line. |
| `warnings` | Each `warning`, in Box Core's words. |
| `box_toml` | Only with `--full`. The `box.toml` as a JSON object, with its keys in the order of the file. A TOML date or time is a string. |
| `policy` | Only with `--full`. The `policy.dw` text. |

## box profile list

See your profiles and their packs, and the starters you can make a profile from.

```text
box profile list
```

It takes no flags.

```text
box: Profiles

  claude
    packs @box/claude, @box/bedrock, @box/cargo, @box/git, @box/node, @box/npm, @box/pnpm, @box/yarn

Starters:
  claude  Claude Code
  codex   Codex
  kiro    Kiro CLI
  pi      pi
```

A profile that `box` can't read shows `! invalid:` and the reason. The list doesn't read the packs,
so check a profile with [`box profile show`](#box-profile-show) before you run it.

## box profile clean

Remove the boxes of one or more profiles' earlier runs, and their records. A run's box stays after
the agent exits, so this clears out a profile's old runs. `box` asks first, and removes nothing
while one of those boxes is still running. The profiles and their storage stay, so the agent keeps
its settings and sessions.

```sh
box profile clean claude
```

```text
box profile clean <name>... [--no-ask]
box profile clean <name> --box-id <box ID> [--no-ask]
box profile clean --all [--no-ask]
```

| Flag | What it does |
| --- | --- |
| `<name>...` | The profiles whose boxes to remove. |
| `--box-id <box ID>` | Remove only this box, from [`box runs list claude`](#box-runs-list). Name exactly one profile, the one the box belongs to. |
| `--all` | Remove every box, of every profile. |
| `--no-ask` | Remove without asking, for a script. |

```text
Remove 2 boxes of profile claude, and their records? [y/N] y
box: removed 2 boxes of profile claude
```

To remove one stopped box while another box of the same profile is still running, name it:

```text
$ box profile clean claude --box-id b-5b8e3d70c92f14ab
Remove box b-5b8e3d70c92f14ab of profile claude, and its records? [y/N] y
box: removed box b-5b8e3d70c92f14ab of profile claude
```

`box` refuses a box that belongs to another profile, and a box that is still running.

## box profile reset

Start a profile's agent fresh. `box` deletes the profile's storage: the agent's settings, sessions,
and memory that every run of the profile shares. The profile and its boxes stay. `box` asks first.

```sh
box profile reset claude
```

```text
Delete the storage of profile claude? The agent loses its settings and sessions. The profile and its boxes stay. [y/N] y
box: deleted the storage of profile claude
```

```text
box profile reset <name>... [--no-ask]
box profile reset --all [--no-ask]
```

| Flag | What it does |
| --- | --- |
| `<name>...` | The profiles whose storage to delete. |
| `--all` | Delete the storage of every profile. |
| `--no-ask` | Delete without asking, for a script. |

The next run of the profile copies your files into storage again, as on its first run, and the
agent starts with no sessions. It may ask you to sign in again. If the profile has no storage,
`box` prints `box: no storage found for profile claude`. If one of its boxes is still running,
`box` deletes nothing and names the box. Exit that box, then run the command again.

## box profile delete

Delete profiles you no longer need, with the boxes they own and their storage. `box` asks first,
and names what it will delete.

```sh
box profile delete claude
```

```text
Delete profile claude, with 2 boxes and its storage? [y/N] y
box: deleted profile claude, with 2 boxes and its storage
```

```text
box profile delete <name>... [--no-ask]
box profile delete --all [--no-ask]
```

| Flag | What it does |
| --- | --- |
| `<name>...` | The profiles to delete. |
| `--all` | Delete every profile, every box, and all storage. |
| `--no-ask` | Delete without asking, for a script. |

Nothing of the profile is left, so a new profile with the same name starts from the beginning:
`box profile create` asks its questions again, and its first run is like the first run of any
profile. A profile file of yours stays where it is; `box` deletes only what it keeps in `~/.strands/box`.
If one of the boxes is still running, `box` deletes nothing and names the box. Exit that box, then
run the command again.

### Which command to use

| Command | Deletes | Keeps | The next run |
| --- | --- | --- | --- |
| [`box profile clean`](#box-profile-clean) | The profile's boxes | The profile and its storage | Starts in a new box, with the agent's settings and sessions as before. |
| `box profile reset` | The profile's storage | The profile and its boxes | Starts the agent fresh: no sessions, and your files copied in again. |
| `box profile delete` | The profile, its boxes, and its storage | Nothing | Needs a new profile. `box profile create` asks its questions again. |

## box runs list

Find an earlier run and its box ID, to run in the same box again or to read its history.

```sh
box runs list
```

```text
box runs list [<profile>] [--format json]
```

| Flag | What it does |
| --- | --- |
| `<profile>` | Show only this profile's runs: the same boxes that [`box profile clean`](#box-profile-clean) removes for it. For a profile file, give the name in its `[profile]` table. |
| `--format json` | Print one JSON array, for a script. Each object has `profile`, `updated`, and `id`. `updated` keeps its nanoseconds. |

```text
PROFILE	UPDATED (UTC)	BOX ID
claude	2026-11-11T21:50:13Z	b-5b8e3d70c92f14ab
claude	2026-11-11T21:50:12Z	b-287e61a2d05c93b7
```

The most recently updated run comes first. The list holds runs that are still going and runs that
have finished.

## box runs history

See what the box allowed and denied in a run. Use the box ID that `box run` printed, or find it
with [`box runs list`](#box-runs-list).

```sh
box runs history b-5b8e3d70c92f14ab --deny
```

```text
box runs history <box ID> [--deny | --would-deny] [--action <action>] [--resource <text>]
    [--since <time>] [--tail <count>] [--format json]
```

| Flag | What it does |
| --- | --- |
| `--deny` | Show only what the box denied. |
| `--would-deny` | Show only what your policy would deny but the box let through. |
| `--action <action>` | Show one kind of operation, such as `fs:read` or `net:connect`, or `policy` for the policy rows. |
| `--resource <text>` | Show operations whose file or host contains this text, such as `/private` or `github.com`. |
| `--since <time>` | Show operations at or after a time, such as `2026-11-11T12:26:41Z`. |
| `--tail <count>` | Show only the last `count` matches. |
| `--format json` | Print one JSON array, for a script. Each object has `time`, `result`, `enforced`, `action`, `resource`, `rule`, and `reason`. `time` keeps its nanoseconds. |

```text
TIME (UTC)	RESULT	ACTION	RESOURCE	RULE	REASON
2026-11-11T12:26:41Z	deny	fs:read	/private/file	<default-deny>	no permit matched
```

The `RULE` column names the rule that decided, by its `@id`
([Generated policy](policies-reference.md#generated-policy) lists the ones `box` writes).

The history also has a `policy` row each time the box installs a policy or refuses one, such as when
you turn policy off or on, or apply a policy edit. Its `RESULT` is `installed` or `refused`, and its
`RESOURCE` is `policy.dw`, or `policy off` while policy is off. While policy is off, the forbids
`box` writes for every box still apply, and every other operation is a `permit` by rule
`policy_off`.

```text
TIME (UTC)	RESULT	ACTION	RESOURCE	RULE	REASON
2026-11-11T12:30:02Z	installed	policy	policy off	-	-
2026-11-11T12:31:40Z	installed	policy	policy.dw	-	-
```

## box explain

Look up the code in a Box message, such as `P0201` in
`policy: warning[P0201]: dogwood evaluation failed: ...; denying`. The explanation comes with your
installed `box`, so it works offline and matches your version.

```console
$ box explain P0201
P0201: policy warning

A rule errored while it decided a request, so the request was denied.

What to do:
  Read the reason in the text, and correct the rule. The agent receives the
  denial `because the request could not be evaluated.`, as how a denial reads
  (https://github.com/strands-agents/box/blob/v0.1.12/docs/user/policy.md#how-a-denial-reads)
  describes.

More: https://github.com/strands-agents/box/blob/v0.1.12/docs/user/message-codes.md#p02
```

```text
box explain <code> [--format json]
```

| Flag | What it does |
| --- | --- |
| `<code>` | The code: a letter and four digits. Case doesn't matter. |
| `--format json` | Print one JSON object, for a script or an agent. It has `code`, `source`, `severity`, `meaning`, `what_to_do`, and `docs`. `what_to_do` is Markdown with full links. |

A code your `box` doesn't know exits with `1`, since a newer `box` may know it. Box's [message codes](../user/message-codes.md) list every
code.

## box feedback

Review the reports your agent drafted about trouble with Box, and send the ones you approve. The
packs that come with `box` do not ask their agent to draft reports yet, so a draft appears only
when you ask your agent to write one. The drafts wait on your machine. When a run ends,
`box run` prints at most one of these three lines, and most runs print none:

```text
box: Box blocked your agent, and it drafted a report; review it with: box feedback
box: 5 feedback drafts are waiting; review them with: box feedback
box: 1 feedback draft is deleted within a day; review it with: box feedback
```

The first line comes when a report from this run says the agent could not get past the problem.
The second comes each time the number of drafts waiting reaches 5, 10, and so on. The third comes
once for a draft, in the last day before `box` deletes it. A run also tells you when it deletes a
draft that waited too long, removes a file from the agent's folder that is not a report, leaves a
file there that is not valid JSON, or cannot queue the reports.

Nothing is sent until you run `box feedback send` and answer yes.
[Feedback reports](../../FEEDBACK.md) says what a report holds and what `box` adds to it.

To report a problem or an idea yourself, open an
[issue](https://github.com/strands-agents/box/issues/new/choose).

```sh
box feedback
```

```text
claude · ~/code/shop · b-5b8e3d70c92f14ab · 2 hours ago
  1  refusal           no          wget refused by default-deny policy
  2  tool_differs      workaround  Box curl rejects --retry  (seen 3 times)

claude · ~/code/api · b-287e61a2d05c93b7 · 5 minutes ago
  3  missing_guidance  workaround  rg is unavailable in this box
```

The list puts the drafts of one run together, under a line with the run's profile, project folder,
and box ID, and how long ago the agent wrote the first of them. Each row has the draft's number,
its kind, whether the agent got past the problem, and its title.

```text
box feedback [list | show <number> | edit <number> | discard <number> [--no-ask] | send [<number>]]
```

| Command | What it does |
| --- | --- |
| `list` | List the drafts that are waiting, by the run they came from. `box feedback` alone does the same. |
| `show <number>` | Print one draft, then exactly what `send` would send. For a draft that `send` would refuse, it prints the draft and the reason. |
| `edit <number>` | Open the draft in `$VISUAL`, or else `$EDITOR`. A change is kept only when it passes the report's limits; otherwise `box` names the field and leaves the draft as it was. `box` also saves nothing when the draft was discarded, sent, or changed while the editor was open, and says so. |
| `discard <number>` | Name the draft's title, ask, and delete the draft on a yes. `--no-ask` deletes it without the question; without a terminal, `discard` needs it. |
| `send <number>` | Print exactly what will be sent, ask, and send it on a yes. Its input and its output must both be a terminal. |
| `send` | Go through every draft in turn. For each, print exactly what will be sent, then send it (`y`), keep it (`n`), discard it (`d`), or stop (`q`). It ends with a count of each. |

A draft marked `(seen 3 times)` stands for three reports of one problem: when the agent drafts a
report whose kind and message match one that is waiting, `box` adds to its count, and it drops a
repeat of a report you already sent. An edit does not change which problem a draft stands for. The
count is sent with the report.

A draft marked `(needs an edit)` broke one of the report's limits, such as a title over 80
characters. `show` names the limit, and `send` refuses the draft until `edit` fixes it.

`<number>` is the draft's number in the list, and the numbers run through every run. The numbers change when a draft is sent or
discarded, or when a run ends and queues another, so `send` shows the whole report before it asks
and `discard` names the draft's title.

`box` deletes a draft that waits too long, and says so.
[Where Box keeps its files](files.md#profile-storage-and-runs) says how long it keeps a draft and
the copy of a sent report.

`send` posts the report to the address in `BOX_FEEDBACK_ENDPOINT`, and stops when that is not
set. When the service takes the report, the draft moves from `feedback/drafts/` to `feedback/sent/` in your Box folder, with
the ID the service gave it. When it refuses the report or can't be reached, `box` says why, keeps the
draft, and exits with `1`. When the connection ends or the wait runs out before the service
answers, `box` says that delivery is unconfirmed: the service may have the report, so sending the
draft again may create a duplicate. If the service took the report and the draft can't be moved, `box`
says that the report was sent and gives its ID; discard that draft, so that you don't send it
twice. `send` with no number stops there, and keeps the drafts it had not yet
shown. A report over 8192 bytes is not sent: `show` prints the draft and its size, so shorten it
with `edit`.

### Have your agent draft a report

Each run has a folder of its own for its agent's reports: `box-feedback-<box ID>` in the agent's
temporary folder. For the agent packs that come with `box`, that temporary folder is
`~/.strands/box/storage/<profile>/default/agent/tmp`. `box run` prints the box ID when the run
starts, makes the folder, and puts its path in the agent's `BOX_FEEDBACK_DIR` variable.

Ask your agent to write one JSON file into that folder, with the fields that
[Feedback reports](../../FEEDBACK.md#what-a-report-holds) lists, and to use its file tool. A
command in the box's shell does not have the agent's variables, so name the folder for an agent
that cannot read `BOX_FEEDBACK_DIR` itself. The run's folder is the one whose name ends with
the box ID that `box run` printed. Another folder there belongs to another box of the profile:
one that is running, or one that `box` could not end, as when it is killed outright. A run reads
no folder but its own, so reports in a folder that was left are queued only when that box runs
again, with `box run <profile> --box-id <box ID>`. [`box profile clean`](#box-profile-clean)
removes the box, and after it nothing queues those reports or removes the folder.

```json
{"kind": "tool_differs", "unblocked": "workaround", "title": "Box curl rejects --retry",
 "goal": "fetch a page", "tried": "curl --retry 3 https://example.com",
 "box_output": "curl: invalid option '--retry'"}
```

A file that is not valid JSON is not queued. It stays in the run's folder, and when the run ends,
`box run` says how many such files it left, the folder they are in, and the command that queues
them:

```text
box: left 1 feedback file(s) from the agent in /Users/you/.strands/box/storage/claude/default/agent/tmp/box-feedback-b-5b8e3d70c92f14ab: not valid JSON; fix them, then to queue them run: box run claude --box-id b-5b8e3d70c92f14ab
```

The file holds text that the agent wrote and that `box` has not cleaned, so open it in an editor.
Fix it, and check that it parses before you run that command, for example with
`python3 -m json.tool <file>`: that run removes a file that still does not parse. Then look in
`box feedback`, because the run prints nothing when it queues the file. The folder stays until
that box runs again, even if you delete the file.

## box telemetry

Turn usage telemetry on or off. [Usage telemetry](../../CLI_TELEMETRY.md) says what `box` sends.

```sh
box telemetry off
```

```text
box telemetry on | off | status
```

| Command | What it does |
| --- | --- |
| `on` | Send usage telemetry, and save that choice. |
| `off` | Stop sending usage telemetry, and save that choice. |
| `status` | Say whether telemetry is on, and what decided it. |

To turn it off for one shell, such as in CI, set `BOX_TELEMETRY=0` or `DO_NOT_TRACK=1`.

## box help agent

Give a coding agent on your host the guide it needs to make or change a profile. The guide comes
with your installed `box`, and holds the steps for each change, such as adding a tool, an MCP
server, or a policy rule, and how to check it. Tell the agent to run the command, then say what you
want ([Get help from a coding agent](profiles.md#get-help-from-a-coding-agent) shows a prompt). It
takes no flags:

```console
$ box help agent
Read this file and follow it to create or change a profile:
  /Users/you/.strands/box/packages/0.1.12-aarch64-apple-darwin/resources/editing-box-profile.md

box         0.1.12
box home    /Users/you/.strands/box
profiles    /Users/you/.strands/box/profiles   (claude, work)
packs       /Users/you/.strands/box/packages/0.1.12-aarch64-apple-darwin/resources/packs

For one profile, run: box profile show <name> --full
Run this on the host, not in a box. A boxed agent cannot change a profile.
```

It works before you have a profile, and `box --help` tells a coding agent to run it first. Run the
agent on your host, not in a box. The
guide and your profiles are outside your project, so an agent that asks before it reads or edits a
file there asks for them: allow it `~/.strands/box`, and the guide's folder if that's outside `~/.strands/box`.

## Environment variables

| Variable | What it does |
| --- | --- |
| `BOX_HOME` | Use another folder in place of `~/.strands/box`, such as to try `box` with no profiles. It takes a full path, and an empty value counts as not set. Without it, `box` refuses a link at `~/.strands` or `~/.strands/box`. Only `installation.toml` and `packages/` stay in `~/.strands/box` ([Where Box keeps its files](files.md)). |
| `BOX_FEEDBACK_ENDPOINT` | The address [`box feedback send`](#box-feedback) posts a report to: an `https` URL, or an `http` URL to a loopback IP address such as `127.0.0.1`, with no user name or password in it. Without it, `send` stops. |
| `BOX_TELEMETRY`, `DO_NOT_TRACK` | Turn usage telemetry off for one shell, with `BOX_TELEMETRY=0` or `DO_NOT_TRACK=1`. |
| `BOX_TEST_TELEMETRY_ENDPOINT` | Developer capture: send usage telemetry to an HTTP URL with a literal loopback address and no credentials. Invalid values, including empty or non-UTF-8 values, disable delivery. Consent still applies. See [local capture](../dev/manual-testing.md#check-telemetry-delivery). |
| `NO_COLOR` | Turn off color in the output of `box`. |
| `CREDSD_SOCKET` | The socket of the credentials daemon, for a `credsd://` route ([Where the box finds the daemon](credentials.md#where-the-box-finds-the-daemon)). |
| `BOX_RESOURCES` | Use the packs, plugins, starters, policy starters, and agent guide in another folder in place of the ones that come with `box`. |

The model key's variable is the one `box profile create` named. The installer reads its own
variables, listed in [Installer variables](install.md#installer-variables).

## Exit status

| Status | When |
| --- | --- |
| `0` | The command succeeded. |
| `1` | An error. An error from `box` starts with `box: error:`, and one that stops a box as it starts is a Box message with the severity `error`, such as `strands-box: error[<code>]:`. [`box explain <code>`](#box-explain) says what the code means and what to do. For the rest, see [Troubleshooting](troubleshooting.md). `box runs history` also exits with `1` when it can't read a line of the run's log, after it shows the rest. |
| `2` | The command line is wrong, such as an unknown flag. |
| `130` | You pressed Ctrl+C at a prompt. |

`box run` exits with the agent's status, or with `1` when the agent succeeded and Box couldn't copy its
[redirected input or output](../user/config.md#redirected-input-and-output).
