# What a box does not protect

Read this page before you trust a run with work that matters, such as a run with the agent's
permission prompts off. While the box runs, it controls which files the agent reads and writes,
which programs it starts, and which hosts it reaches
([How Box works](how-box-works.md#the-box)). What happens in your project after the run is up to
you, and the box trusts the settings, profiles, and packs you give it. Each section below names one
thing the box leaves to you, who it affects, and what to check or turn off.

This page covers what holds for every run. A pack or a plugin can have limits of its own, and
those are in the **Limitations** section of its README. Its fixes are in the **Troubleshooting**
section of the same README. [Packs](README.md#packs) and [Plugins](README.md#plugins) list each
one.

## How the agents ask before they act

Each agent decides for itself when to ask you before it acts, and the box checks each action as
well. The agent's pack decides which of your settings come into the box, so in a box the agent can
ask about different actions than it does on your machine. If you rely on those prompts, read the
pack's README, which says how its agent asks. An agent pack can also offer an option that turns the
prompts off, as
[Turn off the agent's permission prompts](profiles.md#turn-off-the-agents-permission-prompts)
shows.

## Before turning permission prompts off

With the prompts off, the agent takes every action the box allows without asking you, including
deleting files in your project or writing a file that runs code outside the box later
([The agent can plant code that runs outside the box later](#the-agent-can-plant-code-that-runs-outside-the-box-later)).
The box's checks stay in force: the operating system sandbox limits the agent to the files and
programs granted when the run starts, and the policy decides each shell command, network request,
and MCP call. So what the box allows is what the agent does. Keep that small:

- Use the Scoped or Locked policy, so the agent reaches only the hosts that your packs and profile
  allow ([Pick the agent's policy](starters.md#pick-the-agents-policy)).
- Give the profile only the tools and [routes](how-box-works.md#credentials) the work needs. Each
  tool runs code from your project
  ([Tools in the box run project code too](#tools-in-the-box-run-project-code-too)), and every
  program in the box can use each route.
- Leave MCP import and hook import off unless the work needs them.

In the [activity view](cli.md#the-activity-view), **Ctrl+\\** turns off what you add to the policy until you press it
again: the rules in your policy files, and the shell and Python limits of your profile's
`[filesystem] deny` and `deny_write`. Then the box allows every operation except what `box` forbids
for every box, such as changes to the box home, your profile, and `.box`
([Generated policy](policies-reference.md#generated-policy)). A `deny_write` folder is then open to
the box's shell and Python, so they can change a program in it that a later run runs. The folders
and programs set when the run started still limit the agent. `box` says that policy is off when you go
back to the agent and when the run ends, and nothing on the agent's screen says so in between.

A run's records, in `~/.strands/box/r/<box ID>/`, are the box's own decisions for that run, and they
stay until `box profile clean` removes the run. They're a plain file on your machine, not a tamper-proof
audit log.

## File rules decide only the box's shell

A policy rule about files, such as one that forbids reading `.env` or forbids deletes, decides
only what the box's shell and Python touch. The agent's own file tools, the tools the box starts,
and MCP servers reach every file the profile grants them, and the run history doesn't show it.
[Where file rules apply](file-rules.md) shows how to keep a file from every process, and what
native filesystem policy will change.

## Broad write rules reach past what box protects

`box` refuses a filesystem `write` grant over the places a later run trusts, such as
`~/.local/bin` and its own install folders, and its own rules keep the box's shell out of them.
But it doesn't check the rules in your policy. A rule that permits writes across your home lets
the shell change the rest of it, such as an agent's settings, with no warning. That includes another
folder on your `PATH`, unless the box starts an MCP server. Keep write rules
to the folders the agent needs, or add a `forbid` beside a broad
one ([Keep write rules narrow](policies.md#keep-write-rules-narrow)).

## The agent can plant code that runs outside the box later

The agent can change any file in your project, unless the profile's `[project] access` is
`"read"` or `"none"` ([Give the agent read-only access to the project](profiles.md#give-the-agent-read-only-access-to-the-project)).
Some of those files make a program on your machine run code the next time you use the project,
outside the box. So this affects you as soon as you run `git`, a build, or an editor in the project
after a run:

| File | What runs it |
| --- | --- |
| `.git/hooks/*`, and `.git/config` (such as `core.hooksPath`, `core.fsmonitor`, aliases) | `git`. Even `git status` runs `core.fsmonitor`, and `git status` doesn't list either file. A shell prompt or an editor can run `git` for you, even during the run. |
| The agent's project settings, such as Claude Code's `.claude/settings.json` and `.mcp.json` | Your agent, the next time you run it in the project outside the box. For Claude Code, they also set the next box run's permissions. |
| `package.json` scripts, `.npmrc`, pnpm's `.pnpmfile.cjs` (or `.mjs`) and `pnpm-workspace.yaml`, Yarn's `.yarnrc.yml` or `.yarnrc` (such as `yarnPath`, `plugins`) and `.yarn/`, Bun's `bunfig.toml` (such as `preload`), and lock files | `npm install`, `npm test`, and the like. Even `yarn --version` runs a `yarnPath` file. |
| `Makefile`, `build.rs`, `.cargo/config.toml`, `rust-toolchain.toml`, `.python-version`, other build files | `make`, `cargo build`, `uv sync`, and other build tools. |
| `node_modules`, `.venv`, cargo's `target`, `.cache`, and other folders that a tool fills | `npm`, `pnpm`, `yarn`, and `bun` run programs from `node_modules`, and `uv` starts the Python in `.venv`. `cargo` can run what was built in `target`. The next box run reuses `.cache`. |
| `.envrc` | `direnv`, as soon as you `cd` into the project. |
| `.vscode/` (`tasks.json`, `settings.json`, `launch.json`) | VS Code. |
| A project file that an MCP server's `args` name in your agent's MCP settings, and the files its launcher (such as `npx`) reads, such as `package.json` | Your agent, the next time you run it outside the box, because it starts the server there. |
| A program, its `#!` interpreter, or a file that a [secret source](plugins.md) of one of your profiles names | Box Core, outside the box, when a box with that profile starts in another folder. `box` refuses such a program only in the project of the run, so keep it outside every project. |

The table isn't complete, and the check below can miss a change, such as one hidden in `.git`. If
you don't trust the work, run the agent in [a clone](#run-the-agent-in-a-clone), or give it
read-only access when it only needs to read. Use the clone too in these cases:

- `.git` is a file, as in a linked worktree, or it holds a `config.worktree` file.
- The project holds a submodule or another repository.
- A shell prompt, an editor, or a dev server uses the project before you can check it.

You can also keep a folder such as `.git/hooks`, but not a file such as `.git/config`, read-only in
the box ([Keep a file from every process](file-rules.md#keep-a-file-from-every-process)).

Before each run in the project itself, check the last run, commit your work, save a copy of
`.git/config`, and note the commit:

```sh
cp .git/config ~/my-app.gitconfig
git rev-parse HEAD
```

After the run, before you run anything in the project, `git` included:

1. Delete `.cache`, then check `.git` and look for a second repository:

   ```sh
   rm -rf .cache
   diff ~/my-app.gitconfig .git/config
   ls .git/hooks | grep -v '\.sample$'
   ls .git/commondir .git/config.worktree
   find . -mindepth 2 -name .git
   ```

   `.cache` goes first because uv keeps a file named `.git` in it. `diff` and `find` should print
   nothing, the first `ls` only your own hooks, and the second `ls` no file. Read each hook,
   including in a `core.hooksPath` folder you set. If `diff` shows a change you didn't make, delete
   `.git/config` and copy the saved file back. Delete a hook, file, or repository you didn't add.
   With no copy, clone your remote again into another folder, from an address you know, compare the
   two configs, and look up each line that differs.

2. Run `git status --ignored` and `git diff <commit>`, with the commit you noted, or the last one
   you pushed, and read each change. Plain `git diff` misses what the agent committed. `--ignored`
   shows a file that your `.gitignore` hides, such as `.envrc` or `.claude/settings.local.json`,
   but a new or ignored folder is one line, whatever is in it.
3. Read each file from the table that is changed or new, even when its diff looks harmless, and
   each ignored file you keep.
4. Delete each ignored folder or file from step 2 that a tool can build again, such as:

   ```sh
   rm -rf node_modules .venv target
   ```

   Do this last: the rebuild runs what the files from step 3 say.

### Run the agent in a clone

A clone holds only committed work, so first commit what the agent needs, `.gitignore` included.
Make a new clone for each run, and keep your shell prompt and editor out of it:

```sh
git clone --no-local ~/src/my-app ~/src/my-app-box
cp ~/src/my-app-box/.git/config ~/my-app-box.gitconfig
git -C ~/src/my-app-box rev-parse HEAD
(cd ~/src/my-app-box && box run claude)
```

`--no-local` keeps the clone's `.git` apart from your project's, and `rev-parse` prints the commit
to note. After the run, do step 1 on the clone with full paths and `~/my-app-box.gitconfig`, then
write a patch with that commit:

```sh
git -C ~/src/my-app-box add -A
git -C ~/src/my-app-box diff-index --cached --binary <commit> > ~/agent.patch
git apply --stat ~/agent.patch
```

`--stat` lists each file in the patch and marks a binary one, which you can't check by reading.
Read the whole patch, as in step 3, then run `git apply ~/agent.patch` in your project. To leave out
a file, such as a binary one you don't expect, add `--exclude=<path>`.

## The agent writes to your terminal

`box` passes what the agent draws to your terminal, so the agent can use almost anything your
terminal does with that output. It can set the tab title, send a notification, show a link whose
text differs from where it goes, and put text on your clipboard (OSC 52). What it puts on the
clipboard can hold a command, so read a copied command before you paste it into a shell.

`box` stops two questions that a program can ask your terminal: for the title of the window or its icon,
and for the font. The answer is text that the agent chose, and one that comes after the run would land at
your shell's prompt as if you typed it. For the same reason, the agent can't give your function keys a
text. A terminal that doesn't use UTF-8 shows the agent's accents and symbols wrong.

Your terminal decides whether a program can also read your clipboard this way. Many terminals
refuse or ask first, and some allow it once you turn it on. Keep that setting off, or set it to ask,
when you run an agent: a clipboard read sends what you last copied, such as a password, to the
agent.

## `kill -9` of a paused run on macOS

End a [paused run](cli.md#pause-a-run) with `kill %1`, which ends the agent too. After `kill -9`, macOS
leaves an agent stopped for good when it does its own cleanup for a closed terminal, because `box` is no
longer there to continue it. The agent then does nothing, but it keeps its memory. A program that it
started in a process group of its own, such as a job in the background, was never stopped and goes on,
inside its sandbox. Find both with `ps -A`, and end each with `kill -9 <pid>`. On Linux, the agent ends
with `box`.

## File times on macOS

On macOS, the agent and its tools can set file times in the folders they write, so `touch`,
`cp -p`, `rsync -t`, and lock files work. macOS can't allow the times alone, so in those folders the
agent can also set the set-user-ID and set-group-ID bits on a file, change a file's group to one of
yours, and add an access control list to a file or a folder.

None of this lets the agent out of the box, but it can reach other people who use your Mac. A
set-ID file that the agent leaves in your project runs as its owner, or with its group, such as
`admin`, for whoever starts it. An access list on a folder can let every user of your Mac read what
you write there later, and `ls -l` shows it only as a `+` after the mode. That's why `box` turns
file times on for your own user and leaves them off when you run it as root.

To turn them off, put this at the top of your `profile.toml`, above the first `[table]`. Then
`touch` and the rest fail with `Operation not permitted`:

```toml
file-attributes = false
```

If you leave them on, check your project after a run. Remove the set-ID bits from any file you
didn't make, and the access lists from a folder and everything in it:

```sh
find . -perm +6000 -type f
chmod u-s,g-s <file>
chmod -R -N <folder>
```

The key's full entry is in the [profile reference](profiles-reference.md#what-a-profile-holds).
Linux ignores it, because a box there can already set file times.

## File watching on macOS

On macOS, a box blocks FSEvents, the service that tells a program a file changed, so a dev server
such as `next dev` misses your edits and Node can report `EMFILE`. Watching can be turned on for one
program in its own table, by your profile or by a pack it uses, so a profile can have it even
though you never wrote it. To see every table that has it, run `box profile show --full <name>` and
look for `file-watching` in the `box.toml` it prints. To turn it on yourself, set it in the
program's table, such as `[agent]`, a `[tool.<name>]`, or a local server's `[mcp.<name>]`:

```toml
[tool.npm]
file-watching = true
```

FSEvents doesn't follow the box's file rules, so a program that watches files learns the names of
files it can't read, including files outside the project and files changed before the run. It
still can't read or write them. A table in your profile can set it back to `false`, even when a
pack turned it on.

If file names must stay private, leave it off and use the tool's polling mode instead, such as
`WATCHPACK_POLLING=1000` for Next.js. The key's full entry is in the
[profile reference](profiles-reference.md#file-watching). Linux ignores it, because a box there can
already watch files.

## The project is open to the agent by default

The project is the folder you start `box` from, and a new profile lets the agent read the files in
it, keys and `.env` files included, and usually change them too. `[project] access` limits what
`box` adds by default, but a pack can still give the agent more of the project
([Project access](profiles-reference.md#project-access)), so don't count on it to hide a key.

So start `box` in the project itself, never in a folder such as `~/.aws` or `~/.ssh`. `box`
refuses to start in your home folder, because it holds every other folder. If your project keeps
keys in a folder of its own,
[keep that folder away from every process](profiles.md#keep-a-folder-away-from-every-process).

## Servers in the box

A program in a box can't listen on a network port, even on `127.0.0.1`, on macOS or Linux. So a
server that a tool starts never takes a caller:

- A web server or dev server fails when it binds its port, or never answers. On macOS, `uvicorn`
  started through `uv run` stops with `ERROR: [Errno 1] Operation not permitted`.
- A Jupyter notebook can't run its cells. On macOS, its kernel can't open the local ports it uses
  to talk to Jupyter. On Linux, the kernel aborts in libzmq when it starts, before it opens a port.
  That abort's cause hasn't been traced.

The box records no denial for the refused port, so the run shows only the program's own error.
Box Core tracks the port limit as [strands-agents/box#285](https://github.com/strands-agents/box/issues/285).
Until it's fixed, do the
[check after a run](#the-agent-can-plant-code-that-runs-outside-the-box-later) and then run the
server outside the box, or check the work another way, such as with the project's tests.

The agent's own server is the one exception. A profile can give the agent ports to serve on, with
`ingress` in [the `[agent]` table](profiles-reference.md#the-agent-table). A tool such as `uv` or
`npm` can't take `ingress`, so a server that a tool starts still can't listen.

## Tools in the box run project code too

A tool is a toolchain that `box` finds on your machine and lets the agent run in the box, and a new
profile gets each of the [default tools](cli.md#box-profile-create) it finds. Each tool runs what
the project tells it to, such as a git hook, a `build.rs`, or a package script. The agent can write
all of those, and that code reaches whatever the tool can, which is often more than the agent can.
`cargo`, for example, reads all of `~/.rustup`.

So give a profile only the tools it needs. Each tool is one pack, such as `@box/cargo`, on the
`packs` line of your `profile.toml`, and deleting its pack takes the tool away
([Add or remove a toolchain](profiles.md#add-or-remove-a-toolchain)).

## Tools write into the project

The agent keeps its own files outside your project, but the tools still use folders in it. A tool
pack keeps its cache in the project's `.cache/<tool>` folder ([Tools](profiles-reference.md#tools)),
unless its README says it keeps the cache in its own storage, and a pack that writes another folder
names it in its README, such as cargo's `target` and node's `.npm`. Add `/.cache` and those folders
to the project's `.gitignore`. That
hides them from plain `git status`, and `--ignored` shows only their names, so the
[check after a run](#the-agent-can-plant-code-that-runs-outside-the-box-later) has you delete
them.

## Some tools need the box to check the whole project

Some tools are one file with several names: rustup's `cargo` and `rustc` are names for `rustup`,
and npm's `bun` and `pnpm` are like this too. If the agent could write one of those names, it could
change the tool, so before the run starts, the box checks that no name of the tool is in your
project. On a Mac, and on Linux in Docker or on btrfs, that means reading every folder in the
project, and the run stops if the box can't finish or finds such a name.
[The box can't check the project for a tool's other names](troubleshooting.md#the-box-cant-check-the-project-for-a-tools-other-names)
has the message and the fix.

## Instructions, skills, and settings in the box

The first time you run a profile, `box` copies some of your own files into that profile's
[storage](files.md#profile-storage-and-runs), such as your instructions, skills, and preferences,
and the agent reads them from there in every project. The agent's pack decides which files come
in, and its README lists them. `box profile show` prints a `copy` line for each one. The rest of
your setup stays outside the box, so the agent doesn't see it. Your MCP settings come in
separately, as the [next section](#mcp-servers-in-the-box) explains.

The agent can change those copies. Its edits never reach your own files, but they do reach every
project of the profile
([One profile is shared by all projects](#one-profile-is-shared-by-all-projects)). For files such
as your instructions and skills, each run copies in a file you changed since the last copy, and if
the agent changed its copy too, yours replaces it and `box` prints which copy it replaced. A file
you delete on your machine stays in the box. A file that the agent adds to, such as Claude Code's
settings, comes in only once, and `box profile show` marks it `already in storage`. To take a fresh
copy of one of those, delete the copy from the storage folder that `box profile show` prints, and
the next run copies your file again. That throws away what the agent changed in it
([Copy status](packs-reference.md#copy-status)). The full copy rules are on the
[design page](../design/cli/profile-language.md#sync), if you want the details.

A skill that is a link to a folder elsewhere comes in too, unless that folder is in your project,
in `~/.strands/box`, in a folder the agent can write, or in a folder that a
[plugin](plugins.md) keeps on your machine. A link that passes through your project or a folder the
agent can write doesn't come in either, even when it ends outside, because the agent can change
where it leads. `box` leaves all of these out and prints a line for each one when the run starts. To
bring such a skill in, link straight to its folder. Of your projects, `box` checks only the one you
run in, and it follows a link that passes through another one. So keep the skills you link outside
every project folder. Don't link a folder with secrets into your skills: `box` copies what the link
points to.

To turn a copy off, set the agent pack's option under `[options]`, such as
`claude.import-skills = false`. `box profile show` lists the options a profile takes. An agent pack
can also bring your agent's hooks into the box, and its README says which hooks run there and what
they can't do.

## MCP servers in the box

When a profile turns on MCP import, `box` reads the MCP servers you set up for the agent on your
machine, from the files its pack names, and gives them to the agent in the box. A Claude Code
profile, for example, reads the servers in `~/.claude.json`: your own, and the ones you added for
the current project. `box` doesn't read the MCP settings in your project, such as `.mcp.json`,
because the agent can change those in the box. To bring in one of those servers, add it to your
own configuration instead. `box` also doesn't read a file of yours that it reaches through a link in
your project or in a folder the agent can write, because the agent can change where that link leads.
It prints a `did not read` line for it when the run starts. Servers that an earlier run saved stay
in the agent's settings, but they get no access from `box` by themselves. Link straight to the file
instead. As with skills, `box` checks only the project you run in, not your other projects.

This affects only a profile with import on. Import is off until you set the agent pack's option
under `[options]`, such as `claude.import-mcp = true`. To stop, set it to `false`: the servers
already saved in the agent's settings stay, but they get no access from `box` by themselves.

Your servers reach the agent in two ways:

- **The agent's settings.** `box` adds your servers to the agent's settings in storage where the
  agent has none saved yet: on the first run, and for a project's servers, on the first run in
  that project. After that, it leaves the saved servers alone. A server you add or change later
  reaches the agent only after you follow the
  [refresh steps](troubleshooting.md#box-lists-an-mcp-server-but-my-agent-doesnt-show-it).
- **Permissions.** On every run, `box` reads your servers again and declares each one it can,
  which means it gives the server its own permissions and keys. It prints a line for each server
  when the run starts:

  ```text
  box: MCP server fetch declared from ~/.claude.json
  box: MCP server docs declared from ~/.claude.json, with the key in DOCS_TOKEN
  box: no automatic MCP declaration for tickets (from ~/.claude.json): runs docker, a launcher that fetches the server when it starts, and box ships no pack that runs it in the box
  ```

  A server that isn't declared still comes into the agent's settings as you wrote it, but it gets
  only what your profile already grants, so it may fail. The line says why, and
  [An MCP server has no automatic declaration](troubleshooting.md#an-mcp-server-has-no-automatic-declaration)
  has the fixes. How `box` matches a server and fills in its variables is on the
  [design page](../design/cli/profiles.md#mcp-servers), if you want the details.

A server that signs in through your browser (OAuth) may fail when the agent uses it, and the
agent pack's README says how its agent handles sign-in. Before you turn import on, know what it
opens:

- **A key written into the configuration can be read by the agent.** That covers a key in a
  header, such as `"Authorization": "Bearer ghp_abc"`, a key in an argument, and a key in the
  `env` of a server that isn't declared, or that your profile declares with another command. Put
  the key in a variable instead and export it before `box run`: `"Bearer ${DOCS_TOKEN}"` in a
  header, or `${GITHUB_TOKEN}` in `env`. For a local server, put keys in `env`, not in arguments:
  `box` fills in `env` from your shell, but a variable in an argument reaches the server as
  literal text.
- **The sign-in of your vault stays out, with some gaps.** With a
  [plugin](plugins.md) in the profile, `box` leaves out a server that reads or sets
  a variable that the plugin keeps from the agent, such as `OP_SERVICE_ACCOUNT_TOKEN`, and a server
  whose settings hold your value of it. For a local server, that is its `env`, variable names
  included, its arguments, its `command`, and any other setting, such as `cwd` or `url`. For a
  remote server, that is a header, the URL, and any other setting. The agent's copy of that server's
  settings loses each setting that holds the value, and a server whose URL holds it isn't in the
  copy. `box` also leaves out a remote server that takes its key from another variable with that
  value.

  `box` finds the value in these forms only:

  - As you wrote it.
  - In percent-encoded form, such as `%2F` for `/` in a URL.
  - In base64, such as the `user:password` of an `Authorization: Basic` header, a query value, a
    part of a URL path, or one part of a dotted token.
  - In an `env` value, a `command`, or the key of a remote server after `box` fills in a variable,
    such as `ops_${TAIL}` in a header. The agent's copy keeps that setting as you wrote it, with
    the variable and not its value. A variable that the box sets itself, such as `USER`, is
    dropped instead, and its server comes in.
  - In any setting with each `${NAME:-default}` or `{env:NAME:-default}` read as `default`, such
    as `ops_${TAIL:-real}` or `ops_${A:-${B:-real}}`.

  `box` doesn't find the value in these forms:

  - Encoded twice, such as `%252F` or base64 inside base64.
  - In hex or another encoding.
  - In base64 that is split over lines, or joined to other text by a letter, a digit, `+`, `-`,
    or `_`.
  - In base64 that holds a `/`, written as `/` or as `%2F`, in a URL path.
  - In JSON text that a setting holds as a string, where `\/` stands for `/`.
  - With `+` for a space.
  - Completed by a default that a pack writes in another variable syntax.
  - Split across two settings or two arguments.
  - Split by a variable in an argument or in another setting that `box` doesn't fill in, such as
    `ops_${TAIL}` in `cwd`.
  - As a number that isn't in quotes.
  - In the name of the server itself.
  - In a file that a setting names, such as an env file. A value in that file stays where the
    server can read it.

  So don't paste the value there in another form. `box` compares your whole value as text,
  whatever its length, so a value of only a few characters is found in many settings, and each of
  those servers is left out.

  A server that the box saved before you listed the plugin keeps the settings it was saved with
  until you refresh it. `box` reports the saved settings as different; follow the
  [refresh steps](troubleshooting.md#box-lists-an-mcp-server-but-my-agent-doesnt-show-it). The
  agent could already read the saved value, so replace the vault sign-in after you refresh.
- **A declared server holds your real key, and the agent doesn't.** A remote server's key goes
  only over HTTPS: the agent holds a placeholder key, and the box adds your key on the way to the
  server. Use `https://` for every remote server, because a key written into an `http://` server's
  settings goes out unencrypted. A local server holds your key as it does on your machine.
- **Project code can run with a local server's keys.** A server can load code from your project. If
  the agent replaces that code, it runs with the server's keys. An argument is enough: with
  `npx -y tsx ./src/server.ts` or `env sh ./start.sh`, the server is a file that the agent can change, and
  `box` starts it.
  `bunx` takes a package that your project already has, and `pnpx` reads the project's pnpm settings.
  An `npx` server that `box` finds in your agent's settings takes neither. One that your profile
  declares itself does, until you give it a folder of its own, as the README of the
  [`@box/npx` pack](README.md#packs) says.
  `box` starts an `npx` server only when it can tell which package npm runs. That README lists the
  options and the packages that `box` knows. `box` skips a server with any other, such as a variable,
  which the agent fills in, or a path into the project. It also skips one when the project
  has a local package of that name, or when only the project's `.npmrc` names the registry. But the
  agent can remove or change what the project holds, such as that line, and then npx downloads what the
  entry says from the public registry, as it does outside the project. `-p` with a version makes the
  choice of the package yours, and `npm_config_registry` in the entry's `env` the choice of the
  registry. A server whose `HOME` is in your project keeps what it writes there,
  such as a cached token, where the agent can read it.
- **A server's variables can change what code it loads.** A library path, such as `RUBYLIB` or
  `NODE_PATH`, and runtime options, such as `JDK_JAVA_OPTIONS`, tell a program where to load code
  from. If one points to a place the agent can write, the agent's code runs with the server's
  keys. So `box` looks for paths in each value of a server's `env`, whatever the variable is
  called, except `HOME` and `TMPDIR`. It doesn't declare a server when a path there starts with
  `./`, `../`, or a `~/` that the agent's settings don't fill in, or lies in your project, the
  run's storage, `~/.strands/box`, or a folder your profile lets the box write. Under a name that
  ends like the name of a path, such as `RUBYLIB` or `NODE_PATH`, every part of the value must be
  a full path. Under a name that tells `uv` where to get a package or what to run it with, such
  as `UV_FIND_LINKS` or `UV_CONSTRAINT`, every part must be a full path or an `http`, `https`, or
  `file` URL, and `UV_PYTHON` must be a full path or a version such as `3.12`
  ([the names and their rules](troubleshooting.md#an-mcp-server-has-no-automatic-declaration)).
  A `file:` URL counts as the path it names.

  `box` can't find every path. These pass, so check them yourself:

  - A plain word or a path with no `./` in front, such as `lib`, `lib/ruby`, or `@options.txt`,
    under a name that doesn't end like the name of a path and isn't one of those `uv` names. A
    program looks for it in your project. With `BUNDLE_GEMFILE=Gemfile` or
    `RUBYGEMS_GEMDEPS=x/gems.rb`, the agent can change that file, or make it, and the server runs
    it with its own keys. `box` can't tell such a value from `NODE_ENV=test` or
    `TZ=America/New_York`. Write a full path outside your project instead. `box` knows the names
    of `uv` that it lists, and no name of another program that reads a plain word as a file, such
    as a settings file.
  - A variable that the agent's settings don't fill in, such as `$HOME/lib`.
  - Arguments. `box` checks a server's `env` only. The same setting given as an argument, such as
    `--find-links wheels`, `--from ./pkg`, `--with-requirements req.txt`, or `--python venv` for
    `uvx`, passes, and so does a package written as a path for `uvx`, `bunx`, or `pnpx`.
  - Options. In a value that opens with `-`, `box` checks each path it can see, as in any other
    value, but it doesn't read the options. A file or a folder that an option names with no path
    in front, such as `agent.jar`, passes. `box` declares the server and names the variable:

    ```text
    box: did not check JDK_JAVA_OPTIONS of MCP server build (from ~/.claude.json): it opens as options do, and box reads no option. A file or a folder that an option names with no path in front is loaded from the workspace, where the agent can write, with the server's keys
    ```

  Write each file and folder in a server's `env` as a full path outside the places the agent can
  write.
- **Launcher caches are shared across projects.** Servers started with `npx`, `uvx`, `bunx`, or
  `pnpx` share one cache in the profile's storage, so a server in one project can run code that a
  server in another project cached
  ([One profile is shared by all projects](#one-profile-is-shared-by-all-projects)).
- **The hosts a server reaches are open to the agent too.** A launcher's package registry is open
  to the whole box. With the `scoped` or `locked` policy, a server that calls a web API, such as
  `api.github.com`, fails until you [let the box reach that host](profiles.md#let-the-agent-reach-another-host),
  and then the agent can reach it as well.
- **A server can read more than its own files.** If `box` doesn't recognize how a server was
  installed, the server can read the whole folder that holds its program. Every local server can
  also run the other programs in the box. `box profile show --full <profile>` shows each server's
  grants.
- **Keys are saved with the run.** A key in a declared server's `env` stays in
  `~/.strands/box/r/<run>/` until you run `box profile clean`. The agent can't read `~/.strands/box`, but
  `box profile show --full` prints the key, and so does `box profile show --format json --full`,
  so be careful where you paste the output.

## One profile is shared by all projects

A profile keeps one storage folder for every project you run it in. That's what lets your
settings, skills, and memory follow you, but it also means a box in one project can read and change
what the profile keeps for your other projects: their sessions and memory, the shared settings,
instructions, and skills, the packages and temporary files of your MCP servers, and what your tools
keep for themselves.

So if an agent in one project follows instructions it read in a file there, such as a dependency's
README, and writes them into the profile's shared instructions, such as Claude Code's `CLAUDE.md`, a
hook, or its memory, the next box of that profile in another project loads them. From there, it can
change what that project's tools and servers run. The change stays inside your boxes: `box` never
writes back to your own files
([Instructions, skills, and settings in the box](#instructions-skills-and-settings-in-the-box)).

Think of a profile as one zone of trust. Each profile has its own storage, so nothing one keeps
reaches another. Use a separate profile, such as `claude-untrusted`, for work you don't want mixed
in with the rest:

- A repository you don't trust yet, such as one you cloned to try out.
- Sensitive work, such as a project with credentials or customer data.
- Work for someone else whose instructions or memory shouldn't reach your other projects.

A separate profile doesn't protect an AWS sign-in helper. A box with an `aws://work` route runs the
`credential_process` program of your AWS profile `work`, such as `~/tools/aws-login`, outside the box.
If another profile has `write = ["~/tools"]`, a box of that profile can change the program, and the next
box with the route runs the changed one. Nothing checks for this across profiles: Box looks
only at what the box that starts can write. Keep the helper outside every folder that any of your
profiles can write.

## Hosts with your own certificate authority

The box checks each server's certificate against a built-in set of public certificate authorities,
and has no setting to add your own. So a host whose certificate comes from your company's internal
certificate authority can't be reached through the box, even with a route. This affects any agent,
tool, or MCP server that calls such a host.

For one tool, you can turn the box's gateway off, as
[Let a tool connect directly](profiles-reference.md#let-a-tool-connect-directly) shows, name your
certificate file in that tool's `env`, such as `SSL_CERT_FILE`, and add the file to the tool's
`filesystem` `read_file` list. The tool then connects outside your policy and gets no credential
from a route, so do this only for a tool and a host you trust.

## How Linux differs

Box runs on Linux on aarch64, such as AWS Graviton, and on x86_64, with no opt-in.
What is different from a Mac:

- Each run creates an empty `.box` folder in your project, so that the box can keep the agent out
  of it. git ignores an empty folder, so `git status` doesn't show it.
- When you run `box` as root, as in a container that runs as root, the agent writes your project
  as root, and the files it makes belong to root.
- A tool from the system, such as `/usr/bin/git`, gets only its own folders, such as
  `/usr/libexec/git-core`, and not all of `/usr`. If a tool can't find a file in the box, install
  it under your home, for example with `rustup` for `cargo`.
- If a run stops with an error from `strands-box-contain-trampoline`, such as `denying setgroups`,
  your system doesn't let `box` build the box. Ubuntu 24.04 does this by default through AppArmor.
  See
  [Operating system and container permissions](../user/linux-requirements.md#operating-system-and-container-permissions)
  in Box's guide, which lists each error.

## Grants added to a profile are the operator's to check

A pack grants what its agent or tool needs and no more, and a tool pack can also refuse the agent
the files its tool keeps private, such as a saved login
([Keep a tool's own files from the agent](packs.md#keep-a-tools-own-files-from-the-agent)). That
covers the tools whose packs you use, and the files those packs name.

A grant you add in your profile is yours. `box` checks it against the places Box Core always
refuses, such as `~/.ssh` and `~/.aws`
([the fixed list](../user/config.md#box-refuses-a-fixed-list-of-credential-stores)), and against
the `deny` entries of your packs. It has no
list of every program's private files, so a `read` on a folder that another program keeps a token
in goes through. Before you add a folder, look at what's in it, and grant the subfolder you need
instead of its parent. `box profile show --full <profile>` prints every grant of a run.

For a tool with no pack, [write one](packs.md#keep-a-tools-own-files-from-the-agent) in place of
grants on the tool's folders in your profile.

A pack's `deny` entries don't decide the box's shell or Python. Those follow your policy
([Where file rules apply](file-rules.md)), so a rule that permits reading a folder also permits
reading a file a pack refuses the agent there. To close a path to the shell and Python as well,
list it in your profile's `[filesystem] deny`, or write a `forbid` for it.

A pack's `deny` entries are on the agent, and on each local MCP server that `box` declares from
the agent's settings, which takes the agent's list. They don't apply to a grant in a
`[tool.<name>]` table or in an `[mcp.<name>]` table you write, and `box` doesn't check your project folder against them: run `box` in a
folder that holds a tool's private file, and a file that appears during the run is the agent's to
read. To refuse a path to every process, list it in your profile's
`[filesystem] deny` ([Keep a folder away from every process](profiles.md#keep-a-folder-away-from-every-process)).

## `box run` asks only about the files it can name

Before a run starts a program or reads a file that an earlier box could write, `box`
[asks you](troubleshooting.md#an-earlier-box-could-write-a-file-this-run-uses). It knows what each
earlier box could write from the `box.toml` in that box's folder in `~/.strands/box/r/`, so it
doesn't ask about:

- A file from a box whose folder is gone. `box profile clean` and `box profile delete` remove those
  folders, and the files that the box wrote stay. When you run a box again with `--box-id`, its folder
  keeps only what the last run could write.
- A write that a rule in your `policy.dw` allows in a folder that no `write` entry holds.
- A write by the box's shell or Python while policy is off (**Ctrl+\\**), such as one in a `deny_write`
  folder.
- A change that a box makes after `box` has checked the file. When a rule file changes during a run,
  `box` loads it without a question.
- A file or folder that was moved, renamed or copied after a box wrote it, or that a second hard link
  leads to.
- A box that ran with another `BOX_HOME`.
- A file that a program loads by itself, such as a `package.json` script, a `Makefile`, a module that
  a script imports, or a program in an `exec` folder. A folder that a command names is one of these.
- A version of a file that you said yes to before. A box that can write the file can put it back.
- A file that an argument or a variable names, when only an earlier box of the same profile could write
  it and the new box can write it too.
  `box` compares the profile names, so a profile file that you run by its path counts as the same
  profile as an earlier one with its name.
- A script inside a longer command string, such as `bash -c "scripts/publish.sh --prod"`.
- A file that an argument names in another way than by its full path or from the project: from the
  folder of another option, as in `uv --directory server run main.py`, or joined to a short option, as
  in `awk -fprog.awk`.
- A link that leads to the profile file you name. `box` checks the file itself.
- A path in the `args` of an MCP server that `box` imports from your agent's settings.
- A folder that `box` copies into storage, such as one with your agent's skills. It does ask about a
  single file that it copies, such as your agent's settings.
- A file that a starter reads while it creates a profile.

## Packs get the same trust as the profile

Your profile names the packs it builds on in its `packs` line, such as
`packs = ["@box/claude", "@box/bedrock"]`, and a pack can build on other packs. Each of them can
change almost anything about a run: the command, the files the agent can reach, the hosts, and the
credentials.

The `@box/` packs ship with Box, in `resources/packs/` of the Box source. A pack you add
yourself is a folder with a `pack.toml` in `~/.strands/box/packs/<name>/`, and a profile uses it when
you put `<name>` in its `packs` line. Read it before you add it. Then run
`box profile show --full claude` in your project, which prints the configuration and policy of a
run with every pack merged in. To write a pack of your own, see
[Write a pack](packs.md#whats-in-a-pack).

A [collection](files.md#collections) that you clone into `~/.strands/box/external/`, such as your
team's `@acme/` packs, gets the same trust as your own packs: `box` doesn't check what a pack in it
asks for, and each `git pull` reaches your profiles on their next run. So clone only a collection
whose changes you would accept into your own `packs/` folder. The agent can't change it, because
each run protects all of `~/.strands/box`.

A profile file that you run by its path ([Run a profile file](cli.md#run-a-profile-file)), such as one that a repository you cloned keeps, can't declare a [secret source](plugins.md) or set the program of a plugin (the [plugin reference](plugins-reference.md#a-profile-file-that-runs-by-its-path) has the rules). But it still chooses which secret goes to which host. With a plugin listed, it can name any item of your vault that your sign-in can read, and a host to send it to, as it can name any variable of your shell with `env://`. It can also give the box your files, such as a key in `~/.ssh`, and have `box` write a log of the run to a file of yours. So `box` [asks before it runs the file](troubleshooting.md#a-profile-file-needs-your-yes), and asks again when the file changes. Your yes covers the text of the file and of its `policies` files, and nothing else in the project, such as a script that the profile runs. `--no-ask` turns the question off for one run, so use it only for a profile file that you trust, as you would a script. In CI, that includes each change to the file that a pull request brings.
