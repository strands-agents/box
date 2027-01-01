# stash in a box (`@box/stash`)

The `@box/stash` pack lets the agent and its hooks run the `stash` that your `PATH` finds. Add
`@box/stash` to `packs` in your profile. Before `box run`, attach the project to an existing mount
with `stash attach <mount> --no-mcp`.

## What stash can reach

`stash` reaches the Stash daemon on your machine, outside the box, through the control socket's
folder, which it reads and writes. In the data root it reads and writes one file, `daemon.lock`,
which it opens to check that the daemon runs. It can't open the rest of the data root itself:
the daemon's state, and each mount's config, notes, queues, and logs. It uses the
`STASH_DATA_ROOT` and `STASH_CONTROL_ROOT` of the terminal you run `box run` from, or `~/.stash`
and `/tmp/stash-control`. It reads your project, as
[Project access](../../../docs/cli/profiles-reference.md#project-access) allows.

Start the daemon on your machine before `box run`, so that `daemon.lock` and the socket exist when
the box starts. Without `daemon.lock`, `box run` stops and names the file. If you set
`STASH_DATA_ROOT`, start the daemon and `box run` with the same value.

The daemon runs outside the box, and by default the box lets the agent run any `stash` command. For
example, the agent can write a config with an MCP source whose `command` is any program, and run
`stash create` with it. The daemon then starts that program outside the box. `stash tool call`
reaches the tools of every mount, with the credentials of their sources.

## Limitations

- By default, this pack lets the agent run any `stash` command. To allow only the commands that
  the agent and its hooks need, on one mount, add this rule to a file in your profile's `policies`:

  ```text
  // Let the agent and its hooks run stash only on the mount my-mount.
  @id("stash_only_my_mount")
  forbid (principal, action == Box::Action::"shell:spawn", resource)
  when {
    (context.input.program == "stash" || context.input.program like "*/stash" ||
     context.input.program_path like "*/stash") &&
    !(context.input.command like "stash search my-mount *" ||
      context.input.command == "stash status my-mount" ||
      context.input.command == "stash tool list my-mount" ||
      context.input.command like "stash tool list my-mount *" ||
      context.input.command like "stash tool call my-mount *" ||
      context.input.command like "stash note save my-mount *" ||
      context.input.command like "stash hook --name my-mount *")
  };
  ```

  The rule names `stash` by `program`, the first word of the command, as a name or a path, and by
  `program_path`, the file that runs. When the `stash` on your `PATH` is a link to a file with
  another name, which an npm install can be, compare that file's path as well, so that the rule
  also applies when the command names that file.

- The rule above limits the commands that the agent runs. The agent still reaches the daemon
  through those commands, and `stash tool call` runs the tools of the mount with the credentials
  of its sources.
- `stash search` prints its results and warns that it could not open the mount's search log,
  because that log is in the data root. The daemon still serves the search.
- `stash create`, `stash bind`, `stash compact`, `stash tool call`, `stash note save`, and
  `stash usage-analytics enable` and `disable` still work in the box, because they ask the daemon
  through the socket. So the agent can still make a mount whose source runs any program outside
  the box, as [What stash can reach](#what-stash-can-reach) says, unless the rule above forbids
  the command.
- `stash daemon start`, `stash daemon stop`, `stash delete`, `stash update`, `stash attach`, and
  `stash detach` fail in the box, because each first takes `command.lock` in the data root.
  `stash redrive` fails too, because it reads the mount's files there. Run them on your machine.
- `stash hook` at a session start reads the mount's config from the data root, so in the box it
  can't add the notes of the mount to the session.
- This pack supports only the `stash` CLI, not the MCP server of `stash`.
