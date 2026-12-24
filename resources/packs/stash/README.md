# stash in a box (`@box/stash`)

The `@box/stash` pack lets the agent and its hooks run the `stash` that your `PATH` finds. Add
`@box/stash` to `packs` in your profile. Before `box run`, attach the project to an existing mount
with `stash attach <mount> --no-mcp`.

## What stash can reach

`stash` reaches the Stash daemon on your machine, outside the box, through the control socket's
folder, which it reads and writes. In the data root it reads and writes one file, `daemon.lock`,
which it opens to check that the daemon runs. It can't read or change the rest of the data root:
the daemon's state, and each mount's config, notes, queues, and logs. It uses the
`STASH_DATA_ROOT` and `STASH_CONTROL_ROOT` of the terminal you run `box run` from, or `~/.stash`
and `/tmp/stash-control`. It reads your project, as
[Project access](../../../docs/cli/profiles-reference.md#project-access) allows.

Start the daemon on your machine before `box run`, so that `daemon.lock` and the socket exist when
the box starts.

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
    context.input.program == "stash" &&
    !(context.input.command like "stash search my-mount *" ||
      context.input.command == "stash status my-mount" ||
      context.input.command == "stash tool list my-mount" ||
      context.input.command like "stash tool list my-mount *" ||
      context.input.command like "stash tool call my-mount *" ||
      context.input.command like "stash note save my-mount *" ||
      context.input.command like "stash hook --name my-mount *")
  };
  ```

- The rule above limits the commands that the agent runs. The agent still reaches the daemon
  through those commands, and `stash tool call` runs the tools of the mount with the credentials
  of its sources.
- `stash search` prints its results and warns that it could not open the mount's search log,
  because that log is in the data root. The daemon still serves the search.
- The commands that change a mount or the daemon work on files in the data root, so they fail in
  the box: `stash daemon start`, `stash daemon stop`, `stash delete`, and `stash redrive`, for
  example. Run them on your machine.
- `stash hook` at a session start reads the mount's config from the data root, so in the box it
  can't add the notes of the mount to the session.
- This pack supports only the `stash` CLI, not the MCP server of `stash`.
