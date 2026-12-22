# stash in a box (`@box/stash`)

The `@box/stash` pack lets the agent and its hooks run the `stash` that your `PATH` finds. Add
`@box/stash` to `packs` in your profile. Before `box run`, attach the project to an existing mount
with `stash attach <mount> --no-mcp`.

## What stash can reach

`stash` reaches the Stash daemon on your machine, outside the box, through the data root and the
control socket's folder. It uses the `STASH_DATA_ROOT` and `STASH_CONTROL_ROOT` of the terminal you
run `box run` from, or `~/.stash` and `/tmp/stash-control`. It reads your project, as
[Project access](../../../docs/cli/profiles-reference.md#project-access) allows.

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
    (context.input.program == "stash" || context.input.program_path like "*/stash") &&
    !(context.input.command like "stash search my-mount *" ||
      context.input.command == "stash status my-mount" ||
      context.input.command == "stash tool list my-mount" ||
      context.input.command like "stash tool list my-mount *" ||
      context.input.command like "stash tool call my-mount *" ||
      context.input.command like "stash note save my-mount *" ||
      context.input.command like "stash hook --name my-mount *")
  };
  ```

  The rule names `stash` by `program`, the first word of the command, and by `program_path`, the
  file that runs. So it also applies when the command names a file called `stash` by its path.
  When the `stash` on your `PATH` is a link to a file with another name, which an npm install can
  be, compare that file's path as well.

- This pack supports only the `stash` CLI, not the MCP server of `stash`.
