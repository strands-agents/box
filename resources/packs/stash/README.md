# stash in a box (`@box/stash`)

The `@box/stash` pack lets the agent and its hooks run the `stash` that your `PATH` finds. Add
`@box/stash` to `packs` in your profile. Before `box run`, attach the project to an existing mount
with `stash attach <mount> --no-mcp`.

## What stash can reach

`stash` reaches the Stash daemon on your machine, outside the box, through the data root and the
control socket's folder. It uses the `STASH_DATA_ROOT` and `STASH_CONTROL_ROOT` of the terminal you
run `box run` from, or `~/.stash` and `/tmp/stash-control`. It reads your project, as
[Project access](../../../docs/cli/profiles-reference.md#project-access) allows.

Through the socket, the agent controls the daemon, which runs outside the box as you. With
`stash create` or `stash update` and a config of its own, the agent can make the daemon run any
program on your machine. `stash tool call` reaches the tools of every mount with your credentials.

## Limitations

- By default, this pack lets the agent run any `stash` command. To allow only the commands that
  the agent and its hooks need, add this rule to a file in your profile's `policies`:

  ```text
  @id("stash_client_commands")
  forbid (principal, action == Box::Action::"shell:spawn", resource)
  when {
    context.input.program == "stash" &&
    !(context.input has arg1 && ["search", "note", "hook", "status", "ls"].contains(context.input.arg1))
  };
  ```

  The rule leaves out `stash tool call`, so the agent can't call the tools of a mount's sources. To
  allow them, add `"tool"` to the list.

- This pack supports only the `stash` CLI, not the MCP server of `stash`.
