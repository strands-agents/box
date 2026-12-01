# stash in a box (`@box/stash`)

The `@box/stash` pack lets the agent and its hooks run the `stash` that your `PATH` finds. Add
`@box/stash` to `packs` in your profile. Before `box run`, attach the project to an existing mount
with `stash attach <mount> --no-mcp`.

## What stash can reach

`stash` reaches the Stash daemon on your machine, outside the box, through the data root and the
control socket's folder. It uses the `STASH_DATA_ROOT` and `STASH_CONTROL_ROOT` of the terminal you
run `box run` from, or `~/.stash` and `/tmp/stash-control`. It reads your project, as
[Project access](../../../docs/cli/profiles-reference.md#project-access) allows.

## Limitations

- By default, this pack lets the agent run any `stash` command. To further scope down the agent's
  access, add a rule to a file in your profile's `policies`.

  For example, to allow only searches of the mount `my-mount`, use:

  ```text
  @id("stash_search_my_mount")
  forbid (principal, action == Box::Action::"shell:spawn", resource)
  when {
    context.input.program == "stash" &&
    !(context.input.command like "stash search my-mount *")
  };
  ```

- This pack supports only the `stash` CLI, not the MCP server of `stash`.
