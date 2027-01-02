# bunx in a box (`@box/bunx`)

The `@box/bunx` pack lets the agent run `bunx`, and lets an MCP server that `bunx` starts download
its package in the box.

## Files the agent can't reach

The pack brings `@box/node-denials` with it, which refuses the agent the files where npm, pnpm,
bun, and Yarn keep a registry login ([`@box/node`](../node/README.md#files-the-agent-cant-reach)).

## Limitations

`bunx` and an MCP server that `bunx` starts can read the folder that holds the `bun` program, but
not the folder above it. With Bun in `~/.bun`, that is `~/.bun/bin`, and not Bun's install cache or
the packages that `bun add -g` installed on your machine. `bunx` keeps the packages it downloads in
the box in a cache of its own.

`bunx` behind a version manager's shim doesn't start in the box, because the box doesn't read the
folder where the version manager keeps the Bun that the shim starts. With mise's shims folder on
`PATH`, `bunx` ends with `bunx is not a valid shim`. Put the `bin` folder of the installed Bun,
and of the installed Node if the version manager also provides it, before the shims folder on
`PATH`, so that `box` finds `bunx` and `node` there.
