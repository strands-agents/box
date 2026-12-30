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
