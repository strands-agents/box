# npx in a box (`@box/npx`)

The `@box/npx` pack lets the agent run `npx`, and lets an MCP server that `npx` starts download
its package in the box.

## The package of an MCP server

When `box` finds an `npx` server in your agent's settings, the server runs in your project, but its
package, `node`, and npm's settings come from outside it. Your agent can write the project, so
nothing there gets to pick what runs with the server's keys. If your server counted on the project,
change its entry:

- To pin a version, write it in the `args`, such as `["-y", "tickets-mcp@1.4.0"]`. The version in
  your project's `node_modules` isn't used.
- If the server's program has another name than its package, name both:
  `["-y", "-p", "@acme/tools", "tickets-mcp"]`. With `["-y", "tickets-mcp"]`, npm would download the
  package called `tickets-mcp`, and anyone can publish one. So when your project has a program of
  that name but no package of that name, `box` skips the server and says so, and your agent doesn't
  get the entry.
- A registry in the project's `.npmrc` isn't used. Put it in `~/.npmrc` and
  [let the server read that file](../../../docs/cli/profiles-reference.md#install-an-mcp-server-from-a-private-npm-registry),
  or set `npm_config_registry` in the entry's `env`.

## Limitations

A package that is only a folder of your project, such as `npx ./tools/tickets`, doesn't start as an
MCP server, because npm looks for that folder outside the project.

A server that your profile declares itself, in an `[mcp.<name>]` table with a `type` and
`command = ["npx", ...]`, gets none of this. It starts in your project, and `npx` takes a package, a
`node`, or an `.npmrc` that the agent put there. Give that server a folder of its own: make one that
nothing in the box can write, then name its full path in the table's `workspace` and in its
`filesystem.read`. The server runs in that folder too, so write each path in its arguments in full.

On macOS, `npx` from npm 11.19.1 fails with Node 22.22.2 and Node 24.22.1 when it refreshes
its cache lock. npm reports `ECOMPROMISED: Lock compromised`, and the server does not start.
npm 12.2.1 with Node 24.22.1 fails with the same error.
Use npm 10.9.7 with Node 22.22.2 for `npx` servers.
