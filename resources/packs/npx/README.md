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
  get the entry. A version in the entry, such as `tickets-mcp@1.4.0`, also starts it.
- A local package, such as the project itself, `packages/tickets` in a monorepo, or one that you linked
  with `npm link`, isn't used either. When the entry names it without a version, or by its path, `box`
  skips the server. To download the published package, write its version. To run the local one,
  declare the server in your profile. [Limitations](#limitations) says what the agent can then change.
- A registry in the project's `.npmrc` isn't used. When that file names another registry than npm's
  public one for the server's package, such as `@acme:registry=https://npm.example.com` for
  `@acme/server`, `box` skips the server and says so, and your agent doesn't get the entry. Without
  that, npm would ask the public registry for `@acme/server`, and whoever has that name there would
  get the server's keys. `box` checks the package that the command names, not the packages it depends
  on. To start the server, name the registry outside the project:
  - Copy the line to `~/.npmrc` and
    [let the server read that file](../../../docs/cli/profiles-reference.md#install-an-mcp-server-from-a-private-npm-registry).
    The line can stay in the project too.
  - Or set `npm_config_registry` in the entry's `env`.
- A variable in the package, or in an option before it, such as `npx -y ${TICKETS_PACKAGE}` or
  `npx --registry ${NPM_REGISTRY} tickets-mcp`, gets its value from your agent, which could then choose
  what runs with the server's keys. So `box` skips the server. Write those words out. A variable after
  the package goes to the server, and `npx -y @acme/server ${WORKSPACE}` starts.
- The server's `PATH` doesn't hold the project's `node_modules/.bin`. A server that starts `eslint` or
  `tsc` by name doesn't find the project's copy. Where the server lets you choose the command, give it
  the full path, or `npx eslint`.

## Limitations

When the package in an entry is a path into your project, such as `npx ./tools/tickets` or the full path
of that folder, `box` skips the server and says so, because the agent can change the code there. Your
agent doesn't get the entry.

`box` also skips a relative path that leads out of your project, such as `npx ../shared/tickets`, because
it starts `npx` in another folder. Write the full path in the entry, and let the server read and change
that folder, because npm makes the program in it executable. In your profile:

```toml
[mcp.tickets.filesystem]
read = ["~/src/shared/tickets"]
write = ["~/src/shared/tickets"]
```

A server that your profile declares itself, in an `[mcp.<name>]` table with a `type` and
`command = ["npx", ...]`, gets none of this. It starts in your project, and `npx` takes a package, a
`node`, or an `.npmrc` that the agent put there. Give that server a folder of its own: make one that
nothing in the box can write, then name its full path in the table's `workspace` and in its
`filesystem.read`. The server runs in that folder too, so write each path in its arguments in full.

On macOS, `npx` from npm 11.19.1 fails with Node 22.22.2 and Node 24.22.1 when it refreshes
its cache lock. npm reports `ECOMPROMISED: Lock compromised`, and the server does not start.
npm 12.2.1 with Node 24.22.1 fails with the same error.
Use npm 10.9.7 with Node 22.22.2 for `npx` servers.
