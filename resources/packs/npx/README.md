# npx in a box (`@box/npx`)

The `@box/npx` pack lets the agent run `npx`, and lets an MCP server that `npx` starts download
its package in the box.

## The package of an MCP server

When `box` finds an `npx` server in your agent's settings, the server runs in your project, but its
package, `node`, and npm's settings come from outside it. Your agent can write the project, so the
project doesn't get to pick the package that runs with the server's keys. `box` starts an entry only
when it knows each word that `npx` reads:

| What | How to write it |
| --- | --- |
| A package by its name | `tickets-mcp`, `@acme/server@1.4.0` |
| A package on GitHub, GitLab, or Bitbucket | `github:acme/server`, or `acme/server`; `gitlab:acme/server`; `bitbucket:acme/server` |
| A package at an address | `https://example.com/server.tgz`, `git+https://example.com/server.git` |
| A package on your machine, outside your project | Its full path, such as `~/src/shared/tickets`, in letters, digits, spaces, and `. _ - + @ ( ) , ' &`. See [Local packages](#local-packages). |
| A program with another name than its package | `-p @acme/tools tickets-mcp` |
| An option before the package | `-y`, `-q`, and `-s`, or their long names, `--verbose`, `--loglevel`, `--registry`, and `--@acme:registry=<url>`. `--prefer-online`, `--prefer-offline`, `--ignore-scripts`, `--legacy-peer-deps`, `--audit`, and `--fund`, alone or with `=true` or `=false`. `--prefix` takes a full path outside your project. `--node-options` takes only a limit, such as `--max-old-space-size=4096`. |

With any other word, such as `-c` or `./tools/tickets`, `box` skips the server and says what to write, and
your agent doesn't get the entry. Leave out `--no-install`: with it, npm doesn't download the server, and
the box doesn't have it yet. A setting such as `--before` can go in the entry's `env`, as
`npm_config_before`. What follows the package or its program goes to the server, and `box` doesn't read it
([Limitations](#limitations)).

If your server counted on the project, change its entry:

- To pin a version, write it in the `args`, such as `["-y", "tickets-mcp@1.4.0"]`. The version in
  your project's `node_modules` isn't used.
- If the server's program has another name than its package, name both:
  `["-y", "-p", "@acme/tools", "tickets-mcp"]`. With `["-y", "tickets-mcp"]`, npm would download the
  package called `tickets-mcp`, and anyone can publish one. So when your project has a program of
  that name but no package of that name, `box` skips the server and says so. A version in the entry,
  such as `tickets-mcp@1.4.0`, also starts it.
- A local package, such as the project itself, `packages/tickets` in a monorepo, or one that `npm link`
  put in the project's `node_modules`, isn't used either. When the entry names it without a version, or by
  its path, `box` skips the server. To download the published package, write its version. To run the local
  one, [declare the server in your profile](#a-package-in-the-project).
- A registry in the project's `.npmrc` isn't used. When that file names another registry than npm's
  public one for the server's package, such as `@acme:registry=https://npm.example.com` for
  `@acme/server`, `box` skips the server and says so. Without that, npm would ask the public registry
  for `@acme/server`, and whoever has that name there would get the server's keys. `box` checks the
  package that the command names, not the packages it depends on. To start the server, name the
  registry outside the project:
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

## Local packages

`box` starts `npx` outside your project, so a package on your machine needs its full path in the entry,
such as `["-y", "~/src/shared/tickets"]`. Let the server read and change that folder, because npm makes
the program in it executable. In your profile:

```toml
[mcp.tickets.filesystem]
read = ["~/src/shared/tickets"]
write = ["~/src/shared/tickets"]
```

### A package in the project

Your agent can change a package in your project, and the server then runs that code with its keys. So `box`
starts one only when your profile declares the server itself. First make a folder for npm, one that nothing
in the box can write:

```sh
mkdir -p ~/box-npx/cache
```

Then write the whole server in your profile. Its command and the entry's `args` need the same words, with
each path in full:

```toml
[mcp.tickets]
type = "stdio"
command = ["npx", "-y", "~/src/my-app/tools/tickets"]
workspace = "/Users/you/box-npx"      # npx starts here, and so does the server

[mcp.tickets.env]                     # the entry's own variables go here too
npm_config_cache = "~/box-npx/cache"
npm_config_script_shell = "/bin/sh"   # on a Mac, npm's own search for sh fails in the box

[mcp.tickets.filesystem]
read = ["~/box-npx", "~/src/my-app/tools/tickets", "~/.nvm/versions/node/v24.21.0"]
write = ["~/box-npx/cache", "~/src/my-app/tools/tickets"]
```

The last folder in `read` holds your Node.js: `realpath "$(which node)"` prints a file in its `bin`. For
Homebrew's Node.js, name `bin`, `Cellar`, `etc`, `lib`, and `opt` in `/opt/homebrew` in its place.

Don't leave out `workspace`. Without it, `npx` starts in your project and takes a `node`, a package, or an
`.npmrc` that your agent put there.

## Limitations

`box` doesn't look at the words after the package, and one of them can name a file in your project.
`npx -y tsx ./src/server.ts` starts: tsx comes from npm, but the server is `./src/server.ts`, which your
agent can change, and it runs with the server's keys. Keep such a file outside your project, name it by
its full path, and let the server read it.

Your agent can also change a package outside your project when your profile lets it write that folder.
`box` doesn't check that.

`box` doesn't see what a program does. A script outside your project that starts a file of your project
still does so. So does a hard link to that file, because its path doesn't show the project.

When only your `~/.npmrc` names the registry of `@acme/server`, npm doesn't see that line in the box, and it
asks the public registry for that name. `box` doesn't check that either.
[Let the server read the file](../../../docs/cli/profiles-reference.md#install-an-mcp-server-from-a-private-npm-registry).

When an entry sets `HOME` to a folder in your project, npm reads an `.npmrc` there. Your agent can write
that file, and a line in it can name another package. Set `npm_config_userconfig` in the same `env` to the
full path of a file outside your project, such as `/Users/you/.npmrc`.

npm before 8.18 starts a server in the npm cache instead of in your project, and `box` can't check where npm
found it. Use Node.js 18.12 or later, which brings a later npm.

On macOS, `npx` from npm 11.19.1 fails with Node 22.22.2 and Node 24.22.1 when it refreshes
its cache lock. npm reports `ECOMPROMISED: Lock compromised`, and the server does not start.
npm 12.2.1 with Node 24.22.1 fails with the same error.
Use npm 10.9.7 with Node 22.22.2 for `npx` servers.

## Troubleshooting

### `MCP server "tickets" exited with status 126 during startup`

npm found the server's program only through a link into your project, such as the one that `npm link` puts
in npm's global folder. Or npm found no program, only its name, in a package that a folder of yours already
has, such as your home or a `--prefix` folder. Such a package can be a link into your project. Your agent
could change what starts and get the server's keys, so `box` doesn't start it. Do one of these:

- To run the published package, name it with `-p`, as in
  `["-y", "-p", "tickets-mcp@1.4.0", "tickets-mcp"]`. npm then starts the program of that name, and doesn't
  look in its global folder. For a package such as `@acme/server`, that is the name in the `bin` of its
  `package.json`. Or take the link out, as with `npm rm -g tickets-mcp`.
- To run the package in your project, [declare the server in your profile](#a-package-in-the-project).
