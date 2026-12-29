# node in a box (`@box/node`)

The `@box/node` pack lets the agent run the `node` that your `PATH` finds. The other JavaScript
packs, such as `@box/npm`, bring it with them. node keeps its npm cache in the project's `.npm`
folder.

## Files the agent can't reach

The pack brings `@box/node-denials` with it, and so does each pack that builds on `@box/node`. It
refuses the agent the files where npm, pnpm, bun, and Yarn keep a registry login for your user:

| File | Whose | Source |
| --- | --- | --- |
| `~/.npmrc`, and the file `NPM_CONFIG_USERCONFIG` names | npm, and pnpm and bun read it too | [npmrc](https://docs.npmjs.com/cli/configuring-npm/npmrc) |
| `.npmrc` in `XDG_CONFIG_HOME`, or in `~/.config` | bun | [bun's npmrc](https://bun.sh/docs/pm/npmrc) |
| `pnpm/auth.ini` and `pnpm/rc` in `XDG_CONFIG_HOME` or `~/.config`, and on macOS also in `~/Library/Preferences` | pnpm | [pnpm's settings](https://pnpm.io/npmrc) |
| `~/.bunfig.toml`, and `.bunfig.toml` in `XDG_CONFIG_HOME` or `~/.config` | bun | [bunfig](https://bun.sh/docs/runtime/bunfig) |
| `~/.yarnrc.yml` and `~/.yarnrc` | Yarn | [yarnrc](https://yarnpkg.com/configuration/yarnrc) |

Yarn's pages don't name the home folder. Yarn reads a settings file in each folder above your
project, which reaches the one in your home folder, and that file can hold a token. npm also takes
its file's location from the lowercase `npm_config_userconfig`, which the pack doesn't read.

A tool can write its login during a run, so the files don't have to exist. On Linux, a run stops
when an agent grant in your profile names a folder that holds one of them. On macOS it stops while
any listed file in that folder is absent, which is the usual case. When every one of them exists,
the grant loads and the programs in the box still can't reach those files. Grant the subfolder
the agent needs instead.

The entries are on the agent, and on the local MCP servers that `box` declares from the agent's
settings. They aren't on a tool, and `box` doesn't check your project folder against them. If
you run `box` in a folder that holds one of these files, a file that appears during the run is
the agent's to read. `box profile show --full <profile>` lists the entries whose files exist.

The entries don't decide the box's shell or Python, which follow your policy. A rule there that
permits reading the folder also permits reading these files, so keep such a rule to the subfolder
too, or add a `forbid` for the file.

A `.npmrc` or `.yarnrc.yml` inside your project is part of the project, and the agent can read it.
Keep tokens out of it.

## Homebrew

The pack selects the `node` and `homebrew` installation types to find Node's runtime files.
Homebrew's location follows the `node` executable, so you don't need a prefix setting.
See [Root and its steps](../../../docs/cli/packs-reference.md#root-and-its-steps) for the files
each installation type makes available.
