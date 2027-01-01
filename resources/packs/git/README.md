# git in a box (`@box/git`)

The `@box/git` pack lets the agent run the `git` that your `PATH` finds.

## Who a commit is by

A commit in the box has the repository's `user.name` and `user.email`, or yours if the repository sets
none. Your other git settings, such as aliases, signing keys, and logins, stay outside the box.

To put another name on the agent's commits, set `git.user.name` and `git.user.email` in your profile. A
repository's own name still wins.

Without a name, a commit is by `Box Workload`. Without an address, it has `workload@example.invalid`.

## GitHub SSH remotes go over HTTPS

The box has no `ssh` and can't read `~/.ssh`. So `@box/git` sends a GitHub SSH remote over HTTPS
instead. A remote such as `git@github.com:owner/repo.git` or
`ssh://git@github.com/owner/repo.git` works as `https://github.com/owner/repo.git`. Your
project's `.git/config` doesn't change.

## Files the agent can't reach

The pack brings `@box/git-denials` with it, and so do `@box/gh` and `@box/go`, which build on
`@box/git`. It refuses the agent the two files where git's `store` helper keeps each login as
plain text ([git-credential-store](https://git-scm.com/docs/git-credential-store#FILES)):

- `~/.git-credentials`
- `git/credentials` in `XDG_CONFIG_HOME`, or in `~/.config`

It also refuses git's two user settings files, `~/.gitconfig` and `git/config` in
`XDG_CONFIG_HOME` or in `~/.config`, because a header or a URL with a password can be set there
([git's settings files](https://git-scm.com/docs/git-config#FILES)). If `~/.gitconfig` is a link
to a file in your project, the agent can't read or change that file either.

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

## Homebrew

On a Mac, `@box/git` reads Homebrew's `Cellar` and `opt` folders, where git finds its own commands
and curl. It uses `HOMEBREW_PREFIX`, which `brew shellenv` sets, or `/opt/homebrew` when the
variable is absent. If Homebrew is somewhere else and your shell does not set `HOMEBREW_PREFIX`,
add its location to your profile:

```toml
[options]
homebrew.prefix = "/usr/local"
```

## Apple's git

Apple's `/usr/bin/git` cannot find the developer folder from inside a box when full Xcode is
selected. So when your `PATH` finds `/usr/bin/git`, `@box/git` runs the `git` in the developer folder
that `xcode-select -p` reports, such as `/Applications/Xcode.app/Contents/Developer/usr/bin/git`.
The agent still types `git`.

- If `xcode-select -p` fails, the `git` tool is skipped.
- If that folder has no `usr/bin/git`, or its `git` lies where a box can write, the `git` tool is
  skipped with the reason.

## Limitations

- `box` reads your name and address when a run starts, for the folder you start in. An `includeIf` for
  another repository counts only in a run that you start there.
- `box` doesn't find a name that is only in `GIT_AUTHOR_NAME` or `author.name`, and it needs
  `/usr/bin/git`.
- `box` doesn't use a file that a box can write. If your `~/.gitconfig` is a link into the project, as
  with a repository of dotfiles, set the two options.
- An SSH remote on another host than GitHub stops with `cannot run ssh`. Give the project an
  HTTPS remote for that host.
- `[tool.git.network] contain_egress = false` in your profile does not make SSH work. `@box/git`
  still sends GitHub SSH remotes over HTTPS, and the box still has no `ssh`. The setting only makes
  git's HTTPS connections skip the box's gateway, so your policy no longer decides them and the
  agent can point `git` at any host.
- On a Mac, `@box/git` is tested with Homebrew's git and with Apple's git from full Xcode. Apple's
  git from the Command Line Tools alone is not tested yet.

## Troubleshooting

### `git` is skipped because the developer folder holds no `usr/bin/git`

The folder that `xcode-select -p` reports has no `git`. Select a developer folder that has one,
such as with `sudo xcode-select -s /Applications/Xcode.app`, or install Homebrew's git with
`brew install git` so that your `PATH` finds it first.

### `git push` stops with `could not read Username` or `CONNECT tunnel failed, response 403`

With `could not read Username`, the box has no login that GitHub accepts. With `CONNECT tunnel failed,
response 403`, your policy doesn't allow `github.com`. Run `git push` in your own terminal, or give the
box a token, which also allows `github.com`: see
[Push to GitHub with git](../../../docs/cli/profiles.md#push-to-github-with-git).

### `git` stops with `cannot run` or `unable to find remote helper`

If `git worktree add -b` or `git push` over HTTPS stops in the box this way:

- If your git is neither Homebrew's nor Apple's `/usr/bin/git`, install Homebrew's with
  `brew install git`, so that your `PATH` finds it first.
- If it is Homebrew's, check that `HOMEBREW_PREFIX` is set, or set `homebrew.prefix`, as in
  [Homebrew](#homebrew).
