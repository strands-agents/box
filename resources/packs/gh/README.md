# gh in a box (`@box/gh`)

The `@box/gh` pack lets the agent run the GitHub CLI, `gh`, that your `PATH` finds. Add it with
`box profile create <name> --tools git,gh`, or add `@box/gh` to `packs` in your profile.

## Signing in

gh in the box never reads your own gh login. To give it a token, add this route to your profile:

```toml
[egress.github-api]
destinations = ["api.github.com"]
secret.ref = "env://GH_TOKEN"
secret.prefix = "token "
```

Then export `GH_TOKEN` before `box run`. gh holds a placeholder key, and the box puts the real token on
each request to `api.github.com`. Use a token that can do only what you want the agent to do,
such as a fine-grained token with read access to one repository. This is the same route that
[Give the agent a token for another service](../../../docs/cli/profiles.md#give-the-agent-a-token-for-another-service)
shows.

## Files the agent can't reach

The pack brings `@box/gh-denials` with it, which refuses the agent `hosts.yml` in gh's settings
folder: `GH_CONFIG_DIR`, or `gh` in `XDG_CONFIG_HOME`, or `~/.config/gh`. gh writes your token
there as plain text when it finds no system credential store, or when you sign in with
`gh auth login --insecure-storage`
([gh auth login](https://cli.github.com/manual/gh_auth_login)). It also brings git's entries
([`@box/git`](../git/README.md#files-the-agent-cant-reach)).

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

## What gh can reach

`github.com`, `api.github.com`, and the hosts that GitHub sends gh on to:

| Host | Commands |
| --- | --- |
| `results-receiver.actions.githubusercontent.com` | `gh run view --log` and `--log-failed` |
| `codeload.github.com` | `gh release download --archive` |
| `release-assets.githubusercontent.com` | `gh release download`, `gh extension install` |

Every program in the box can reach these hosts, not only gh.

## Limitations

- The route above covers only gh's API calls. git over HTTPS, the git that gh starts included,
  gets no credential from it. For git, add the `github.com` route in
  [Push to GitHub with git](../../../docs/cli/profiles.md#push-to-github-with-git).
- These stop at a deny: `gh run download`, a single job's log (`gh api .../actions/jobs/<id>/logs`,
  and the per-job fallback of `gh run view --log`), `gh release upload`, the `gh gist` commands,
  `gh attestation verify`, and `gh codespace`.
- On macOS, gh must be 2.101.0 or later.
