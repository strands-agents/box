# OpenCode in a box (`@box/opencode`)

The `@box/opencode` [pack](../../../docs/cli/how-box-works.md#packs) runs OpenCode in a box, with its
model on Amazon Bedrock, the Anthropic API, or the OpenAI API. It is tested with OpenCode 2.5.1 to 2.7.0.
You also need git.

This page covers what's specific to OpenCode. If you haven't used `box` before, start with
[Get started](../../../docs/cli/getting-started.md), and for profiles in general, see
[Profiles](../../../docs/cli/profiles.md).

## Make a profile and run OpenCode

```sh
box profile create opencode
```

`box` asks which model provider to use, the region and how to sign in if you pick Bedrock
([Sign in](../bedrock/README.md#sign-in)), and which
[policy](../../../docs/cli/how-box-works.md#policy) to use. For the Anthropic or OpenAI API, export
`ANTHROPIC_API_KEY` or `OPENAI_API_KEY` in the terminal that runs `box run`. The box adds the key to
each request, and OpenCode gets a stand-in value, never your key.

Then start OpenCode from your project directory. Arguments after `--` go to OpenCode:

```sh
box run opencode
box run opencode -- run "Explain this repository"
```

Each `box run` has an OpenCode server of its own, which ends with the run. Your sessions stay, so
OpenCode lists them the next time you start the same profile.

When OpenCode ends, it prints a line such as `Continue  opencode -s ses_...`. Typed like that, it opens
OpenCode outside the box. To go on in the box, run:

```sh
box run opencode -- -s ses_...
```

## OpenCode's free models are off

OpenCode has models of its own that need no key and run at opencode.ai. In a box they are off. OpenCode
sends an early prompt, such as the one of `--prompt`, to the first model that is ready, and that can be a
free one, even when your project's `opencode.json` names another model.

To use them, set this under `[options]` in the profile. Every program in the box can then reach
opencode.ai:

```toml
opencode.free-models = true
```

With this option off, OpenCode still asks `models.opencode.ai` for its list of models at each start, as it
does outside a box. The `scoped` and `locked` policies block that request, and OpenCode starts without it.

## What stays on your machine

OpenCode in the box starts with its own defaults. Your settings, agents, commands, skills, MCP servers,
and the keys that you saved with `opencode auth login` don't come in. OpenCode still reads your
project's own `opencode.json`, `.opencode/` folder, and `AGENTS.md`. A `shell` there doesn't count, because
the box has one shell of its own. Your organization's managed settings apply too, except settings that it
deploys for one user of a Mac.

Don't sign in with `opencode auth login` in the box: it saves the key where the agent can read it.

## Limitations

- When your project's `opencode.json` names a model of a provider that it describes itself, OpenCode can
  send `--prompt` to your profile's provider instead. It does the same outside a box.
  `opencode run "..."` uses the model of that file. On the screen, wait until the line below the prompt
  names your model.
- Your project's `opencode.json` can name another model or another server. It can do so for only the small
  request that makes a session's title, and that request holds your first prompt. With the `open` policy the box reaches
  that server, as OpenCode does outside a box.
- Code in your project's `.opencode/plugins/` starts with OpenCode, with no question, and can read the
  sessions of this profile. `OPENCODE_DISABLE_PROJECT_CONFIG` doesn't stop all of it. In a repository
  that you don't trust, read `opencode.json` and all of `.opencode/` before you start, or use a profile
  of its own with the `scoped` policy.
- OpenCode can start git itself, because undo needs it. So a policy rule about `git`, such as one that
  forbids `git commit`, holds for the box's shell, and not for a git that OpenCode or a plugin starts.
- A dev server doesn't start: no program that OpenCode's shell starts can listen on a port, not even on
  `127.0.0.1`, and no setting changes that yet. Run it in a terminal outside the box. See
  [Servers in the box](../../../docs/cli/limitations.md#servers-in-the-box).
- OpenCode's terminal panel doesn't open a shell. Shell commands that you start with `!` work.
- `/editor` finds no editor, and Ctrl+Z doesn't suspend OpenCode.
- OpenCode doesn't notice a settings file that changes while it runs. Start the box again after a
  change.
- Formatters don't run.
- OpenCode's cache is new at each start, so OpenCode installs each plugin from npm again.
- A commit that OpenCode makes in a git worktree of its own lands on the branch of your project.
- An MCP server that runs on your machine doesn't start from your project's `opencode.json`, such as one
  on Node.js.
- Start the box from your repository's root. In a folder below it, OpenCode doesn't see the repository.
- The agent can change `opencode.json` and `.opencode/` in your project, and OpenCode on your machine
  uses them the next time you start it there. Check them with `git status` and `git diff` first. See
  [The agent can plant code that runs outside the box later](../../../docs/cli/limitations.md#the-agent-can-plant-code-that-runs-outside-the-box-later).

## Troubleshooting

### OpenCode asks you to connect an integration

Your profile has no model provider. OpenCode says `No provider selected` below the prompt and opens
"Connect an integration" when you send something, and `opencode run` stops with `No model is available
for session`. Don't enter a key there: OpenCode saves it where the agent can read it. Quit, add
`"@box/bedrock"`, `"@box/anthropic"`, or `"@box/openai"` to `packs` in the profile, and start the box again.
For Anthropic or OpenAI, export the key first.

Until then, a `!` command doesn't run either, and its text stays in the prompt. Clear the prompt, and Ctrl+C
quits.

### `Standalone server exited before reporting readiness`

On a Mac, `box` gives OpenCode's server its port in the variable `BOX_OWN_PORT`. If your profile sets that
variable in `[agent.env]`, the server asks for a port that the box doesn't open. Remove the line.

If your profile has no such line, your OpenCode can be newer than this pack knows. Go back to the last
version that is tested: `npm install -g @opencode/cli@2.7.0`.

### `opencode` isn't found

`box` looks for `opencode` on your `PATH`. OpenCode's install script, `npm install -g @opencode/cli`, and
Homebrew each put it there. If your `opencode` is a launcher script, such as one from pnpm or Volta, set
`opencode.path` under `[options]` to the real program, `bin/opencode.exe` in the `@opencode/cli`
package.
