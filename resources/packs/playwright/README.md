# The Playwright MCP server in a box (`@box/playwright`)

The `@box/playwright` pack lets the [Playwright MCP server](https://github.com/microsoft/playwright-mcp)
drive a headless Chromium in the box, so the agent can open pages, read them, click, and take
screenshots. The [pack](../../../docs/cli/how-box-works.md) grants the server its browsers, its
fonts on Linux, and on macOS the Mach service that Chromium's processes use to find each other.
It can't change how your agent starts the server, so you add the server, a few variables, and
the server's own folder yourself.

This page was tested with `@playwright/mcp` 0.0.86 and Claude Code, on Linux and on macOS. You
need `box` set up for Claude Code
([Get started](../../../docs/cli/getting-started.md)), and Node.js with `npx` on your `PATH`.

## Set it up

1. Download the browsers on your machine, outside the box, into a folder of their own. The server
   in the box can read them but not download them:

   ```sh
   PLAYWRIGHT_BROWSERS_PATH="$HOME/.box-playwright-browsers" npx -y @playwright/mcp@0.0.86 install-browser chromium
   ```

   This puts Chromium and its headless shell in `~/.box-playwright-browsers`, on Linux and on
   macOS. The pack lets the server read that folder and nothing else of Playwright's. Playwright's
   own cache folder, `~/.cache/ms-playwright` on Linux or `~/Library/Caches/ms-playwright` on
   macOS, also holds browser profiles, which can keep saved logins, so the pack doesn't grant it.
   A server that you also run outside the box with `--browser chromium` still looks for its
   browser in that cache folder, so for it, run the command once more without the variable.

   Set the variable for this one command, as shown, and don't `export` it. Older versions of the
   Playwright MCP server, such as 0.0.75, keep their browser profile in the folder that the
   variable names, where the server in the box could read it.

2. Make a folder for the server's settings, temporary files, and sockets. Name it after the
   profile you'll make in step 4, so each profile gets its own. The server writes there, and the
   agent can't:

   ```sh
   mkdir -p -m 700 ~/.box-playwright/playwright
   ```

3. Add the server to Claude Code. Keep the version and the `--proxy-server` argument exactly as
   written:

   ```sh
   claude mcp add-json --scope user playwright '{"type":"stdio","command":"npx","args":["@playwright/mcp@0.0.86","--proxy-server=${HTTPS_PROXY:-}"]}'
   ```

   In the box, Claude Code fills in `${HTTPS_PROXY:-}` with the box's proxy URL, which holds a
   token for the run. Chromium needs the server to pass it on to reach any site. On macOS,
   Chromium reads no proxy variable. On Linux, it reads them and leaves out the token, so the box
   refuses each request. Outside a box it's empty, and Playwright runs with no proxy, so the same
   entry works on your machine too.

4. Make a profile that imports your MCP servers and uses this pack. Put your model provider in
   place of `bedrock`, such as `anthropic`. The policy you pick decides which sites the browser
   can open:

   ```sh
   box profile create playwright --with claude,bedrock,playwright --option claude.import-mcp=true
   ```

5. Add the server's settings for the box to the end of
   `~/.strands/box/profiles/playwright/profile.toml`. They apply only in the box, so the server
   runs as usual outside it, and `${{ home }}` stands for your home folder. With another profile
   name, put it in place of `playwright` in the folder's path, here and in step 2. If the file already has an `[agent.env]` table, add the
   `MCP_TIMEOUT` line to that table instead. On Linux:

   ```toml
   [agent.env]
   MCP_TIMEOUT = "240000"   # 4 minutes for npx to download the server on the first run

   [mcp.playwright.env]
   PLAYWRIGHT_MCP_BROWSER = "chromium"
   PLAYWRIGHT_MCP_HEADLESS = "true"
   PLAYWRIGHT_MCP_ISOLATED = "true"
   PLAYWRIGHT_MCP_SANDBOX = "false"
   PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS = "true"
   HOME = "${{ home }}/.box-playwright/playwright"
   TMPDIR = "${{ home }}/.box-playwright/playwright"
   PLAYWRIGHT_BROWSERS_PATH = "${{ home }}/.box-playwright-browsers"

   [mcp.playwright.filesystem]
   read = ["${{ home }}/.box-playwright/playwright"]
   write = ["${{ home }}/.box-playwright/playwright"]
   ```

   On macOS, the server also needs the path to Chromium's headless shell, because the full
   Chromium stops at launch in a box:

   ```toml
   [agent.env]
   MCP_TIMEOUT = "240000"   # 4 minutes for npx to download the server on the first run

   [mcp.playwright.env]
   PLAYWRIGHT_MCP_BROWSER = "chromium"
   PLAYWRIGHT_MCP_HEADLESS = "true"
   PLAYWRIGHT_MCP_ISOLATED = "true"
   PLAYWRIGHT_MCP_SANDBOX = "false"
   PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS = "true"
   HOME = "${{ home }}/.box-playwright/playwright"
   TMPDIR = "${{ home }}/.box-playwright/playwright"
   PLAYWRIGHT_BROWSERS_PATH = "${{ home }}/.box-playwright-browsers"
   PLAYWRIGHT_MCP_EXECUTABLE_PATH = "${{ home }}/.box-playwright-browsers/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell"

   [mcp.playwright.filesystem]
   read = ["${{ home }}/.box-playwright/playwright"]
   write = ["${{ home }}/.box-playwright/playwright"]
   ```

   Check that the file exists with `ls ~/.box-playwright-browsers`. If its
   `chromium_headless_shell-<number>` folder has another number, use that one. On an Intel Mac,
   the folder ends in `mac-x64` instead of `mac-arm64`.

6. Start the agent from your project, and ask it to use the browser:

   ```sh
   cd ~/src/my-app
   box run playwright
   ```

   For instance, ask "Open https://example.com and take a screenshot". When `box run` finds the
   server, it prints `MCP server playwright declared from ~/.claude.json`, and `/mcp` in Claude
   Code shows whether it connected. Screenshots land in `.playwright-mcp/` in your project.

### What the settings do

| Setting | Why the box needs it |
| --- | --- |
| `PLAYWRIGHT_MCP_SANDBOX = "false"` | Chromium can't start its own sandbox inside the box's sandbox. |
| `PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS = "true"` | Chromium doesn't trust the certificate that the box makes for each run. |
| `PLAYWRIGHT_MCP_HEADLESS` | The box has no screen. |
| `PLAYWRIGHT_MCP_ISOLATED` | The browser starts with a fresh profile each time, so one run's cookies and logins don't carry into the next. |
| `HOME` | Chromium writes its settings and crash reports under `HOME`, and the box gives the server no home of its own. |
| `TMPDIR` | Chromium and Playwright put their sockets under `TMPDIR`. The folder the box would give the server otherwise has a path too long for a socket. |
| `[mcp.playwright.filesystem]` | The server's own folder, one per profile, so one profile's server can't reach another's browser. |
| `PLAYWRIGHT_BROWSERS_PATH` | The browsers are in the folder from step 1. Without it, Playwright looks for them in its cache folder under `HOME`. |

## Update Playwright

When you move to a newer `@playwright/mcp`:

1. Run step 1's command again with the new version.
2. Replace the server entry: run `claude mcp remove --scope user playwright`, then run step 3
   with the new version.
3. The box keeps the server entry it saved on the first run, so follow the
   [refresh steps](../../../docs/cli/troubleshooting.md#box-lists-an-mcp-server-but-my-agent-doesnt-show-it)
   to bring in the new one.
4. On macOS, update the number in `PLAYWRIGHT_MCP_EXECUTABLE_PATH`. Run
   `ls ~/.box-playwright-browsers` and use the highest `chromium_headless_shell-<number>`.

## Switch from Playwright's cache folder

If you set the server up when the pack read the browsers from Playwright's own cache folder,
`ms-playwright`, `box run` stops until `~/.box-playwright-browsers` is there, and its message
names the command to run. Do these once:

1. Run step 1's command, with the version in your server entry. It downloads the browsers again,
   into the new folder, and leaves Playwright's cache folder as it is. Don't copy, move, or link
   the old folder instead, because its browser profiles would come along.
2. In `~/.strands/box/profiles/playwright/profile.toml`, change `PLAYWRIGHT_BROWSERS_PATH` to
   `"${{ home }}/.box-playwright-browsers"`. On macOS, also change the folder at the start of
   `PLAYWRIGHT_MCP_EXECUTABLE_PATH`, as in step 5. With the old value, the server can't read the
   browsers: on Linux the browser reports `is not installed`, and on macOS that the
   `executable doesn't exist`.
3. If you added `~/.cache/ms-playwright` or `~/Library/Caches/ms-playwright` to a `read` list in
   your profile, take it out. The pack refuses that folder to the server, so the run stops until
   the line is gone. With `XDG_CACHE_HOME` set, Playwright's cache folder is
   `$XDG_CACHE_HOME/ms-playwright`. Take a line for it out too: the pack doesn't name that
   folder, so the run doesn't stop to remind you.

Do steps 2 and 3 in each profile that uses the pack. With another profile name, put it in place
of `playwright` in the folder's path.

## Limitations

- Chromium's own sandbox is off, so the box's sandbox is all that holds its renderers. A page
  that breaks out of a renderer gets what the server has: your project, its folder in
  `~/.box-playwright`, the browsers in `~/.box-playwright-browsers` to read, and the sites your
  policy allows.
- Chromium accepts any certificate, so it can't warn you about a bad one. The box still checks
  each site's certificate against your machine's trusted certificates before it passes the page
  on, and the request fails when that check does.
- With its own `HOME`, `npx` doesn't read your `~/.npmrc`. For a private registry, see
  [Install an MCP server from a private npm registry](../../../docs/cli/profiles-reference.md#install-an-mcp-server-from-a-private-npm-registry).
- The server can write anywhere in your project, not only `.playwright-mcp/`.
- The browser reaches only the sites your profile's [policy](../../../docs/cli/how-box-works.md)
  allows. A site you allow for the browser is open to every program in the box, not only the
  browser.
- The browser is a headless Chromium. Firefox, WebKit, and a browser window aren't tested.
- Another agent needs the same server entry, with its own way to fill in `HTTPS_PROXY`.
- The server's processes hold the box's proxy URL, with the run's token, in their arguments while
  the box runs. Another user on your machine can read the arguments of a process, and with the
  token that user's programs can send requests through the box.
- The pack's grants are for a server that runs in the box. A server that you start yourself and
  reach at a URL, such as `npx @playwright/mcp --port 8931`, runs outside the box, so `box` leaves
  the pack's grants out of it, and `box profile show` lists each one it leaves out. With such a
  server, and in a profile that uses the pack with no Playwright server at all, `box run` and
  `box profile show` still stop until `~/.box-playwright-browsers` exists, so make it with
  `mkdir -p ~/.box-playwright-browsers`. It can stay empty.
- On Linux, the pack refuses Playwright's cache folder at `~/.cache/ms-playwright`. With
  `XDG_CACHE_HOME` set, Playwright keeps that folder at `$XDG_CACHE_HOME/ms-playwright`, which
  the pack doesn't name. Nothing the pack grants reaches it, so don't add it to a `read` list
  or link to it.
- On macOS, the server may register and look up Chromium's
  `org.chromium.Chromium.MachPortRendezvousServer.<pid>` services. A lookup reaches whichever
  process registered that name, on your machine too, and the box's policy doesn't see the
  messages. The server can register these names for any process ID, and a name it holds is taken
  from the rest of your machine, so a Chromium outside the box can fail to start while the box
  runs.

## Troubleshooting

The server's error output goes nowhere in a box. A browser that fails to start shows its log in
the tool's error instead, so ask the agent to quote that error. To see why the server itself
won't start, run `npx @playwright/mcp@0.0.86` on your machine.

### A folder `is not there`

The run stops with:

```text
strands-box: error[B0102]: `[mcp.playwright]` filesystem entry "/home/you/.box-playwright/playwright" is refused: /home/you/.box-playwright/playwright is not there
```

Make the folder as in step 2, with the same profile name as in step 5. A message that names
`.box-playwright-browsers` says how to fill it, which is step 1.

### The server never connects

The agent reports that `playwright` is still connecting. On the first run, `npx` downloads the
server, so give it time with `MCP_TIMEOUT`, as in step 5. When Claude Code has many other MCP
servers, it starts a few at a time, and slow ones can hold this one back. Add
`MCP_SERVER_CONNECTION_BATCH_SIZE = "10"` under `[agent.env]`.

### The browser crashes or rejects every page

Each of these messages means that one setting from step 5 is missing:

| Message | Setting |
| --- | --- |
| `chrome_crashpad_handler: --database is required` | `HOME` |
| `Socket directory path is too long` or `Socket path too long` | `TMPDIR` |
| `ERR_CERT_AUTHORITY_INVALID` | `PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS` |

### `ERR_NAME_NOT_RESOLVED` or `ERR_PROXY_CONNECTION_FAILED` on macOS

Chromium isn't going through the box's proxy, and the box has no DNS. Check that the server entry
has `--proxy-server=${HTTPS_PROXY:-}` exactly, with the `:-`. Without the `:-`, Claude Code leaves
`${HTTPS_PROXY}` as text, and Chromium tries that text as its proxy. If you changed the entry, follow the refresh steps in
[Update Playwright](#update-playwright).

### `ERR_INVALID_AUTH_CREDENTIALS` on Linux

Chromium reached the box's proxy without the run's token, so the box refused each request and
recorded no denial for it. The server entry doesn't pass `--proxy-server=${HTTPS_PROXY:-}`, or the
box still has an older copy of the entry. Write the entry as in step 3, and follow the refresh
steps in [Update Playwright](#update-playwright).

### `bootstrap_check_in` fails with `Permission denied (1100)` on macOS

The browser stops at launch, and the tool's error shows:

```text
FATAL:base/apple/mach_port_rendezvous_mac.cc:159] Check failed: kr == KERN_SUCCESS. bootstrap_check_in org.chromium.Chromium.MachPortRendezvousServer.8825: Permission denied (1100)
```

The box refused the Mach service that Chromium's processes use to find each other. The pack
grants it to a server named `playwright`, so check that `box profile show <profile> --full` has
an `[mcp.playwright.mach]` table. If it doesn't, the profile doesn't use `@box/playwright`, or
your agent's entry gives the server another name.

### `is not installed`, `executable doesn't exist`, or `icudtl.dat not found in bundle`

The server can't read the browsers. Run step 1, and check that `PLAYWRIGHT_BROWSERS_PATH` is the
folder that step 1 names, not Playwright's cache folder
([Switch from Playwright's cache folder](#switch-from-playwrights-cache-folder)). If you keep the
browsers in another folder, give the server that folder in your profile:

```toml
[mcp.playwright.filesystem]
read = ["/opt/playwright-browsers"]
```

Use a folder that holds only browsers. Don't give the server `~/.cache/ms-playwright` or
`~/Library/Caches/ms-playwright`, because Playwright keeps browser profiles there too, and they
can hold saved logins. The pack's own folder still has to exist, so keep
`~/.box-playwright-browsers`, even empty.

On macOS, also check the folder and the number in `PLAYWRIGHT_MCP_EXECUTABLE_PATH`
([Update Playwright](#update-playwright)).

### Pages have no text on Linux

A screenshot shows the page's background and images but no text, and a click fails with
`element is not visible`. Chromium can't read the fonts. The pack gives the server `/etc/fonts`
and `/usr/share/fonts`, so if your fonts are somewhere else, add that folder under
`[mcp.playwright.filesystem]`, as above. Your profile's grants add to the pack's.

### `box profile show` says it dropped `filesystem` or `mach`

```text
! dropped `mach` from MCP server playwright (from ~/.claude.json): set in .../packs/playwright/pack.toml, and a remote server has no process in the box to grant it to
```

Your agent's entry reaches Playwright at a URL, so the server runs outside the box and the pack's
grants don't apply to it. The run goes on. To run the server in the box instead, replace the
entry with the one in step 3.

### A screenshot is refused

`browser_take_screenshot` fails with `policy denied this operation on
'playwright/browser_take_screenshot' because the request could not be evaluated`. The box checks
each call against the tool's description, which requires `scale`. Ask the agent to pass
`scale: "css"`.
