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

1. Download the browsers on your machine, outside the box. The server in the box can read them
   but not download them:

   ```sh
   npx -y @playwright/mcp@0.0.86 install-browser chromium
   ```

   This puts Chromium and its headless shell in `~/.cache/ms-playwright` on Linux, or in
   `~/Library/Caches/ms-playwright` on macOS.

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
   PLAYWRIGHT_BROWSERS_PATH = "${{ home }}/.cache/ms-playwright"

   [mcp.playwright.filesystem]
   read = ["${{ home }}/.box-playwright/playwright"]
   write = ["${{ home }}/.box-playwright/playwright"]
   ```

   On macOS, the browsers are in another folder, and the server needs the path to Chromium's
   headless shell, because the full Chromium stops at launch in a box:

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
   PLAYWRIGHT_BROWSERS_PATH = "${{ home }}/Library/Caches/ms-playwright"
   PLAYWRIGHT_MCP_EXECUTABLE_PATH = "${{ home }}/Library/Caches/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-mac-arm64/chrome-headless-shell"

   [mcp.playwright.filesystem]
   read = ["${{ home }}/.box-playwright/playwright"]
   write = ["${{ home }}/.box-playwright/playwright"]
   ```

   Check that the file exists with `ls ~/Library/Caches/ms-playwright`. If its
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
| `PLAYWRIGHT_BROWSERS_PATH` | Playwright looks for the browsers under `HOME`, which now points somewhere else. |

## Update Playwright

When you move to a newer `@playwright/mcp`:

1. Run `install-browser` again with the new version, as in step 1.
2. Replace the server entry: run `claude mcp remove --scope user playwright`, then run step 3
   with the new version.
3. The box keeps the server entry it saved on the first run, so follow the
   [refresh steps](../../../docs/cli/troubleshooting.md#box-lists-an-mcp-server-but-my-agent-doesnt-show-it)
   to bring in the new one.
4. On macOS, update the number in `PLAYWRIGHT_MCP_EXECUTABLE_PATH`. Run
   `ls ~/Library/Caches/ms-playwright` and use the highest `chromium_headless_shell-<number>`.

## Limitations

- Chromium's own sandbox is off, so the box's sandbox is all that holds its renderers. A page
  that breaks out of a renderer gets what the server has: your project, its folder in
  `~/.box-playwright`, and the sites your policy allows.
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
  the pack's grants out of it, and `box profile show` lists each one it leaves out.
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

Make the folder as in step 2, with the same profile name as in step 5. When the message names `ms-playwright`, download the
browsers as in step 1.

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

### `is not installed` or `icudtl.dat not found in bundle`

The server can't read the browsers. Run step 1, and check that `PLAYWRIGHT_BROWSERS_PATH` is the
folder that step 1 names. If you keep the browsers in another folder, give the server
that folder in your profile:

```toml
[mcp.playwright.filesystem]
read = ["/opt/ms-playwright"]
```

On macOS, also check the number in `PLAYWRIGHT_MCP_EXECUTABLE_PATH`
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
