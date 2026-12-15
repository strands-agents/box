# Shared agent settings (`@box/base`)

The `@box/base` pack supplies the terminal settings for agents in a box, and on Linux the system
library folders. The shipped agent packs include it, so an existing profile picks up these settings
on its next run.

## Terminal settings

The agent receives `TERM` and `COLORTERM` from your shell, with defaults of `xterm-256color` and
`truecolor` when they are absent. Its starting `PATH` is `/usr/bin:/bin`; another pack or your
profile can change these settings.

## System library folders on Linux

On Linux the agent can read `/lib` and `/usr/lib`, and `/lib64` and `/usr/lib64` where they exist.
An agent runtime such as Node loads libraries from these folders when it starts, and does not start
without them. On Linux the agent can also run each program in these folders. macOS needs no such
reads.
