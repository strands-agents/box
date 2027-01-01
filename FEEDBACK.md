# Feedback reports

An agent working in a box can draft a short report when Box itself gets in its way: a refusal, an
error it could not act on, missing guidance, or a Box program that behaves unlike the real one.
You review each draft, and it is sent only when you approve it, to the address that you set in
`BOX_FEEDBACK_ENDPOINT`. [`box feedback`](docs/cli/cli.md#box-feedback) is the command that lists,
shows, edits, discards, and sends them.

Feedback is separate from [usage telemetry](CLI_TELEMETRY.md). Telemetry never holds command text
or paths. A feedback report can, because the agent writes it in its own words, so you see every
report in full before it leaves your machine.

## How it works

- The agent drafts a report by writing a small JSON file into the folder that `box` makes for
  each run in the agent's own temporary folder, which every profile already lets it write. The
  folder is `box-feedback-<box ID>`, and the agent's `BOX_FEEDBACK_DIR` variable holds its path,
  so each run of a profile has a folder of its own. The agent gets no new tool and no
  new access, and it cannot send anything.
- A run that `box` cannot end leaves its folder: `box` was killed outright or crashed, or the
  machine went down. Its reports are queued when the same box runs again, with
  `box run <profile> --box-id <box ID>`, and nothing else reads the folder. `box profile clean`
  removes the box: after it, the reports in a folder that was left can no longer be queued, and
  nothing removes the folder. A run that you interrupt, with Ctrl-C for example, ends as any
  other and leaves nothing, with two exceptions. A second SIGTERM or SIGHUP that arrives while
  `box` is ending the run kills `box`. So does a terminal that has gone away, when `box` has a
  line to print before it takes the reports.
- The packs that come with `box` do not ask their agent to draft reports yet. That guidance comes
  in a later version, with the address that reports go to. Until then, a draft appears only when
  you ask your agent to write one into that folder.
  [`box feedback`](docs/cli/cli.md#have-your-agent-draft-a-report) says how.
- When the run ends, `box` checks each file against the report's limits and moves it into a queue
  outside the box. It removes a file that is not a report, and counts a repeat of a report that
  is waiting or sent in place of queuing it again. A file that is not valid JSON stays in its
  folder: `box run` says where it is and how to queue it once you fix it, and the folder stays
  until that box runs again, even if you delete the file. One run queues at most 64 new drafts, each
  from a file of at most 16 KiB. It removes no report for being one too many: a report past the
  64 waits in its folder, and the next run of the same box takes it. A box that runs again first
  takes what it left. When that take fails, `box` says that it could not queue the reports, and
  the run queues no new draft: its reports wait in its folder too. A report that breaks a limit
  is kept for you to fix or discard, never cut.
- The queue is in your Box folder. `box` refuses a profile that would let an agent write there, so
  the agent cannot change a queued report. No pack that comes with `box` lets it read there.
- `box run` tells you at the end when a report says the agent was blocked, each time the number
  of drafts waiting reaches a multiple of 5, and once when a draft is a day from deletion.
  It also says when it deletes a draft that waited too long, removes a file that is not a report,
  leaves a file that is not valid JSON, or cannot queue the reports. Otherwise it says nothing
  about feedback.
- `box feedback send <number>` prints exactly what will be sent, asks, and sends it on a yes.
  The agent cannot approve a report: from inside the box it can neither change
  `~/.strands/box/feedback` nor run `box`. `send` also works only on a terminal, which keeps a
  script or a pipe from sending a report by accident.
- Nothing is sent in the background, and turning telemetry off does not change any of this.

## What a report holds

| What | Detail |
| --- | --- |
| The agent's report | A kind (`kind`: `refusal`, `confusing_error`, `missing_guidance`, `tool_differs`, or `other`), whether the agent got past the problem (`unblocked`: `yes`, `no`, or `workaround`), a title (`title`), what it was trying to do (`goal`), what it tried (`tried`), and what Box said (`box_output`). It can add its guess at the cause (`likely_cause`) and what would have helped (`suggestion`). Each field has a length limit. A report over a limit is not cut: `box feedback` will not send it until you shorten it. From a report that breaks a rule, `box` keeps only these fields. |
| Feedback ID | A random ID in `~/.strands/box/feedback/id`, made the first time you look at a report. It is not the ID that usage telemetry sends, so a report cannot be matched to your telemetry. It shows the service which reports came from one installation. |
| Build | The `box` version, and the operating system and processor type. |
| Fingerprint | A short hash of the kind and of what Box said. Reports with the same kind and the same message share it, and `box` uses it to count a repeat. After an edit, it is of the edited text. |
| When | The time the agent drafted the report. |
| Seen | How many times the agent drafted a report of this same problem, when more than once. |

## What a report does not hold

`box` writes your home folder as `~` in every field, so a path under it does not hold your user
name.
`box` adds nothing else: no prompts, agent output, file contents, profile or policy text, or
environment. A draft on your machine also records the profile, the project folder, and the box ID
of the run it came from, so that `box feedback` can list drafts by run. None of the three is sent. `box` replaces text that looks like a known kind of credential with `[redacted]`.
`box` also removes characters that a terminal does not show, such as zero-width characters and
marks that change the order of text.
The agent writes the rest freely, so read a draft before you send it, and edit or discard it when
it says more than you want to share.

## How long we keep the data

Reports go to the address in `BOX_FEEDBACK_ENDPOINT`, and this version has no address of its own.
The service at that address decides how long it keeps a report.

On your machine, `box` deletes a waiting draft, and the copy of a report you sent, after a set
time. [Where Box keeps its files](docs/cli/files.md#profile-storage-and-runs) says how long.
