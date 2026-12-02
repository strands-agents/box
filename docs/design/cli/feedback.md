# Feedback reports

An agent in a box can draft a short report when Box itself gets in its way. The operator reads
each draft and decides whether it goes to the Strands Agents team. This page says how a draft is
made, where it waits, and what is sent. [`box feedback`](../../cli/cli.md#box-feedback) is the
operator's side, and [`FEEDBACK.md`](../../../FEEDBACK.md) says what a report holds.

Three decisions shape it:
[a report leaves only on the operator's yes](decisions.md#a-feedback-report-leaves-only-on-the-operators-yes),
[the agent drafts a file and gets no tool](decisions.md#the-agent-drafts-a-feedback-report-as-a-file),
and [feedback is not telemetry](decisions.md#feedback-is-its-own-route-and-never-a-telemetry-field).

## The path of a report

| Step | Where | What happens |
| --- | --- | --- |
| Draft | The agent's temporary folder, `box-feedback/` in `${{ storage.tmp }}` | The agent writes one JSON file for each distinct failure, with its own file tool. |
| Queue | `box run`, as it ends | `box` moves each report to `feedback/drafts/` in the Box home and says how many drafts wait. |
| Review | `box feedback` | The operator lists, reads, edits, discards, or sends each draft. |
| Send | `box feedback send` | `box` prints the exact body, asks, and posts it to the address in `BOX_FEEDBACK_ENDPOINT`. A copy goes to `feedback/sent/`. |

Box Core takes no part. The agent needs no grant, policy rule, tool, or server: every agent pack
already gives its agent a temporary folder that it can write.

## How the agent learns to draft

Each agent pack's guidance has a "Report trouble with the box" section. It says when to report,
which fields a report holds, and their limits. The folder differs for each run, so the pack names it
where it names the profile:

- `@box/claude`, `@box/pi`, and `@box/codex` end their per-run line with the folder,
  `${{ storage.tmp }}/box-feedback`.
- `@box/kiro` has no per-run text, and the box's shell has none of the agent's variables. Its
  guidance places the folder from the home folder, which the shell knows: Kiro CLI's home and
  temporary folders are `home` and `tmp` in the same storage, so the folder is
  `$HOME/../tmp/box-feedback`.

The guidance tells the agent to use its file tool. The box's shell does not have the agent's
variables, so a shell command cannot read `TMPDIR`.

## What `box run` does with the folder

`feedback_inbox` reads the agent's `TMPDIR` from the run's `box.toml`, and `feedback_notice` runs
when the run ends, whatever its exit status. Only a `TMPDIR` whose real path is in the profile's
storage counts, and that real path is the one opened, so `..` or a link in the spelling changes
nothing. A
profile can point `TMPDIR` at the project, and a project can hold a folder named `box-feedback`
that `box` must not empty.

The agent owns the folder, so `ingest` in `strands-box-cli-feedback` trusts nothing in it. It opens
the folder without following a link and leaves a folder that is a link alone: an agent could
otherwise point it at any folder the operator can write, and `box` would empty that folder. It
opens each entry in the open folder, again without following a link, and judges the open file, so
the file it reads is the file it checked. It looks at the first 64 entries that the folder lists
in one run, and takes those oldest first:

| Entry | Result |
| --- | --- |
| A link, an empty folder, a file over 16 KiB, or anything that is not a JSON object | Removed. A folder that holds something stays. |
| A report whose fingerprint matches a waiting draft | Removed, and that draft's `seen` goes up by one. |
| A report whose fingerprint matches a sent report | Removed. |
| A fourth new report in one run | Removed. |
| A report that breaks a rule, such as a title over 80 characters or an unknown field | Queued with the rule in `problem`, and only its known text fields, cleaned and uncut. `box feedback` sends it only after an edit that passes. |
| Any other report | Checked, cleaned, and queued with the run's box ID. |

Cleaning strips control characters and replaces a token that starts with a known credential
prefix with `[redacted]`. It also writes the operator's home folder as `~`, in both the form
`box` resolves and the form `HOME` holds, before the fingerprint is taken. A path under it then
holds no user name, and errors from different users that differ only in the home folder share a
fingerprint. `box feedback` also drops control characters from each field that it
prints, because a draft is a file and the operator reads it on a terminal. The queue is in the Box
home, which [no profile can grant](decisions.md#a-run-cannot-write-what-a-later-run-trusts), so the
agent cannot change a queued report. A profile can still grant a read there, and no shipped pack
does. The draft is written before the agent's file is
removed, so a failed write loses no report. `box run` prints how many files it removed, how many
repeats it found, and how many drafts wait. A failure here never fails the run.

A run that `box` cannot finish, such as one that is killed, leaves its files in the folder. The
next run of the same profile queues them under its own box ID.

`expire` runs before each ingest and before `box feedback` reads the queue. It removes a draft,
and the copy of a sent report, that `box` last wrote more than 7 days ago. A draft that old may be
about a problem that is fixed, and once the copy of a sent report is gone the same problem can be
drafted again. The age is the file's own time, which `box` sets when it queues a report, counts a
repeat on it, or saves an edit. It is never the time the agent wrote.

## What is sent

`box feedback send` builds the body from the draft and adds what the agent cannot know:

| Field | Source |
| --- | --- |
| `event_name`, `schema_version` | `strands.feedback.report` and `2`. |
| `time_unix_ms` | When the agent wrote the file. |
| `resource` | `service.name` (`strands-box`), `service.version`, `os.type`, `host.arch`, and `service.instance.id`: a random ID in `feedback/id` in the Box home, made on first use. It is not the installation ID that telemetry sends, so the service can limit reports from one installation and cannot join a report to that installation's telemetry. |
| `attributes` | The agent's fields, after the checks above and any edit by the operator, each named `strands.feedback.<field>`. `box` adds `strands.feedback.author` (`agent`), `strands.feedback.role` (`workload`), `strands.feedback.fingerprint` (the first 16 hex characters of SHA-256 over the kind and what Box said, lowercased with runs of spaces joined), and `strands.feedback.seen` when the agent drafted this problem more than once. |

The body follows the OpenTelemetry data model for an event: a resource, an event name, and
attributes, with OpenTelemetry's names where it has one. A report from another Strands product
can then use the same shape with its own `service.name`. The body is plain JSON and not the
OpenTelemetry wire format, so the service needs no collector.

The body is at most 8192 bytes, and `box` refuses a larger one before it asks. The bytes that
`box` prints are the bytes that it posts.

## The service

The service is outside this repository. `box` expects `POST` of the body above and reads the
answer: `202` moves the draft to `sent/` with the `id` that the answer holds, and any other status keeps the draft and
prints the status and the service's `error`. The address has no default in this version, so
`send` stops when `BOX_FEEDBACK_ENDPOINT` is not set. It takes an `https` URL, or an `http` URL on
this machine for a local receiver. `box` follows no redirect: the operator approved one address,
so a redirect is an answer and the draft stays. A plain `http` address is on this machine, so `box`
uses no proxy for it. The request's `User-Agent` is `box/` and the version in `service.version`.

`box feedback edit` starts the operator's editor with `sh -c`, outside `Host::command`, because an
editor needs the terminal.

## Tests

| What | Where |
| --- | --- |
| Report rules, cleaning, fingerprint, and `ingest` | `crates/cli/feedback/src/lib.rs` |
| `box feedback` against a temporary home and a local receiver, with the questions asked on a pseudo-terminal | `crates/cli/app/tests/feedback.rs` |
| A real run queues the report that its agent wrote, and counts a repeat | `a_report_the_agent_leaves_in_its_temporary_folder_is_queued_when_the_run_ends` in `crates/cli/app/tests/engine.rs` |
| Each pack's guidance and folder | `crates/cli/pack-tests/` |
