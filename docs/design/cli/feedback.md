# Feedback reports

An agent in a box can draft a short report when Box itself gets in its way. The operator reads
each draft and decides whether it goes to the address in `BOX_FEEDBACK_ENDPOINT`. This page says how a draft is
made, where it waits, and what is sent. [`box feedback`](../../cli/cli.md#box-feedback) is the
operator's side, and [`FEEDBACK.md`](../../../FEEDBACK.md) says what a report holds.

Three decisions shape it:
[a report leaves only on the operator's yes](decisions.md#a-feedback-report-leaves-only-on-the-operators-yes),
[the agent drafts a file and gets no tool](decisions.md#the-agent-drafts-a-feedback-report-as-a-file),
and [feedback is not telemetry](decisions.md#feedback-is-its-own-route-and-never-a-telemetry-field).

## The path of a report

| Step | Where | What happens |
| --- | --- | --- |
| Draft | The run's own folder in the agent's temporary folder, `box-feedback-<box ID>` in `${{ storage.tmp }}` | The agent writes one JSON file for each report, with its own file tool. |
| Queue | `box run`, as it ends | `box` moves each report to `feedback/drafts/` in the Box home, and prints at most one line about the drafts. |
| Review | `box feedback` | The operator lists the drafts by run, and reads, edits, discards, or sends each one. |
| Send | `box feedback send` | `box` prints the exact body, asks, and posts it to the address in `BOX_FEEDBACK_ENDPOINT`. A copy goes to `feedback/sent/`. |

Box Core takes no part. The agent needs no grant, policy rule, tool, or server: every agent pack
already gives its agent a temporary folder that it can write.

## How the agent learns to draft

No pack that comes with `box` tells its agent to draft a report in this version. That guidance
comes in a later version, with the address that reports go to. Until then a draft is a JSON file
that the operator asks the agent to write into the run's folder, as
[`box feedback`](../../cli/cli.md#have-your-agent-draft-a-report) says.

The runs of one profile share the agent's temporary folder, so each run has a folder of its own
in it, named for the run's box ID. `compose` in `crates/cli/profile/src/tool.rs` puts its path in
the agent's `BOX_FEEDBACK_DIR`, for an agent whose table sets `TMPDIR`, and `feedback_start` makes
the folder before the agent starts. Both ask `feedback_folder` for the path. For such an agent
`box` replaces a `BOX_FEEDBACK_DIR` that the profile sets. For an agent with no `TMPDIR`, `box`
sets nothing, and a value from the profile stays. An agent whose `TMPDIR` is outside its
profile's storage gets the variable too, and `box` neither makes nor reads that folder.

The box's shell does not have the agent's variables, so a shell command cannot read
`BOX_FEEDBACK_DIR`. An agent that cannot read its own environment has to be told the folder. The
operator can name it, because `box run` prints the box ID. A pack's guidance cannot yet: the
profile language has no name for the box ID or for this folder, and the guidance needs one.

## What `box run` does with the folder

`feedback_inbox` reads the agent's `TMPDIR` from the run's `box.toml`, and `feedback_notice` runs
when the run ends, whatever its exit status. Only a `TMPDIR` whose real path is in the storage of
the run's own profile counts, and that real path is the one opened, so `..` or a link in the
spelling changes nothing. The profile is the one in the `profile-name` record beside the run's
`box.toml`. A
profile can point `TMPDIR` at the project or at another profile's storage, and `box` must make,
empty, and remove no folder there. `feedback_notice` takes the reports in the run's folder and
then removes the folder, which stays when it still holds something. `feedback_start` hands it the
folder: a run that fails before its box starts has no `box.toml` left to find the folder by.

A run that `box` cannot finish, such as one that is killed, leaves its folder. Two things take
what is in it, and each records the project that the reports were drafted in:

- The same box, when it runs again. Its folder has the same name, so `feedback_start` takes what
  is there before the agent starts, under the project that the box was last in. `box run
  --box-id` can move a box to another project, and `Launch::moved` holds the one before.
- Any run of the profile, when it ends. `feedback_inboxes` gives `feedback_notice` the run's own
  folder and then the other folders in the same temporary folder that are named for a box ID,
  and `feedback_notice` takes at most 8 of them. The agent can make a folder with any name, so
  `feedback_notice` takes one only when `box`
  has that box's own folder and its `profile-name` is this profile's, and leaves any other
  alone. It skips a folder whose box is running, and that folder is none of the 8. It holds each other box while it
  takes that box's reports, with the lock that a running box holds, so the box cannot start
  meanwhile and `box run --box-id` for it says that it is running. The draft records that box's ID
  and the project in that box's own `box.toml`.

What this leaves open:

- The reports of a killed run wait until its box runs again or another run of the same profile
  ends. If neither happens, they stay in the folder.
- A folder that keeps something `box` does not remove, such as a folder with a file in it, stays
  and counts toward the 8. An agent that makes 8 of them keeps a killed run's folder waiting.
- `box profile clean` deletes a box's own folder, and with it the record of its project. Reports
  that the box left then stay in the temporary folder, and no run takes them.
- The temporary folder is the agent's, so the agent of one run can write into the folder of
  another run of its profile, and that report is listed under the other run.
- When `box` is killed, its agent can go on and draft a report after another run has taken the
  box's folder. A later run takes that report under the project the box records then, which is
  another project when the box has since run there. A box that is starting is held before its
  `box.toml` changes, so no run reads a project that is half-written.
- The telemetry sender shares the box's lock. Its last send is limited to the time `box` waits
  for it. A sender that still held the lock after that would make the run skip its own folder,
  and a later run would take it.

The agent owns the folder, so `ingest` in `strands-box-cli-feedback` trusts nothing in it. It opens
the folder without following a link and leaves a folder that is a link alone: an agent could
otherwise point it at any folder the operator can write, and `box` would empty that folder. It
opens each entry in the open folder, again without following a link, and judges the open file, so
the file it reads is the file it checked. It looks at the first 64 entries that the folder lists
in one run, and takes those oldest first:

| Entry | Result |
| --- | --- |
| A file that does not parse as JSON and was written after this run began | Left in the run's folder, in case its writer has not finished. The next run of the profile to end removes it. |
| A link, an empty folder, a file over 16 KiB, or anything else that is not a JSON object | Removed. A folder that holds something stays. |
| A report whose fingerprint matches a waiting draft | Removed, and that draft's `seen` goes up by one. The draft's fingerprint is the one it had when `box` queued it, kept in the draft's `fingerprint`, so an edit does not make the same problem a new one. |
| A report whose fingerprint matches a sent report | Removed. The copy in `sent/` keeps the fingerprint that the draft was queued with. |
| A report that breaks a rule, such as a title over 80 characters or an unknown field | Queued with the rule in `problem`, and only its known text fields, cleaned and uncut. `box feedback` sends it only after an edit that passes. One that keeps no known text is removed, and one whose fingerprint matches a waiting draft or a sent report is a repeat, as above. |
| Any other report | Checked, cleaned, and queued with the run's box ID, profile, and project folder in `run`. The project folder has the home folder as `~`. `box feedback` never sends `run`. |

The agent decides how many reports it drafts, and `box` does not trust it, so one run queues at
most 64 new drafts (`RUN_DRAFTS`), at its start and its end together and across every folder it
takes from. `ingest` removes no report for being one too many: a report past the 64 stays, so its
folder stays, and a later run of the profile takes it, as it does from the folder of a killed
run. A run also looks at no more than 64 entries of one folder and reads no more than 16 KiB of
a file. Each new problem is one draft, and a repeat adds to a count. Nothing bounds the queue
as a whole but the 7 days that a draft waits.

Two runs can end at the same moment. `ingest` holds
a lock on `feedback/drafts/` from before it reads the folder until its last write, so one run at a
time looks for a problem in the queue and writes the draft or the count. The second of two runs
that drafted one problem then finds the first run's draft and counts a repeat. `box feedback`
takes the same lock when `edit` checks and saves a draft, and when `discard` or `send` removes
one, so an edit never brings back a draft that was discarded or sent. `last_call` holds it too,
because its mark is a read and then a write.

Cleaning turns a tab into a space, strips the other control characters, and strips each character
with Unicode's
`Default_Ignorable_Code_Point` property, which a terminal does not show or which changes the
order it shows text in: zero-width characters and joiners, direction marks and overrides,
variation selectors, fillers, and the Tags block. The operator approves the text they read, so
cleaning removes what a terminal hides. A space at the end of a line and a space character that
looks like another one stay. The cost is that an emoji made of joined parts shows as
its parts, and a script that needs a zero-width joiner loses it. Cleaning also replaces a token
that starts with a known credential prefix with `[redacted]`. It also writes the operator's home folder as `~`, in both the form
`box` resolves and the form `HOME` holds, before the fingerprint is taken. A path under it then
holds no user name, and errors from different users that differ only in the home folder share a
fingerprint. `box feedback` also drops the same characters from each field that it
prints and from the body that it sends, because a draft is a file and the operator reads it on a
terminal. The queue is in the Box
home, which [no profile can grant](decisions.md#a-run-cannot-write-what-a-later-run-trusts), so the
agent cannot change a queued report. A profile can still grant a read there, and no shipped pack
does. The draft is written before the agent's file is
removed, so a failed write loses no report. `box run` prints how many files it removed. A failure
here never fails the run:
`box run` says that it could not queue the reports, and they stay in the agent's folder.


`expire` runs before each ingest and before `box feedback` reads the queue. It removes a draft,
and the copy of a sent report, that `box` last wrote more than 7 days ago. A draft that old may be
about a problem that is fixed, and once the copy of a sent report is gone the same problem can be
drafted again. The age is the file's own time, which `box` sets when it queues a report, counts a
repeat on it, or saves an edit. It is never the time the agent wrote.

## When `box run` speaks

`feedback_notice` prints at most one line about the drafts, and the first that applies wins:

| When | Line |
| --- | --- |
| This run queued a report whose `unblocked` is `no` | `box: Box blocked your agent, and it drafted a report; review it with: box feedback` |
| This run took the number of drafts waiting to or past a multiple of 5 | `box: 5 feedback drafts are waiting; review them with: box feedback` |
| A draft expires within one day and has not had this line | `box: 1 feedback draft is deleted within a day; review it with: box feedback` |

The first two depend only on what this run queued, so each is said once and a run that queues
nothing new says neither. For the third, `last_call` writes the file's time into the draft as
`last_call` and puts that time back, so the line is said once and the draft expires when it would
have. A repeat or an edit gives the draft a new time, and with it another last call. A run
that prints one of the first two lines makes no last call. `unblocked` is the agent's own word:
an agent that marks every report blocked brings the first line back on each run that queues a new
report.

## The list

`box feedback`, with or without `list`, puts the drafts of one run together and keeps the runs in
the order of their first drafts. A line above each run has its profile, project folder, and box
ID, and how long ago the agent wrote its first draft. The numbers run through the whole list, and `show`, `edit`,
`discard`, and `send` use the same order. A draft with no `run` has only that time above it.
Drafts are of one run when their whole `run` is the same. `box run --box-id` can use a box again
in another project, so the box ID alone would put that project's drafts under the first one's line.

## What is sent

`box feedback send` builds the body from the draft and adds what the agent cannot know:

| Field | Source |
| --- | --- |
| `event_name`, `schema_version` | `strands.feedback.report` and `2`. |
| `time_unix_ms` | When the agent wrote the file. |
| `resource` | `service.name` (`strands-box`), `service.version` (the three numbers of the `box` version, without a prerelease label, as telemetry sends it), `os.type`, `host.arch`, and `service.instance.id`: a random ID in `feedback/id` in the Box home, made on first use. It is not the installation ID that telemetry sends, so the service can tell which reports came from one installation and cannot join a report to that installation's telemetry. |
| `attributes` | The agent's fields, after the checks above and any edit by the operator, each named `strands.feedback.<field>`. `box` adds `strands.feedback.author` (`agent`), `strands.feedback.role` (`workload`), `strands.feedback.fingerprint` (the first 16 hex characters of SHA-256 over the kind and what Box said in the report as sent, lowercased with runs of spaces joined and without a leading `Exit code N` line, which an agent's shell tool adds), and `strands.feedback.seen` when the agent drafted this problem more than once. |

The body follows the OpenTelemetry data model for an event: a resource, an event name, and
attributes, with OpenTelemetry's names where it has one. A report from another Strands product
can then use the same shape with its own `service.name`. The body is plain JSON and not the
OpenTelemetry wire format, so the service needs no collector.

The body is at most 8192 bytes, and `send` refuses a larger one before it asks. `show` prints the
fields of such a draft and the size of its body, so that the operator can read what to shorten.
The bytes that `box` prints are the bytes that it posts.

## The service

The service is outside this repository. `box` expects `POST` of the body above and reads the
answer: `202` moves the draft to `sent/` with the `id` that the answer holds, and any other status keeps the draft and
prints the status and the service's `error`. The address has no default in this version, so
`send` stops when `BOX_FEEDBACK_ENDPOINT` is not set. It takes an `https` URL, or an `http` URL to a
loopback IP address such as `127.0.0.1` for a local receiver, and refuses one that holds a user name or
password. A name such as `localhost` is refused, as telemetry refuses it: both ask
`is_loopback_http` in `crates/cli/telemetry/src/delivery.rs`. `box` follows no redirect: the operator approved one address,
so a redirect is an answer and the draft stays, and it tries the request once. It waits 5 seconds
for a connection and 10 seconds for the whole request. A request that
fails before it has a connection was not sent. One that fails after that may have reached the
service, so `box` says that delivery is unconfirmed and that sending again may create a duplicate. A plain `http`
address is on this machine, so `box` uses no proxy for it. The request's `User-Agent` is `box/` and the version in `service.version`.

`box feedback edit` starts the operator's editor with `sh -c`, outside `Host::command`, because an
editor needs the terminal. When the editor ends, `box` reads the draft again and saves the edit
only when the draft is still the one that it opened. Another terminal can discard or send the
draft in that time, and a run can count a repeat on it, so a save would bring back a draft the
operator removed or drop the count.

## Tests

| What | Where |
| --- | --- |
| Report rules, cleaning, fingerprint, and `ingest` | `crates/cli/feedback/src/lib.rs` |
| `box feedback` against a temporary home and a local receiver, with the questions asked on a pseudo-terminal | `crates/cli/app/tests/feedback.rs` |
| Two runs of one profile at the same time each queue their own reports, under their own project and box ID | `runs_of_one_profile_that_overlap_each_queue_their_own_reports_under_their_own_run` in `crates/cli/app/tests/engine.rs` |
| A killed box that runs again in another project keeps its earlier reports under the first project | `a_killed_box_that_runs_again_in_another_project_keeps_its_reports_under_the_first_project` in `crates/cli/app/tests/engine.rs` |
| A run queues 64 new drafts at most, and the rest wait for a later run | `a_run_queues_at_most_sixty_four_new_drafts_and_the_rest_wait_for_a_later_run` in `crates/cli/app/tests/engine.rs` |
| A folder named for a box that `box` has no record of, or for another profile's box, is left alone | `a_folder_that_an_agent_names_for_a_box_that_is_not_its_profiles_is_left_alone` in `crates/cli/app/tests/engine.rs` |
| Boxes of the profile that are running use up none of the 8 folders a run takes | `boxes_that_are_running_do_not_use_up_the_folders_that_a_run_takes_when_it_ends` in `crates/cli/app/tests/engine.rs` |
| The next run of a profile queues the reports of a killed run under the killed run's project and box ID | `a_run_that_is_killed_has_its_reports_queued_under_its_own_run_when_the_profile_runs_again` in `crates/cli/app/tests/engine.rs` |
| A real run queues the report that its agent wrote, and counts a repeat | `a_report_the_agent_leaves_in_its_temporary_folder_is_queued_when_the_run_ends` in `crates/cli/app/tests/engine.rs` |
| `box run` speaks once for a blocked report, a fifth draft, or a last call | `a_run_speaks_about_feedback_once_for_a_blocked_report_a_fifth_draft_or_a_last_call` in `crates/cli/app/tests/engine.rs` |
