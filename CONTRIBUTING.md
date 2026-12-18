# Contributing to Strands Box

Thank you for your interest in contributing to the project.

## Setting up

This is a Cargo workspace. Install Rust with [rustup](https://rustup.rs/), then build from
the repository root:

```console
$ cargo build --workspace
```

`rust-toolchain.toml` pins the compiler version, and rustup installs it on the first build.
A default rustup install also gives you the `clippy` and `rustfmt` components the gates need.

To build only Box Core's release binaries:

```console
$ cargo build --release -p strands-box -p strands-box-containment
```

Run the compiled binary as `./target/release/strands-box`. Keep its helper
binaries in the same directory. To build and run `box` itself, see
[Working on the box CLI](#working-on-the-box-cli).

The sections below state what each test suite needs. [AGENTS.md](AGENTS.md) holds the repository
rules.

## Using AI tools

We accept code written by AI. So, we created an AI usage policy that explains how we think about this. 
Please read before contributing: [Strands AI usage policy](https://github.com/strands-agents/harness-sdk/blob/main/team/AI_USAGE_POLICY.md): 

- **You own every line.** Review and understand the whole change before you open the pull
  request, and be ready to explain why it works.
- **Speak for yourself.** Write the description in your own words. 
- **Start small.** If you are a new contributor, start small. Open an issue that explains
  the problem in your own words, then send one focused pull request. Please don't blast us
  with dozens of PRs at once. 

## Before you open a pull request

Use the [pull request template](.github/pull_request_template.md).

Prepare the dependency cache with `cargo fetch --locked` before running tests through
`just` or Cargo. Repeat this step after `Cargo.lock` changes or cached dependencies
are removed. The `shell_dependency_guard` tests inspect dependency sources without
network access. Their metadata query needs archives for all target platforms; a build
for the host platform alone may leave archives missing.

Run the gates with [`just`](https://github.com/casey/just):

```console
$ cargo fetch --locked
$ just check
```

That runs `just fmt-check`, `just clippy`, `just prose`, and `just test`. `just test` runs
`just build-cli` first, because the CLI's tests run the built binaries. Use the recipes rather than
writing the `cargo` calls yourself.
`just --list` shows every recipe. The common ones:

```sh
just build         # strands-box, the alias image, and the containment trampoline
just build-cli     # the box CLI and the Box Core binaries it runs
just test          # build-cli, then the workspace tests
just check         # pre-push gate: fmt-check + clippy + prose + test
just test-all      # workspace tests and box example checks
```

Notes on the test suites:

- **`--all-features` is not optional.** The `box_shell` and `box_credentials` suites sit
  behind the `test-support` feature, so a plain `cargo test` skips them and still reports
  success. `just test` passes the flag.
- **A test that cannot run on your host skips instead of failing.** Watch the output for
  `skipping:`, because a skipped test has proved nothing.
- **Linux continuous integration runs on Ubuntu ARM64 and x86-64 with namespace support.**
  Both architectures run the workspace tests without the former namespace exclusions and reject unexpected
  prerequisite skips. The accepted alias-read limitation and missing credential-daemon
  fixture remain explicit reported gaps.
  Local machines without the required architecture or permissions can still skip tests.
  Workspace and deterministic integration failures on either Linux architecture or macOS fail
  `CI Gate`.
- **Linux CI also checks the three native filesystem forwarding tests in a separate step.** See the
  [Linux native test guide](docs/dev/linux-native-tests.md#forwarding-buffer-tests) for that command
  and the other native test prerequisites.
- **Site manifest changes run a focused test.** In pull-request CI, changes to
  `docs/site-manifest.json`, `docs/site-manifest-retirements.json`, or a publishable page under
  `docs/user/` or `docs/cli/` run the focused site-manifest contract test instead of the full Rust
  test matrix. The test compares the base contract to keep the product ID stable and require an
  append-only retirement before a page or route is removed.

### History persistence

Box batches history in every build. The default and `--no-default-features` commands
currently select the same features. Continuous integration checks crash recovery,
idle writes, and clean shutdown on Linux x86-64, Linux ARM64, and macOS.

To run the history checks locally:

```sh
cargo build --locked -p strands-box -p strands-box-containment --bins
cargo test --locked -p strands-box --test box_killed_run -- --show-output
cargo test --locked -p strands-box --lib run::hosted::tests::hosted_ -- --show-output
cargo test --locked -p strands-box-policy --test idle_history_flush
```

On Linux, follow the namespace and launcher-image setup in the
history persistence steps of the [`unit-test` workflow job](.github/workflows/rust-test-lint.yml) before running the tests.

### Test the release downloader

Run `python3 -m unittest discover -s scripts -p 'test_*.py' -v` to test release packaging and the downloader.
Continuous integration runs the downloader tests on Linux and macOS. These tests use local fixture archives
and simulated HTTP clients; they do not qualify a published binary or its containment behavior.
The [release guide](docs/dev/releases.md#rehearse) describes the architecture, system-library, and packaged-workload checks for Linux ARM64 and x86-64.
Both Linux build jobs must pass the packaged-workload checks before publication.
On Linux, the mount test requires util-linux and permission to create a user and mount namespace.
It creates a `noexec` temporary mount only inside the test process's private namespace.

## Writing code

### Code style

This project follows the standard conventions that
[`rustfmt`](https://github.com/rust-lang/rustfmt) imposes, and it treats clippy warnings as
errors on owned code. Run `just fmt` to format, and `just clippy` to lint.

### Dependencies

Add a dependency to the crate's own `Cargo.toml`. A new dependency needs a call site in the
same change: the box holds secrets in process, so each added crate widens what that process
links.

### `strands-box` is interface-frozen

The `strands-box` verbs and flags, the `box.toml` keys, the broker protocol, and each mechanism
crate's public surface need explicit approval before they change, and a rename or an addition counts.
[AGENTS.md](AGENTS.md) lists every frozen surface and states what to do instead. If your change
needs one of them to move, say so in the pull request and name what breaks.

The box CLI under `crates/cli/` is not frozen.
[crates/cli/AGENTS.md](crates/cli/AGENTS.md#the-cli-is-not-interface-frozen) states what it
must not break.

### Review a public interface change

#### Product decisions

The [Box product tenets](docs/design/tenets.md) govern what Box offers and guarantees. If a proposal changes either, explain who needs the change and which product tenet supports it. That decision takes precedence over interface preferences. For example, weigh the convenience of granting network access by default against “Secure by default, workable by default.”

If API review uncovers an unresolved product choice that the interface depends on, raise it with maintainers before settling the interface. An independent product idea can go in a follow-up.

#### API design tenets

If only the interface changes, apply the API tenets directly. One example is choosing how an operator expresses an existing network grant.

When a PR changes a public command, configuration key, or library call, show what a caller would write. Name the API design tenet below that explains why you chose that interface. When suggesting a different design, identify the tenet and explain what improves for the caller.

- **Start with the caller's task.** Show how an operator would complete the task with the proposed command or configuration. If an existing flag or key almost works, show where it falls short. If a related use case would need a different interface, say why it falls outside this change.
- **Reuse familiar concepts.** The `box` command compiles a reusable profile into a `box.toml` configuration for one run. Give shared tables such as `[egress]` the same meaning in both files. Keep per-run choices in `box run`. See the [profile design decision](docs/design/cli/decisions.md#a-profile-uses-box-core-table-names).
- **Make defaults predictable.** Explain why the default fits the operator's workflow and which choices they control. For example, `box profile create` lets a terminal user change a detected provider. An unattended run can use the detected value without stopping for input.
- **Account for existing callers.** Try an existing invocation and compare its output and exit status. Follow the [Box Core interface freeze](#strands-box-is-interface-frozen) for changes to Core. For a CLI change, test the affected operator workflow.
- **Make failures actionable.** Show which operation failed, which input caused it, and how the operator can correct it. For configuration errors, see the [Box configuration guide](docs/user/config.md#errors).

## Preview the review queue

Strandly explains the risk of a pull request in its review summary using the [repository risk criteria](.github/strands/pr-risk.md). The workflow applies `risk:low`, `risk:medium`, or `risk:high` from the assessment for the current commit. The publisher checks the review workflow’s log for the posted summary and the commit it reviewed. A missing or unverified rating leaves the commit unlabeled.

The `Review queue` workflow lists pull requests that need human review. A pull request is ready when Strandly approves its current commit, required checks pass, GitHub finds no merge conflicts, and no human reviewer has an active change request or an unresolved blocking discussion. The ready and waiting lists omit pull requests that already have the required human approval. The snapshot also records who approved each pull request during the report day, which starts at 5 a.m. Pacific. The report can credit those reviewers if the pull request appeared before they approved it.

To block one discussion without submitting a formal **Request changes** review, start an inline comment with `Blocking:`, `Blocker:`, or `[blocking]`. You can also use the repository review format, such as `**Important** (blocking):`, with any of its three severity levels. Resolve the discussion when the author addresses it. Ordinary comments can remain open.

To run the same preview locally, sign in to the GitHub CLI with read access to this repository and run `python3 scripts/collect_review_queue.py /tmp/box-review-queue.json`.

The preview also tests the job that applies maintainer requests to label issues or comment on pull requests. Each public comment starts with the requesting maintainer's verified GitHub username, followed by their message from Slack. Run `python3 -m unittest test_apply_maintainer_request` from `scripts/` to test it locally. These tests use simulated GitHub responses.

## Ask Strandly-Box to work on a pull request

After an administrator enables Strandly-Box writes for a repository, members of the Box maintainers team can request changes there. The Factory service verifies team membership when the request arrives and again before publication. GitHub shows the team's `strandly-box` account as the author of new pull requests and comments.

In Slack, use a linked maintainer account and select the **Strandly-Box** mention in the team's configured channel. For example, send `@Strandly-Box box pr fix the broken link in the contributor guide`. The agent replies to that thread with the pull request link when the scheduled review queue processes the request.

To publish an answer on a pull request, ask a question in Slack. For example, `@Strandly-Box box ask #123 which tests cover this change?` posts Strandly-Box’s answer on pull request #123. To post your own words on a Box pull request, use `@Strandly-Box box comment #123 TEXT`.

On GitHub, start the body of a new issue or a new conversation comment with `@Strandly-Box`. On an issue, describe the change to open a pull request. On a pull request, ask a question to get a public answer. Every publication credits the verified requester and Strandly-Box.

A Box maintainer can use `edit` to replace the public title and description of any open pull request in this repository, including one opened by another contributor. For example, `@Strandly-Box edit explain which test covers the fix` asks the agent to revise the description. Use `update` to change code on a branch that Strandly-Box created.

Strandly-Box opens a draft pull request and returns it to draft before pushing further changes. GitHub starts checks when the draft opens and when the branch changes. Inspect the changes and mark the draft ready for review to run the remaining checks, including any required macOS suites. The `2 Approvers for Bots` check passes after two maintainers approve. Check its result before merging. See the [active rules for `main`](https://github.com/strands-agents/box/rules?ref=refs%2Fheads%2Fmain) for the checks GitHub enforces.

## Reporting a problem

Open an issue on this repository. For a suspected security problem, read
[SECURITY.md](SECURITY.md) first and report it the way that file states.

## Working on the box CLI

The box CLI lives under `crates/cli/`, with its shipped packs, policies, and starters under
`resources/`. Read [crates/cli/AGENTS.md](crates/cli/AGENTS.md) before you change it. It holds
the rules for that area.

To build `box` from source, you need [Rust](https://rustup.rs/) and
[`just`](https://github.com/casey/just):

```sh
just build-cli    # box and the Box Core helpers, in target/debug
```

Keep the helpers in the same directory as `box`.
[docs/dev/manual-testing.md](docs/dev/manual-testing.md) shows how to run the build with a real
agent and model.

`just test-engine` builds the CLI and runs its suite that drives a real engine. `just prose`
checks the prose of the CLI's docs, and `just check` runs it.

CI also checks the telemetry endpoint override separately, because the CLI's test dependencies
enable `test-transport` in the combined suite:

```sh
cargo test --locked -p strands-box-cli-telemetry --no-default-features --test endpoint_override
```

Title the pull request as a conventional commit with a lowercase subject, such as
`fix(cli): refuse a profile with no agent`. The title becomes the commit on `main`.
[crates/cli/AGENTS.md](crates/cli/AGENTS.md#pull-request-title) lists the types and scopes.

A change ships with its docs. [crates/cli/AGENTS.md](crates/cli/AGENTS.md#docs) says which change updates which doc,
and [.agents/references/writing.md](.agents/references/writing.md) says how to write each one: plain
English for a person in `docs/cli/`, and precise engineering prose everywhere else. No em-dashes.

## Developer guides

- The [release guide](docs/dev/releases.md) covers version selection and publication for macOS, Linux ARM64, and Linux x86-64.
- The [macOS release guide](docs/dev/macos-release.md) covers the native-feature build,
  automated signing, notarization, package verification, and release gates.
- The [fuzzing guide](docs/dev/fuzzing.md) covers the long libFuzzer run of the tool grammar shell
  parser.
- The [upstream sync guide](docs/dev/upstream-sync.md) covers keeping a fork's `main` and tags in
  step with this repository.
