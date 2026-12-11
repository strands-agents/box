# Keep a copy in sync

A copy of this repository, such as a fork, can follow the upstream `main` and tags with the
`upstream-sync.yml` workflow. The workflow ships in this repository but runs only in a copy that
opts in, so this repository names no copy and runs no sync.

Each day at 08:29 UTC, and on a manual run, the job fetches the upstream `main` and tags anonymously
and pushes them to the copy. It only fast-forwards. It fails and pushes nothing when the copy's
`main` has commits the upstream does not, or when a tag in the copy points somewhere else than the
upstream tag of the same name. Keep work of your own on other branches.

## Set it up

1. Make sure the copy's `main` contains `.github/workflows/upstream-sync.yml`. GitHub runs scheduled
   workflows from the default branch, so the first sync is a manual push or GitHub's **Sync fork**
   button.
2. Set the repository variable `UPSTREAM_SYNC_SOURCE` to the upstream, as `owner/name`. The job is
   skipped while it is unset.
3. In a fork, enable Actions on the **Actions** tab. GitHub turns off scheduled workflows in a new
   fork. Enabling them also starts the other scheduled workflows, `auto-close.yml`, `corpus.yml`,
   `workload-suite.yml`, and `workloads.yml`. `corpus.yml` and `workloads.yml` use macOS runners,
   and the corpus and workload runs fail without their secrets. Turn off each one you do not want
   with **Disable workflow** on its Actions page.
4. Add the `UPSTREAM_SYNC_TOKEN` secret when the job asks for it, or before the first sync if a
   ruleset protects `main`. The next section says when.

## The token

Without `UPSTREAM_SYNC_TOKEN`, the job pushes with the workflow's own `GITHUB_TOKEN`. GitHub refuses
that push when the new commits change a file under `.github/workflows/`, and the upstream changes
those often. The refused commit stays in every later sync, so from then on each run fails with a
message that names the secret.

Create a fine-grained personal access token, or a GitHub App token, limited to the copy, with
**Contents: Read and write** and **Workflows: Read and write**. A fine-grained token expires after at
most a year; renew it then.

A push to `main` must also pass the copy's rulesets. When a ruleset requires a pull request on
`main`, its bypass list must include the token's owner, for example through the admin role, with
the bypass mode **Always**. A bypass limited to pull requests refuses the push.

A push with `UPSTREAM_SYNC_TOKEN` starts the copy's `push` workflows, as a manual push would. A push
with `GITHUB_TOKEN` starts none.
