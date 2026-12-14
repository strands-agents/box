# Box pull request risk

Use these criteria to rate a proposed change to Box. Inspect the full diff against the base branch on every review, including a re-review. Include dependency changes, generated files, tests, and examples users can run.

## Choose a level

1. Identify who can observe the change and what can go wrong if it merges. Check default and opt-in configurations, supported platforms, existing callers, and stored data where relevant.
2. Pick the highest applicable level across the PR. **Low** preserves behavior, contracts, and safeguards. **Medium** changes behavior with bounded consequences and a practical recovery path. **High** changes an access boundary or creates a credible risk of widespread breakage, data loss, or loss of release integrity.
3. Explain likelihood separately from impact. Identify what must happen for the failure to occur, which tests cover that condition, and whether reverting restores the affected user or data. Assess the diff independently of the author's estimate. File names, line counts, and the number of passing tests cannot establish the level.

## Apply the criteria

| Area | Low | Medium | High |
| --- | --- | --- | --- |
| Sandbox and policy | Add a regression test for an existing denial. | Improve a diagnostic while preserving the denial, exit status, and information it reveals. | Change a grant, its default, or its enforcement on Linux or macOS. Count both newly allowed access and existing workloads that lose access. |
| Tools, network, and credentials | Correct a description of an existing tool or network rule. | Change a connection retry within the same destination, credential scope, and timeout budget. | Change which tool can run, which host it can reach, or which environment values or credentials it receives. |
| Storage and recovery | Add a fixture that reads an existing history record. | Add an optional record field when old and new readers can both use it. | Change a mount's host access, discard existing history, or write records the prior release cannot safely reopen after rollback. |
| Command line and library | Extract a private helper with identical inputs, outputs, and errors. | Add an optional flag or change the exit status for one invalid invocation. | Break a documented default or public contract in a way that prevents existing workloads from starting without a migration path. |
| Dependencies, checks, and delivery | Refresh contributor tooling with no effect on shipped code, required checks, or releases. | Update a runtime dependency with a verified, bounded effect, or change how a review label is assigned. | Change signing or publishing authority, weaken a required containment check, or update a dependency in a way that changes sandbox enforcement. |

For mixed changes, trace what a user can do after following the whole diff. A README spelling fix can be low. A copyable configuration that grants host write access by default is high. One line can change every workload. Passing tests can make a regression less likely while the access change still warrants high risk.

## Publish the assessment

Keep the assessment heading first and identify the reviewed commit by its full 40-character ID. On the next nonblank line, write `**Risk: high.**`, `**Risk: medium.**`, or `**Risk: low.**`, followed on the same line by one sentence explaining the consequence and likelihood. If the full diff is unavailable, write `**Risk: unrated.**` and explain what is missing. The workflow reads the rating from this published summary. The label is advisory and does not control approval, merging, or the Slack ready queue.

On its own line at the end of the summary, include `<!-- strandly-review-run: ID -->` with the numeric value of `GITHUB_RUN_ID`. The publisher uses this hint to find the workflow log and verifies the posted summary and commit independently.
