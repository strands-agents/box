<!-- Use a conventional commit title, e.g., `fix(cli): refuse a profile with no agent`.
See crates/cli/AGENTS.md#pull-request-title for types and scopes. -->

## Human readable summary

<!-- Format each point, including folded details, as **Label: Answer**. Explanation.
Use one to three words for the answer. Put the period and one or two short lines of explanation outside the bold text.
Replace each bracketed answer and write the explanation after the period.
Keep this opening to one to four sentences. Delete optional or unused bullets throughout. -->
- **Type of change: [Answer]**. <!-- Documentation, Bug fix (correctness), New feature, etc. -->
- **User impact: [Answer]**. <!-- Who is affected? What happens today, and what changes for them? -->
- **Author-determined risk level: [Level]**. <!-- Use .github/strands/pr-risk.md to choose low, medium, or high. Name who could be affected and what could go wrong. -->
<!-- Add a visible bullet when the change has a material cost or risk:
- **Trade-off: [Answer]**. State the benefit, who pays the cost, and any workaround.
A short code or configuration example can follow the point it illustrates. -->

## Before and after

<!-- Show one scenario: the main thing a user or operator does that this change affects.
Give the real command and its real output, on the base and on this pull request, trimmed to a few lines. Never invent output.
Delete this section when there is nothing a person can see or run, as for a docs-only or internal change. -->

**Before**, on the base commit `[SHA]`: <!-- One sentence on what happens today. -->

```console
$ [command]
[output]
```

**After**, on this pull request at `[SHA]`: <!-- One sentence on what happens now. -->

```console
$ [command]
[output]
```

## Text that users read

<!-- Quote word for word each sentence that this pull request adds, changes, or removes and that a user of Box reads:
messages, errors, questions, help, and docs. For a new docs page, link to it and quote its first paragraph.
Delete this section when there is none. -->

| Where a user sees it | Before | After |
| --- | --- | --- |
| [Command and situation, or page] | [Old text, or "New"] | [New text] |

## Design and system changes

- **Design: [Answer]**. <!-- Changed or remains the same. Name the affected behavior or interface. -->
- **System changes: [Answer]**. <!-- None, minimal, or major. Say what changes in the running system. -->

<details>
<summary>Design and implementation details</summary>

- **Rationale: [Answer]**. <!-- Explain the choice and link to the relevant code or design decision. -->
- **Likelihood: [Answer]**. <!-- Explain what would cause the outcome named in the summary and whether reverting the change would restore normal behavior. -->
- **Implementation: [Answer]**. <!-- Say how the code path changes; "Before and after" shows what a person sees. Add a labeled point for any compatibility or dependency change. -->
- **Related work: [Answer]**. <!-- Link relevant issues, earlier decisions, or deferred work. -->

</details>

## Testing

<!-- Keep one to three takeaways visible. Use the labels that fit the actual checks.
State what passed, failed, or remains untested. If no tests ran, say why. -->
- **Unit: [Answer]**. <!-- Name the behavior checked and the result. -->
- **Integration: [Answer]**. <!-- Name the components tested together and the result. -->

<details>
<summary>Detailed testing notes</summary>

- **Evidence: [Answer]**. <!-- Give a command, workflow link, or manual step that supports a result above. -->
- **Environment: [Answer]**. <!-- Identify the tested revision or platform when it limits the result. For Box Core, name the operating systems tested. -->

</details>

----

**Contribution terms**: By submitting this pull request, I confirm that you can use, modify, copy, and redistribute this contribution, under the terms of your choice.
