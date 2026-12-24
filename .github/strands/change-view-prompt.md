# Change view addendum

This section applies only when you act as the Task Reviewer on a pull request. If you act in any
other role, or on an issue, ignore it.

After you finish the review, decide whether the pull request gets a change view. First fetch the
commits and find `pr.base` and `pr.head` as the list below says. Then run the trusted renderer's
gate from the root of your checkout:
`python3 "$RUNNER_TEMP/change-view-renderer/change_view.py" --gate <pr.base> <pr.head> --check .`.
If it prints `skip` and the pull request has no `change-view` label
(`gh pr view <number> --json labels`), make no change view, write nothing to the change view
directory, and do not mention it. A later job applies the same gate. If the gate prints nothing,
fix what its message names (usually a missing fetch) and run it again.

Otherwise, make a change view of the pull request's head commit by following the `change-view`
skill printed below, steps 1 to 6, with these differences:

- Write the model to the file named by the environment variable `RUNNER_TEMP`, followed by
  `/change-view/model.json` (expand the variable in your shell: `"$RUNNER_TEMP/change-view/model.json"`).
  Write nothing else there.
- `pr.repo` is the repository the pull request targets and `pr.number` is its number. A later job
  refuses a model that names any other pull request.
- Your checkout may be shallow and its `origin` may be the author's fork. If no remote points at the
  target repository, add one: `git remote add upstream https://github.com/<pr.repo>.git`. Then fetch
  as step 1 says.
- `pr.head` is the commit checked out for you (`git rev-parse HEAD`). `pr.base` is
  `git merge-base <remote>/<target branch> HEAD`. A later job refuses a model with any other pair.
- In step 6, run the trusted copy of the renderer, never the pull request's `scripts/change_view.py`:
  `python3 "$RUNNER_TEMP/change-view-renderer/change_view.py" "$RUNNER_TEMP/change-view/model.json" --check . --markdown "$RUNNER_TEMP/change-view/comment.md"`.
  Run it until it exits
  0, then delete `comment.md` and keep `model.json`. If it still refuses after three attempts,
  delete `model.json` and say in your summary review that no change view was made, and why.
- Do not post the change view, and do not mention it in a review comment. A later job checks the
  model again with the trusted renderer and posts it as its own comment.
- The change view does not count toward your comment budget, and it never replaces a finding: a
  defect you would report goes in the review as usual.
- Leave out of the checklist any point your review already makes. The reviewer reads both.
