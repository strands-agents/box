"""Check how the Strands reviewer's change view reaches a pull request: who runs what, with which
permissions, from which commit."""

from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMMAND = ROOT / ".github/workflows/strands-command.yml"
CHANGE_VIEW = ROOT / ".github/workflows/change-view.yml"
PROMPT = ROOT / ".github/strands/change-view-prompt.md"


def job(path, name):
    """The text of one job, from its key to the next top-level job key."""
    text = path.read_text()
    return re.split(r"\n(?=  [^ #\n])", text.split(f"\n  {name}:\n", 1)[1], maxsplit=1)[0]


def steps(job_text):
    """Each step of a job, keyed by its name."""
    found = {}
    for chunk in re.split(r"\n(?=      - )", job_text)[1:]:
        name = re.search(r"name: (.+)", chunk)
        found[name.group(1).strip() if name else chunk[:40]] = chunk
    return found


def permissions(job_text):
    block = re.search(r"\n    permissions:\n((?:      .+\n)+)", job_text + "\n")
    return dict(re.findall(r"      ([a-z-]+): ([a-z]+)", block.group(1))) if block else None


class ReviewerTests(unittest.TestCase):
    def test_the_prompt_suffix_reads_the_addendum_and_the_skill_from_the_trusted_commit(self):
        setup = job(COMMAND, "setup-and-process")
        checkout = steps(setup)["Check out the reviewer prompt"]
        self.assertIn("ref: ${{ github.sha }}", checkout)
        for path in (".github/strands/pr-risk.md", ".github/strands/change-view-prompt.md", ".agents/skills/change-view/SKILL.md",
                     ".agents/skills/change-view/references/model.md"):
            self.assertIn(f"            {path}\n", checkout)
            self.assertIn(f"cat trusted-prompt/{path}\n", steps(setup)["Read the reviewer prompt"])

    def test_the_model_directory_starts_empty_and_only_the_model_leaves_the_agent_job(self):
        agent = job(COMMAND, "execute-readonly-agent")
        names = list(steps(agent))
        self.assertEqual(names, ["Clear the change view directory", "Check out the change view renderer",
                                 "Keep the renderer outside the checkout", "Run Strands Agent",
                                 "Upload the change view model"])
        self.assertIn('rm -rf "$RUNNER_TEMP/change-view"', steps(agent)["Clear the change view directory"])
        upload = steps(agent)["Upload the change view model"]
        self.assertIn("path: ${{ runner.temp }}/change-view/model.json\n", upload)
        self.assertIn("if-no-files-found: ignore", upload)

    def test_the_agent_checks_its_model_with_the_renderer_of_the_trusted_commit(self):
        agent = steps(job(COMMAND, "execute-readonly-agent"))
        checkout = agent["Check out the change view renderer"]
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("sparse-checkout: scripts/change_view.py", checkout)
        self.assertIn("persist-credentials: false", checkout)
        keep = agent["Keep the renderer outside the checkout"]
        self.assertIn('cp trusted-renderer/scripts/change_view.py "$RUNNER_TEMP/change-view-renderer/change_view.py"', keep)
        text = PROMPT.read_text()
        self.assertIn('python3 "$RUNNER_TEMP/change-view-renderer/change_view.py"', text)
        self.assertIn("never the pull request's `scripts/change_view.py`", text)
        self.assertNotRegex(text, r"python3 scripts/change_view\.py")

    def test_only_a_review_gets_the_change_view_prompt(self):
        read = steps(job(COMMAND, "setup-and-process"))["Read the reviewer prompt"]
        self.assertIn("COMMAND: ${{ inputs.command || github.event.comment.body }}", read)
        condition = next(line.strip() for line in read.splitlines() if line.strip().startswith('if [['))
        branch = read.split(condition, 1)[1].split('            fi', 1)[0]
        for command, expected in [('review', True), ('/strands review', True), ('/strands  review', True),
                                  ('/strands implement', False), ('release-notes', False)]:
            result = subprocess.run(['bash', '-c', condition + ' exit 0; fi; exit 1'], env={'COMMAND': command})
            self.assertEqual(result.returncode == 0, expected, command)
        for path in (".github/strands/pr-risk.md", ".github/strands/change-view-prompt.md", ".agents/skills/change-view/SKILL.md",
                     ".agents/skills/change-view/references/model.md"):
            self.assertIn(f"cat trusted-prompt/{path}", branch)
            self.assertEqual(read.count(f"cat trusted-prompt/{path}"), 1)
        self.assertLess(read.index("cat trusted-prompt/.github/strands/reviewer-system-prompt.md"),
                        read.index(condition))

    def test_the_change_view_runs_only_when_the_agent_wrote_a_model(self):
        call = job(COMMAND, "change-view")
        self.assertIn("if: needs.execute-readonly-agent.outputs.change-view-model != ''", call)
        self.assertIn("uses: ./.github/workflows/change-view.yml", call)
        self.assertEqual(permissions(call), {"contents": "read", "pull-requests": "write"})
        self.assertIn("needs: [authorization-check, execute-readonly-agent]", call)
        self.assertIn("head: ${{ inputs.head_sha || needs.authorization-check.outputs.head-sha }}", call)
        self.assertIn("change-view-model: ${{ steps.change-view-model.outputs.artifact-id }}",
                      job(COMMAND, "execute-readonly-agent"))

    def test_the_addendum_keeps_the_agent_from_posting_it(self):
        text = PROMPT.read_text()
        self.assertIn("applies only when you act as the Task Reviewer on a pull request", text)
        self.assertIn('"$RUNNER_TEMP/change-view/model.json"', text)
        self.assertIn("Do not post the change view", text)


class ChangeViewWorkflowTests(unittest.TestCase):
    def test_it_is_only_reusable_and_grants_nothing_by_default(self):
        text = CHANGE_VIEW.read_text()
        triggers = text.split("\non:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(re.findall(r"(?m)^  ([a-z_]+):", triggers), ["workflow_call"])
        self.assertIn("\npermissions: {}\n", text)

    def test_the_render_job_reads_only_and_runs_the_renderer_of_its_own_commit(self):
        render = job(CHANGE_VIEW, "render")
        self.assertEqual(permissions(render), {"contents": "read", "pull-requests": "read"})
        self.assertNotIn("secrets.", render)
        self.assertNotIn("id-token", render)
        checkout = steps(render)["Check out the renderer"]
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("sparse-checkout: scripts/change_view.py", checkout)
        self.assertIn("persist-credentials: false", checkout)
        for name in ("Check and render the page", "Render the comment"):
            command = steps(render)[name]
            self.assertIn("python3 trusted/scripts/change_view.py model/model.json --check repo", command)
        self.assertNotRegex(render, r"python3 (?!trusted/)\S*change_view")

    def test_the_model_must_describe_this_pull_requests_reviewed_commits(self):
        render = steps(job(CHANGE_VIEW, "render"))
        check = render["Check the model describes this pull request's commits"]
        self.assertIn(".pr.number == $pr and .pr.repo == $repo and .pr.head == $head and .pr.base == $base", check)
        self.assertIn('[ "$(git -C repo rev-parse refs/remotes/pull/head)" = "$HEAD_SHA" ]', check)
        self.assertIn('base=$(git -C repo merge-base "refs/remotes/origin/${BASE_REF}" "$HEAD_SHA")', check)
        self.assertIn("HEAD_SHA: ${{ steps.pr.outputs.head }}", check)
        read = render["Read the pull request"]
        self.assertIn("REVIEWED: ${{ inputs.head }}", read)
        self.assertIn("[[ \"$REVIEWED\" =~ ^[0-9a-f]{40}$ ]]", read)
        self.assertIn("head: ${{ steps.pr.outputs.head }}", job(CHANGE_VIEW, "render"))

    def test_a_run_for_an_older_push_renders_and_posts_nothing(self):
        render = steps(job(CHANGE_VIEW, "render"))
        self.assertIn('if [ "$current" = "$REVIEWED" ]; then', render["Read the pull request"])
        for name, text in render.items():
            if name not in ("Check out the renderer", "Read the pull request"):
                with self.subTest(step=name):
                    self.assertIn("if: steps.pr.outputs.current == 'true'", text)
        script = steps(job(CHANGE_VIEW, "post"))["Post or update the comment"]
        self.assertIn("HEAD_SHA: ${{ needs.render.outputs.head }}", script)
        self.assertIn("if (pr.head.sha !== process.env.HEAD_SHA)", script)
        self.assertLess(script.index("pr.head.sha !== process.env.HEAD_SHA"), script.index("createComment"))

    def test_untrusted_inputs_reach_shell_only_through_the_environment(self):
        for name, text in steps(job(CHANGE_VIEW, "render")).items():
            run = text.split("run:", 1)[1] if "run:" in text else ""
            with self.subTest(step=name):
                self.assertNotIn("${{", run)

    def test_the_post_job_runs_no_repository_code_and_edits_its_own_comment(self):
        post = job(CHANGE_VIEW, "post")
        self.assertEqual(permissions(post), {"pull-requests": "write"})
        self.assertNotIn("actions/checkout", post)
        self.assertNotIn("run:", post)
        script = steps(post)["Post or update the comment"]
        self.assertIn("c.user.login === 'github-actions[bot]'", script)
        self.assertIn("c.body.startsWith(marker)", script)
        self.assertIn("updateComment", script)
        self.assertIn("if (!body.startsWith(marker + '\\n'))", script)


if __name__ == "__main__":
    unittest.main()
