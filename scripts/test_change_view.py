"""Check scripts/change_view.py: the model rules, the checks against git, and safe rendering."""

import contextlib
import copy
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import change_view as cv

BASE = "1" * 40
HEAD = "2" * 40


def model():
    """A small valid model; each test changes one thing."""
    return {
        "version": 1,
        "pr": {"repo": "strands-agents/box", "number": 7, "title": "refuse a thing", "base": BASE,
               "head": HEAD, "author": "someone"},
        "summary": "Load now refuses a thing.",
        "boundaries": [{
            "kind": "user",
            "title": "Loading box.toml",
            "before": {"summary": "It loads.", "outcome": "silent", "sequence": {
                "actors": [{"id": "cfg", "label": "box.toml"}, {"id": "load", "label": "load"}],
                "steps": [{"from": "cfg", "to": "load", "label": "read"},
                          {"over": "load", "label": "loads", "outcome": "ok", "change": "removed"}]}},
            "after": {"summary": "It refuses.", "outcome": "refused", "output": "error: no", "sequence": {
                "actors": [{"id": "cfg", "label": "box.toml"}, {"id": "load", "label": "load"}],
                "steps": [{"from": "cfg", "to": "load", "label": "read"},
                          {"from": "load", "to": "load", "label": "check", "change": "added"},
                          {"over": "load", "label": "stops", "outcome": "refused", "change": "added"}]}},
            "evidence": [{"path": "src/lib.rs", "side": "head", "line": 2, "symbol": "refuse"}],
        }],
        "files": [{"path": "src/lib.rs", "added": 12, "removed": 0, "group": "logic"},
                  {"path": "docs/a.md", "added": 1, "removed": 0, "group": "docs"}],
        "checklist": [{"text": "Configs that loaded now fail.",
                       "evidence": [{"path": "src/lib.rs", "side": "head", "line": 2}]}],
    }


def refused(test, edit, needle):
    m = model()
    edit(m)
    with test.assertRaises(cv.ModelError) as caught:
        cv.validate(m)
    test.assertIn(needle, str(caught.exception))


def step(m, side, index):
    return m["boundaries"][0][side]["sequence"]["steps"][index]


class ValidateTest(unittest.TestCase):
    def test_a_valid_model_passes(self):
        cv.validate(model())

    def test_unknown_and_missing_fields_are_named(self):
        refused(self, lambda m: m["boundaries"][0].update(titel="x"), "boundaries[0]: unknown field 'titel'")
        refused(self, lambda m: m.pop("checklist"), "model.checklist: required")
        refused(self, lambda m: m["pr"].pop("head"), "pr.head: required")
        refused(self, lambda m: m.update(boundaries=["x"]), "boundaries[0]: expected an object")

    def test_version_number_and_shas_are_checked(self):
        refused(self, lambda m: m.update(version=2), "model.version")
        refused(self, lambda m: m["pr"].update(number=0), "pr.number")
        refused(self, lambda m: m["pr"].update(number=True), "pr.number")
        refused(self, lambda m: m["pr"].update(base="main"), "pr.base")
        refused(self, lambda m: m["pr"].update(head="2" * 39), "pr.head")
        refused(self, lambda m: m["pr"].update(head=BASE), "pr.base: equals pr.head")

    def test_the_repository_is_an_owner_and_a_name(self):
        for repo in ("evil.com/x/y", "../box", "box", "strands-agents/..", "a b/c"):
            refused(self, lambda m, r=repo: m["pr"].update(repo=r), "pr.repo")

    def test_paths_are_plain_relative_paths(self):
        for path in ("../etc/passwd", "/abs", "a//b", "a/./b", "a\\b", "a/\nb", "a\u202eb.rs", ""):
            refused(self, lambda m, p=path: m["files"][0].update(path=p), "files[0].path")

    def test_actors_must_exist_and_be_safe_ids(self):
        refused(self, lambda m: step(m, "after", 0).update(to="ghost"), "after.sequence.steps[0].to: unknown actor")
        refused(self, lambda m: step(m, "after", 0).update(**{"from": "ghost"}), "steps[0].from: unknown actor")
        refused(self, lambda m: step(m, "after", 2).update(over="ghost"), "steps[2].over: unknown actor")
        for bad in ("1a", "a-b", "a" * 33, "a\n", 7):
            refused(self, lambda m, b=bad: m["boundaries"][0]["after"]["sequence"]["actors"][0].update(id=b),
                    "actors[0].id: expected a letter")
        refused(self, lambda m: m["boundaries"][0]["after"]["sequence"]["actors"][1].update(id="cfg"),
                "actors[1].id: duplicate 'cfg'")

    def test_a_before_step_cannot_be_added_and_an_after_step_cannot_be_removed(self):
        refused(self, lambda m: step(m, "before", 0).update(change="added"), "a before step cannot be added")
        refused(self, lambda m: step(m, "after", 0).update(change="removed"), "an after step cannot be removed")

    def test_choices_are_checked(self):
        refused(self, lambda m: m["boundaries"][0].update(kind="vibes"), "boundaries[0].kind")
        refused(self, lambda m: m["boundaries"][0]["before"].update(outcome="meh"), "before.outcome")
        refused(self, lambda m: step(m, "after", 2).update(outcome="meh"), "steps[2].outcome")
        refused(self, lambda m: step(m, "after", 0).update(change="moved"), "steps[0].change")
        refused(self, lambda m: m["files"][0].update(group="misc"), "files[0].group")
        refused(self, lambda m: m["checklist"][0]["evidence"][0].update(side="tip"), "evidence[0].side")

    def test_duplicates_are_refused(self):
        refused(self, lambda m: m["boundaries"].append(copy.deepcopy(m["boundaries"][0])),
                "boundaries[1].title: duplicate")
        refused(self, lambda m: m["files"].append(dict(m["files"][0])), "files[2].path: duplicate")

    def test_text_must_be_present_short_and_free_of_control_characters(self):
        refused(self, lambda m: m.update(summary="  "), "summary: must not be empty")
        refused(self, lambda m: m.update(summary="x" * 601), "summary: longer than 600")
        refused(self, lambda m: m.update(summary="a\x1b[31mb"), "summary: contains a control")
        refused(self, lambda m: m["boundaries"][0].update(title="a\nb"), "boundaries[0].title: contains a control")
        m = model()
        m["summary"] = "two\nlines\tand a tab"
        cv.validate(m)

    def test_counts_and_lists_have_bounds(self):
        refused(self, lambda m: m["files"][0].update(added=-1), "files[0].added")
        refused(self, lambda m: m["checklist"][0]["evidence"][0].update(line=0), "lines start at 1")
        refused(self, lambda m: m.update(files=[]), "files: expected 1 to 400")
        refused(self, lambda m: m.update(checklist=m["checklist"] * 7), "checklist: expected 1 to 6")
        refused(self, lambda m: m["boundaries"][0]["after"]["sequence"].update(
            actors=[{"id": f"a{i}", "label": "x"} for i in range(8)]), "actors: expected 1 to 7")

    def test_evidence_is_required_and_a_symbol_names_one_place(self):
        refused(self, lambda m: m["boundaries"][0].update(evidence=[]), "boundaries[0].evidence")
        refused(self, lambda m: m["checklist"][0].update(evidence=[]), "checklist[0].evidence")
        refused(self, lambda m: m["checklist"][0]["evidence"][0].update(symbol="o"), "at least 3 characters")


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          input=data).stdout.decode().strip()


class RepoTest(unittest.TestCase):
    """A checkout of strands-agents/box with a base commit and a head commit."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        repo = Path(self.dir.name)
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "t@example.com")
        git(repo, "config", "user.name", "t")
        git(repo, "remote", "add", "upstream", "https://github.com/strands-agents/box.git")
        (repo / "src").mkdir()
        (repo / "src/lib.rs").write_text("fn a() {}\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "base")
        base = git(repo, "rev-parse", "HEAD")
        (repo / "src/lib.rs").write_text("fn a() {}\nfn refuse() {}\n" + "\n" * 10 + "fn far() {}\n")
        (repo / "docs").mkdir()
        (repo / "docs/a.md").write_text("doc\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "head")
        self.repo, self.model = repo, model()
        self.model["pr"].update(base=base, head=git(repo, "rev-parse", "HEAD"))

    def tearDown(self):
        self.dir.cleanup()

    def commit(self, files):
        for path, data in files.items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_bytes(data)
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "more")
        self.model["pr"]["head"] = git(self.repo, "rev-parse", "HEAD")

    def cite(self, **evidence):
        self.model["checklist"][0]["evidence"][0] = {"path": "src/lib.rs", "side": "head", **evidence}

    def refused(self, needle, error=cv.ModelError):
        with self.assertRaises(error) as caught:
            cv.check(cv.validate(self.model), self.repo)
        self.assertIn(needle, str(caught.exception))


class CheckTest(RepoTest):
    def test_a_model_that_matches_the_checkout_passes(self):
        cv.check(cv.validate(self.model), self.repo)

    def test_the_counts_come_from_git_not_from_the_model(self):
        self.model["files"][0]["added"] = 11
        self.refused("'src/lib.rs' declares +11 -0, the diff has +12 -0")
        self.model["files"][0]["added"] = 12
        doc = self.model["files"].pop()
        self.refused("'docs/a.md' changed in the diff but is missing")
        self.model["files"].append(doc)
        self.model["files"].append({"path": "docs/b.md", "added": 1, "removed": 0, "group": "docs"})
        self.refused("'docs/b.md' is not in the diff")

    def test_a_rename_is_a_removal_and_an_addition(self):
        self.model["pr"]["base"] = self.model["pr"]["head"]
        git(self.repo, "mv", "docs/a.md", "docs/b.md")
        git(self.repo, "commit", "-qm", "rename")
        self.model["pr"]["head"] = git(self.repo, "rev-parse", "HEAD")
        self.model["files"] = [{"path": "docs/a.md", "added": 0, "removed": 1, "group": "docs"},
                               {"path": "docs/b.md", "added": 1, "removed": 0, "group": "docs"}]
        cv.check(cv.validate(self.model), self.repo)

    def test_binary_and_non_ascii_paths_count(self):
        self.commit({"img.png": b"\x89PNG\0\1", "docs/\u00fc.md": "x\n".encode()})
        self.model["files"] += [{"path": "img.png", "added": 0, "removed": 0, "group": "docs"},
                                {"path": "docs/\u00fc.md", "added": 1, "removed": 0, "group": "docs"}]
        cv.check(cv.validate(self.model), self.repo)

    def test_the_checkout_must_be_the_pull_requests_repository(self):
        self.model["pr"]["repo"] = "someone/else"
        self.refused("has no remote for someone/else", cv.CheckError)

    def test_a_missing_commit_or_a_missing_checkout_is_a_check_error(self):
        self.model["pr"]["head"] = "3" * 40
        self.refused("commit 33333333 (pr.head) is not in", cv.CheckError)
        with self.assertRaisesRegex(cv.CheckError, "is not a git checkout"):
            cv.check(cv.validate(model()), Path(self.dir.name) / "nowhere")

    def test_base_must_be_an_ancestor_of_head(self):
        self.model["pr"]["base"], self.model["pr"]["head"] = self.model["pr"]["head"], self.model["pr"]["base"]
        self.refused("pr.base: not an ancestor of pr.head")

    def test_a_directory_is_not_a_file(self):
        self.cite(path="src")
        self.refused("src is not a text file at head")

    def test_a_path_missing_at_its_side_is_refused(self):
        self.cite(path="docs/a.md", side="base")
        self.refused("docs/a.md is not a text file at base")

    def test_lines_are_counted_the_way_git_counts_them(self):
        self.commit({"src/ff.rs": b"l1\x0cl2\nl3\nneedle\n"})
        self.model["files"].append({"path": "src/ff.rs", "added": 3, "removed": 0, "group": "logic"})
        self.cite(path="src/ff.rs", line=3, symbol="needle")
        cv.check(cv.validate(self.model), self.repo)
        self.cite(path="src/ff.rs", line=4, symbol="needle")
        self.refused("has 3 lines at head, not 4")

    def test_a_file_that_is_not_utf8_is_read_without_crashing(self):
        self.commit({"src/b.bin": b"\xff\xfe refuse\n"})
        self.model["files"].append({"path": "src/b.bin", "added": 1, "removed": 0, "group": "logic"})
        self.cite(path="src/b.bin", line=1, symbol="refuse")
        cv.check(cv.validate(self.model), self.repo)

    def test_a_symbol_must_sit_within_two_lines_of_its_line(self):
        for line in (1, 2, 3, 4):
            with self.subTest(line=line):
                self.cite(line=line, symbol="refuse")
                cv.check(cv.validate(self.model), self.repo)
        self.cite(line=5, symbol="refuse")
        self.refused("'refuse' is not within two lines of line 5")
        self.cite(line=13, symbol="far")
        cv.check(cv.validate(self.model), self.repo)
        self.cite(line=10, symbol="far")
        self.refused("'far' is not within two lines of line 10")

    def test_a_symbol_without_a_line_may_be_anywhere(self):
        self.cite(symbol="far")
        cv.check(cv.validate(self.model), self.repo)
        self.cite(symbol="nowhere")
        self.refused("'nowhere' is not anywhere in src/lib.rs")

    def test_a_symbol_matches_whole_names_only(self):
        self.cite(line=2, symbol="refus")
        self.refused("'refus' is not within two lines")
        self.cite(line=2, symbol="refuse()")
        cv.check(cv.validate(self.model), self.repo)

    def test_the_symbol_is_looked_up_at_the_side_it_names(self):
        self.cite(side="base", line=1, symbol="refuse")
        self.refused("at base")


HOSTILE = '"></title><script>alert(1)</script><img src=x onerror=alert(2)>'


def hostile_model():
    """Every string the page or comment shows holds markup."""
    m = model()
    m["pr"]["title"] = HOSTILE
    m["pr"]["author"] = "<b onmouseover=x>me"
    m["summary"] = (HOSTILE + " [Click](https://evil.example/x) ![t](https://evil.example/p.png) "
                    "https://evil.example www.evil.example #1234 GH-1234 $x$ **bold** cc @maintainers | pipe &amp;")
    b = m["boundaries"][0]
    b["title"] = HOSTILE
    b["before"]["summary"] = HOSTILE
    b["after"]["output"] = HOSTILE + "\n~~~\nbreakout"
    b["after"]["sequence"]["actors"][0]["label"] = '<img src=x>"; Note over'
    b["after"]["sequence"]["steps"][1]["label"] = "x; y #z <i onclick=1> %% hidden"
    b["before"]["sequence"]["steps"][1]["label"] = HOSTILE
    bad_path = "a`[Click](https:x)`</title><img src=x>|#?.rs"
    m["files"][0]["path"] = bad_path
    b["evidence"][0].update(path=bad_path, symbol="`])<b>")
    m["checklist"][0]["text"] = HOSTILE + " [x](https://evil.example)"
    three_files(m)
    return cv.validate(m)


class Page(HTMLParser):
    """What a browser would build from a page: elements, attributes, links and meta tags."""

    def __init__(self, text):
        super().__init__()
        self.tags, self.attributes, self.links, self.metas, self.ids = set(), set(), [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        values = dict(attrs)
        self.attributes.update(values)
        if tag == "a":
            self.links.append(values)
        if tag == "meta":
            self.metas.append(values)
        if "id" in values:
            self.ids.append(values["id"])

    handle_startendtag = handle_starttag


ALLOWED_TAGS = {"html", "head", "meta", "title", "style", "body", "main", "header", "div", "h1", "h2",
                "h3", "p", "span", "b", "i", "a", "section", "pre", "ol", "li", "svg", "defs", "marker",
                "path", "line", "rect", "text", "g"}


class HtmlTest(unittest.TestCase):
    def test_no_string_becomes_markup(self):
        page = Page(cv.render_html(hostile_model()))
        self.assertLessEqual(page.tags, ALLOWED_TAGS)
        self.assertFalse({a for a in page.attributes if a.startswith("on") or a in ("src", "srcdoc", "onerror")})

    def test_the_policy_is_a_real_meta_element_that_allows_nothing_to_load(self):
        page = Page(cv.render_html(cv.validate(model())))
        policies = [m["content"] for m in page.metas if m.get("http-equiv") == "Content-Security-Policy"]
        self.assertEqual(policies, ["default-src 'none'; style-src 'unsafe-inline'"])

    def test_every_link_goes_to_the_repository_in_a_new_tab(self):
        page = Page(cv.render_html(hostile_model()))
        self.assertEqual(len(page.links), 3)
        for link in page.links:
            self.assertTrue(link["href"].startswith("https://github.com/strands-agents/box/"), link["href"])
            self.assertEqual((link["target"], link["rel"]), ("_blank", "noopener noreferrer"))
        self.assertEqual(page.links[0]["href"], "https://github.com/strands-agents/box/pull/7")

    def test_a_path_is_percent_encoded_in_its_link(self):
        href = Page(cv.render_html(hostile_model())).links[1]["href"]
        self.assertEqual(href, f"https://github.com/strands-agents/box/blob/{HEAD}/"
                               "a%60%5BClick%5D%28https%3Ax%29%60%3C/title%3E%3Cimg%20src%3Dx%3E%7C%23%3F.rs#L2")

    def test_a_citation_links_the_commit_of_its_side(self):
        m = model()
        m["checklist"][0]["evidence"][0]["side"] = "base"
        page = Page(cv.render_html(cv.validate(m)))
        self.assertEqual(page.links[-1]["href"], f"https://github.com/strands-agents/box/blob/{BASE}/src/lib.rs#L2")

    def test_element_ids_are_unique_across_boundaries(self):
        m = model()
        second = copy.deepcopy(m["boundaries"][0])
        second["title"] = "Another"
        m["boundaries"].append(second)
        ids = Page(cv.render_html(cv.validate(m))).ids
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 16)

    def test_the_page_shows_both_sides_the_changes_and_the_outcomes(self):
        page = cv.render_html(cv.validate(model()))
        for needle in ('class="col before"', 'class="col after"',
                       '<span class="outcome o-silent">fails silently</span>',
                       '<span class="outcome o-refused">refused</span>',
                       'stroke-dasharray="6 5"', ">+ check<", ">\u2212 loads<", "12 \u22120", "+13 \u22120"):
            self.assertIn(needle, page)

    def test_a_long_label_ends_with_an_ellipsis_and_keeps_its_full_text_in_the_title(self):
        m = model()
        label = " ".join(f"word{i}" for i in range(16))
        step(m, "after", 0)["label"] = label
        page = cv.render_html(cv.validate(m))
        self.assertIn(f"<title>{label}</title>", page)
        self.assertRegex(page, r">[^<]*\u2026</text>")

    def test_files_are_charted_largest_first(self):
        chart = cv.render_file_chart(model()["files"])
        self.assertLess(chart.index("src/lib.rs"), chart.index("docs/a.md"))


class MarkdownTest(unittest.TestCase):
    def setUp(self):
        self.text = cv.render_markdown(hostile_model())
        self.prose = re.sub(r"~~~~text\n.*?\n~~~~\n", "", self.text, flags=re.S)
        self.prose = re.sub(r"```mermaid\n.*?```\n", "", self.prose, flags=re.S)
        # Code spans are literal: what is inside one cannot be a link.
        self.outside_code = re.sub(r"(`+)(?!`).*?(?<!`)\1(?!`)", "", self.prose)

    def test_no_string_becomes_a_link_an_image_or_markup(self):
        links = re.findall(r"(?<!\\)\]\(", self.outside_code)
        self.assertEqual(len(links), 2, "only the two evidence links are links")
        self.assertNotIn("![", self.outside_code)
        self.assertNotIn("https://evil", self.prose)
        self.assertNotIn("www.evil", self.prose)
        self.assertNotIn("**bold**", self.prose)
        for tag in re.findall(r"(?<!\\)</?([A-Za-z!]+)", self.outside_code):
            self.assertIn(tag, ("!", "details", "summary", "sub", "span"))

    def test_mentions_and_issue_references_are_broken(self):
        self.assertNotIn("@maintainers", self.text)
        self.assertNotRegex(self.prose, r"(?<!\\)#1234")
        self.assertIn("\\#\u200b1234", self.text)
        self.assertNotIn("GH-1234", self.text)
        self.assertNotIn("$x$", self.text)

    def test_the_output_block_cannot_be_closed_from_inside(self):
        self.assertIn("~~~~text\n" + HOSTILE + "\n~~~\nbreakout\n~~~~", self.text)

    def test_a_code_span_cannot_be_closed_from_inside(self):
        for text in ("a`b", "``x``", "`lead", "plain"):
            span = cv._code(text)
            fence = re.match(r"`+", span).group(0)
            inner = span[len(fence):-len(fence)]
            self.assertNotIn(fence, inner)
            self.assertEqual(inner.strip(" ") if text.startswith("`") or text.endswith("`") else inner, text)
        self.assertIn("[`` `])<b> ``](", self.text)

    def test_mermaid_labels_cannot_add_statements_or_comments(self):
        blocks = re.findall(r"```mermaid\n(.*?)```", self.text, flags=re.S)
        self.assertEqual(len(blocks), 2)
        after = blocks[1]
        self.assertIn("participant p1 as #lt;img src=x#gt;#quot;#59; Note over", after)
        self.assertIn("p2->>p2: + x#59; y #35;z #lt;i onclick=1#gt; #37;#37; hidden", after)
        self.assertEqual(len(re.findall(r"^\s+Note over", after, flags=re.M)), 1)
        self.assertNotIn("%%", "".join(blocks))

    def test_newlines_in_prose_do_not_start_new_blocks(self):
        m = model()
        m["summary"] = "line one\n# not a heading\n- not a list"
        text = cv.render_markdown(cv.validate(m))
        self.assertIn("line one \\#\u200b not a heading - not a list", text)

    def test_a_removed_step_is_a_crossed_arrow(self):
        m = model()
        step(m, "before", 0)["change"] = "removed"
        self.assertIn("p1--xp2: \u2212 read", cv.render_markdown(cv.validate(m)))

    def test_the_comment_starts_with_its_marker_and_links_the_page(self):
        text = cv.render_markdown(cv.validate(model()), "https://example.com/pr/7/")
        self.assertTrue(text.startswith(f"<!-- change-view head={HEAD} -->\n"))
        self.assertIn("[Full page](https://example.com/pr/7/) \u00b7 <sub>", text)

    def test_evidence_links_are_percent_encoded(self):
        self.assertIn(f"(https://github.com/strands-agents/box/blob/{HEAD}/a%60%5BClick%5D", self.text)


class CliTest(RepoTest):
    def run_cli(self, data, *extra, check=True):
        if check and "--check" not in extra:
            extra = ("--check", str(self.repo), *extra)
        out = Path(self.dir.name) / "out"
        out.mkdir(exist_ok=True)
        path = out / "m.json"
        path.write_text(json.dumps(data))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cv.main([str(path), "--html", str(out / "p.html"), "--markdown", str(out / "c.md"), *extra])
        return code, err.getvalue(), (out / "p.html").exists(), (out / "c.md").exists()

    def test_a_checked_model_writes_the_page_and_the_comment(self):
        self.assertEqual(self.run_cli(self.model, "--check", str(self.repo)), (0, "", True, True))

    def test_check_runs_the_checks(self):
        self.model["files"][0]["added"] = 1
        code, err, html, md = self.run_cli(self.model, "--check", str(self.repo))
        self.assertEqual((code, html, md), (1, False, False))
        self.assertIn("declares +1 -0", err)

    def test_a_checkout_that_cannot_answer_exits_3(self):
        code, err, html, _ = self.run_cli(self.model, "--check", str(Path(self.dir.name) / "nowhere"))
        self.assertEqual((code, html), (3, False))
        self.assertIn("cannot check", err)

    def test_an_invalid_model_writes_nothing_and_names_the_field(self):
        bad = copy.deepcopy(self.model)
        del bad["checklist"]
        code, err, html, md = self.run_cli(bad)
        self.assertEqual((code, html, md), (1, False, False))
        self.assertIn("model.checklist: required", err)

    def test_the_page_link_is_a_plain_https_url_checked_before_anything_is_written(self):
        for link in ("javascript:alert(1)", "http://example.com", "https://x.com/a)(b", "https://x.com/a b",
                     "https://x.com/<b>"):
            with self.subTest(link=link):
                code, err, html, md = self.run_cli(self.model, "--html-link", link)
                self.assertEqual((code, html, md), (2, False, False))
                self.assertIn("plain https URL", err)

    def test_the_page_link_reaches_the_comment(self):
        self.run_cli(self.model, "--html-link", "https://example.com/pr/7/")
        self.assertIn("(https://example.com/pr/7/)", (Path(self.dir.name) / "out/c.md").read_text())


class MorePinsTest(unittest.TestCase):
    """Rules the first test classes do not reach on their own."""

    def test_anchored_patterns_refuse_a_trailing_newline(self):
        refused(self, lambda m: m["pr"].update(head="2" * 40 + "\n"), "pr.head")
        refused(self, lambda m: m["pr"].update(head="A" * 40), "pr.head")
        refused(self, lambda m: m["pr"].update(repo="strands-agents/box\n"), "pr.repo")
        refused(self, lambda m: m["pr"].update(repo="./box"), "pr.repo")
        refused(self, lambda m: m["pr"].update(repo="strands-agents/."), "pr.repo")

    def test_every_object_refuses_unknown_fields(self):
        m0 = model()
        sites = {
            "pr": lambda m: m["pr"],
            "boundaries[0].before": lambda m: m["boundaries"][0]["before"],
            "after.sequence": lambda m: m["boundaries"][0]["after"]["sequence"],
            "actors[0]": lambda m: m["boundaries"][0]["after"]["sequence"]["actors"][0],
            "steps[0]": lambda m: step(m, "after", 0),
            "steps[2]": lambda m: step(m, "after", 2),
            "evidence[0]": lambda m: m["boundaries"][0]["evidence"][0],
            "files[0]": lambda m: m["files"][0],
            "checklist[0]": lambda m: m["checklist"][0],
        }
        self.assertTrue(m0)
        for where, get in sites.items():
            with self.subTest(where=where):
                refused(self, lambda m, g=get: g(m).update(typo=1), f"{where}: unknown field 'typo'")

    def test_every_text_field_refuses_control_characters(self):
        sites = {
            "pr.title": lambda m, v: m["pr"].update(title=v),
            "pr.author": lambda m, v: m["pr"].update(author=v),
            "before.summary": lambda m, v: m["boundaries"][0]["before"].update(summary=v),
            "after.output": lambda m, v: m["boundaries"][0]["after"].update(output=v),
            "actors[0].label": lambda m, v: m["boundaries"][0]["after"]["sequence"]["actors"][0].update(label=v),
            "steps[0].label": lambda m, v: step(m, "after", 0).update(label=v),
            "evidence[0].symbol": lambda m, v: m["boundaries"][0]["evidence"][0].update(symbol=v),
            "evidence[0].path": lambda m, v: m["boundaries"][0]["evidence"][0].update(path=v),
            "checklist[0].text": lambda m, v: m["checklist"][0].update(text=v),
        }
        for where, put in sites.items():
            for bad in ("ab\x07cd", "ab\u2028cd", "ab\u202ecd", "ab\rcd"):
                with self.subTest(where=where, bad=repr(bad)):
                    refused(self, lambda m, p=put, b=bad: p(m, b), where)

    def test_each_length_limit_is_inclusive(self):
        for where, put, limit in (
            ("summary", lambda m, v: m.update(summary=v), 600),
            ("pr.title", lambda m, v: m["pr"].update(title=v), 200),
            ("pr.author", lambda m, v: m["pr"].update(author=v), 60),
            ("after.output", lambda m, v: m["boundaries"][0]["after"].update(output=v), 1200),
            ("actors[0].label", lambda m, v: m["boundaries"][0]["after"]["sequence"]["actors"][0].update(label=v), 40),
            ("steps[0].label", lambda m, v: step(m, "after", 0).update(label=v), 120),
            ("files[0].path", lambda m, v: m["files"][0].update(path=v), 300),
        ):
            with self.subTest(where=where):
                m = model()
                put(m, "x" * limit)
                cv.validate(m)
                refused(self, lambda m, p=put, n=limit: p(m, "x" * (n + 1)), f"longer than {limit}")

    def test_every_segment_of_a_path_is_checked(self):
        for path in ("a/..", "a/.", "a/", "./a"):
            refused(self, lambda m, p=path: m["boundaries"][0]["evidence"][0].update(path=p), "evidence[0].path")

    def test_counts_are_integers(self):
        refused(self, lambda m: m["files"][0].update(removed=1.0), "files[0].removed")
        refused(self, lambda m: m["checklist"][0]["evidence"][0].update(line="2"), "evidence[0].line")

    def test_list_bounds(self):
        refused(self, lambda m: m["boundaries"][0]["after"]["sequence"].update(steps=[]), "steps: expected 1 to 16")
        refused(self, lambda m: m["boundaries"][0]["after"]["sequence"].update(
            steps=[{"from": "cfg", "to": "load", "label": "x"}] * 17), "steps: expected 1 to 16")
        refused(self, lambda m: m.update(boundaries=[]), "boundaries: expected 1 to 10")
        refused(self, lambda m: m.update(unchanged=["x"]), "model: unknown field 'unchanged'")
        refused(self, lambda m: m["boundaries"][0].update(evidence=m["boundaries"][0]["evidence"] * 9),
                "evidence: expected 1 to 8")

    def test_a_step_end_that_is_not_a_name_is_refused(self):
        refused(self, lambda m: step(m, "after", 2).update(over=[]), "steps[2].over: unknown actor")
        refused(self, lambda m: step(m, "after", 0).update(to={}), "steps[0].to: unknown actor")

    def test_markdown_escapes_each_mark_that_starts_markup_and_no_other(self):
        for char in "\\`*_~[]<>&|":
            with self.subTest(char=char):
                self.assertEqual(cv._md("a" + char), "a\\" + char)
        for char in "@#":
            self.assertEqual(cv._md("a" + char), "a\\" + char + "\u200b")
        plain = "It's (mostly) fine, isn't it? a-b/c; d: e. 50% {x} = y + z ^ \"q\" !"
        self.assertEqual(cv._md("x " + plain), "x " + plain)
        self.assertEqual(cv._md("$x$"), "<span>$</span>x<span>$</span>")
        self.assertEqual(cv._md("GH-12 gh-3 sigh-4"), "GH-\u200b12 gh-\u200b3 sigh-4")
        self.assertEqual(cv._md("a\tb\nc"), "a b c")
        self.assertIn("\\\\\\[x\\]", cv._md("\\[x]"))

    def test_markdown_breaks_bare_urls_and_block_starts(self):
        self.assertEqual(cv._md("see https://e.x and WWW.e.x, not awww.e"), "see https\\://e.x and WWW\\.e.x, not awww.e")
        for text, want in (("- item", "\\- item"), ("+ item", "\\+ item"), ("12. item", "12\\. item"),
                           ("3) item", "3\\) item"), ("= x", "\\= x"), ("    code", "code"),
                           ("> quote", "\\> quote"), ("# head", "\\#\u200b head")):
            with self.subTest(text=text):
                self.assertEqual(cv._md(text), want)

    def test_the_output_fence_is_at_least_three_and_longer_than_any_tilde_run(self):
        m = model()
        m["boundaries"][0]["after"]["output"] = "plain"
        self.assertIn("~~~text\nplain\n~~~\n", cv.render_markdown(cv.validate(m)))
        m["boundaries"][0]["after"]["output"] = "a\n~~~~\nb"
        self.assertIn("~~~~~text\na\n~~~~\nb\n~~~~~\n", cv.render_markdown(cv.validate(m)))

    def test_a_code_span_fence_beats_the_longest_backtick_run_anywhere(self):
        for text in ("a`b``c", "a``b`c", "x`"):
            span = cv._code(text)
            fence = re.match(r"`+", span).group(0)
            self.assertGreater(len(fence), max(len(r) for r in re.findall(r"`+", text)))
            self.assertTrue(span.endswith(" " + fence) if text.endswith("`") else span.endswith(fence))

    def test_html_escapes_ampersands_once(self):
        self.assertEqual(cv._e("&lt;"), "&amp;lt;")
        self.assertEqual(cv._e("'\""), "&#x27;&quot;")

    def test_title_elements_are_escaped(self):
        page = cv.render_html(hostile_model())
        for title in re.findall(r"<title>(.*?)</title>", page, flags=re.S):
            self.assertNotIn("<", title)

    def test_link_paths_encode_every_character_outside_a_path(self):
        url = cv.evidence_url(model(), {"path": "a%2e&;+,!*${}^@ b.rs", "side": "head"})
        self.assertTrue(url.endswith("/a%252e%26%3B%2B%2C%21%2A%24%7B%7D%5E%40%20b.rs"), url)

    def test_the_page_link_pattern(self):
        for good in ("https://example.com", "https://example.com/pr/7/", "https://a.b:8443/x-y_z~"):
            self.assertTrue(cv.HTTPS_LINK.fullmatch(good), good)
        for bad in ("https://example.com/x\n", "https://user@example.com/", "https:///x", "https://-a.com/",
                    "https://a.com:port/", "https://a.com/(x", "https://a.com/x]", "https://a.com/\"",
                    "https://a.com/`", "https://a.com/x?q", "https://a.com/x#f", "https://a.com/x|y",
                    "https://a.com/{x}", "https://a.com/\\x"):
            self.assertFalse(cv.HTTPS_LINK.fullmatch(bad), bad)

    def test_mermaid_ids_are_generated_so_no_model_id_is_syntax(self):
        m = model()
        for side in ("before", "after"):
            seq = m["boundaries"][0][side]["sequence"]
            seq["actors"][0]["id"], seq["actors"][1]["id"] = "loop", "parser"
            for s in seq["steps"]:
                for key in ("from", "to", "over"):
                    if key in s:
                        s[key] = {"cfg": "loop", "load": "parser"}[s[key]]
        text = cv.render_markdown(cv.validate(m))
        block = re.findall(r"```mermaid\n(.*?)```", text, flags=re.S)[0]
        self.assertNotIn("loop", block)
        self.assertNotIn("parser", block)
        self.assertIn("participant p1 as box.toml", block)
        self.assertIn("p1->>p2: read", block)


class MoreCheckTest(RepoTest):
    def test_the_remote_must_be_exactly_the_repository(self):
        for url in ("https://github.com/strands-agents/box-evil.git", "https://notgithub.com/strands-agents/box.git",
                    "https://example.com/github.com/strands-agents/box"):
            with self.subTest(url=url):
                git(self.repo, "remote", "set-url", "upstream", url)
                self.refused("has no remote for strands-agents/box", cv.CheckError)
        for url in ("git@github.com:strands-agents/box.git", "https://GitHub.com/Strands-Agents/Box",
                    "ssh://git@github.com/strands-agents/box"):
            with self.subTest(url=url):
                git(self.repo, "remote", "set-url", "upstream", url)
                cv.check(cv.validate(self.model), self.repo)

    def test_a_missing_base_commit_is_a_check_error(self):
        self.model["pr"]["base"] = "3" * 40
        self.refused("commit 33333333 (pr.base) is not in", cv.CheckError)

    def test_a_commit_must_be_a_commit(self):
        self.model["pr"]["base"] = git(self.repo, "rev-parse", "HEAD:src")
        self.refused("(pr.base) is not in", cv.CheckError)

    def test_removed_counts_are_compared_too(self):
        text = (self.repo / "src/lib.rs").read_bytes().replace(b"fn a()", b"fn b()")
        self.commit({"src/lib.rs": text})
        self.model["files"][0]["added"] = 13
        self.refused("'src/lib.rs' declares +13 -0, the diff has +13 -1")

    def test_symlinks_and_binary_files_cannot_be_cited(self):
        (self.repo / "link").symlink_to("src/lib.rs")
        self.commit({"src/b.bin": b"\x89PNG\0refuse\n"})
        self.model["files"] += [{"path": "link", "added": 1, "removed": 0, "group": "logic"},
                                {"path": "src/b.bin", "added": 0, "removed": 0, "group": "logic"}]
        cv.check(cv.validate(self.model), self.repo)
        for path in ("link", "src/b.bin"):
            with self.subTest(path=path):
                self.cite(path=path)
                self.refused(f"{path} is not a text file at head")

    def test_a_symbol_may_sit_two_lines_below_its_line(self):
        self.cite(line=11, symbol="far")
        cv.check(cv.validate(self.model), self.repo)

    def test_a_symbol_is_a_whole_name_at_both_ends_and_literal(self):
        for symbol in ("efuse", "fn refus", "fn.refuse"):
            with self.subTest(symbol=symbol):
                self.cite(line=2, symbol=symbol)
                self.refused("is not within two lines")
        self.commit({"src/u.rs": b"x_refuse\n"})
        self.model["files"].append({"path": "src/u.rs", "added": 1, "removed": 0, "group": "logic"})
        self.cite(path="src/u.rs", line=1, symbol="refuse")
        self.refused("is not within two lines")


class MoreCliTest(RepoTest):
    def invoke(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cv.main([str(a) for a in argv])
        return code, err.getvalue()

    def test_check_is_required(self):
        model_path = Path(self.dir.name) / "m.json"
        model_path.write_text(json.dumps(self.model))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            cv.main([str(model_path), "--html", str(Path(self.dir.name) / "p.html")])
        self.assertEqual(caught.exception.code, 2)

    def test_an_output_is_required(self):
        model_path = Path(self.dir.name) / "m.json"
        model_path.write_text(json.dumps(self.model))
        self.assertEqual(self.invoke(model_path, "--check", self.repo)[0], 2)

    def test_unreadable_and_malformed_models_exit_cleanly(self):
        out = Path(self.dir.name) / "p.html"
        self.assertEqual(self.invoke(Path(self.dir.name) / "missing.json", "--check", self.repo, "--html", out)[0], 2)
        bad = Path(self.dir.name) / "bad.json"
        bad.write_bytes(b"\xff\xfe")
        self.assertEqual(self.invoke(bad, "--check", self.repo, "--html", out)[0], 2)
        bad.write_text("{not json")
        code, err = self.invoke(bad, "--check", self.repo, "--html", out)
        self.assertEqual(code, 1)
        self.assertIn("change-view:", err)
        bad.write_text("[" * 100000 + "]" * 100000)
        self.assertEqual(self.invoke(bad, "--check", self.repo, "--html", out)[0], 1)
        self.assertFalse(out.exists())

    def test_an_unwritable_output_exits_cleanly(self):
        model_path = Path(self.dir.name) / "m.json"
        model_path.write_text(json.dumps(self.model))
        code, err = self.invoke(model_path, "--check", self.repo, "--html", Path(self.dir.name) / "no/dir/p.html")
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)


class RoundThreeTest(RepoTest):
    def test_check_works_from_a_subdirectory_of_the_checkout(self):
        cv.check(cv.validate(self.model), self.repo / "src")

    def test_a_git_failure_in_the_ancestor_check_is_a_check_error(self):
        tree = git(self.repo, "rev-parse", "HEAD:src")
        with self.assertRaisesRegex(cv.CheckError, "git merge-base failed"):
            pr = {"repo": "strands-agents/box", "base": tree, "head": self.model["pr"]["head"], "number": 7}
            original = cv._git

            def fake(repo_dir, *args):
                if args[:1] == ("cat-file",):
                    return subprocess.CompletedProcess(args, 0, b"", b"")
                return original(repo_dir, *args)
            cv._git = fake
            try:
                cv.check_repository({"pr": pr}, self.repo)
            finally:
                cv._git = original

    def test_lone_surrogates_and_boolean_versions_are_refused(self):
        refused(self, lambda m: m.update(summary="a\ud800b"), "summary: contains a control")
        refused(self, lambda m: m.update(version=True), "model.version")

    def test_a_number_json_cannot_parse_exits_1(self):
        bad = Path(self.dir.name) / "big.json"
        bad.write_text('{"version": ' + "9" * 5000 + "}")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cv.main([str(bad), "--check", str(self.repo), "--html", str(Path(self.dir.name) / "p.html")])
        self.assertEqual(code, 1)


def three_files(m):
    m["files"].append({"path": "tests/a.rs", "added": 2, "removed": 1, "group": "tests"})
    return m


class SmallChangeTest(unittest.TestCase):
    """A small change gets a small view: nothing on the page that the change does not use."""

    def test_a_warning_is_its_own_outcome(self):
        m = model()
        m["boundaries"][0]["after"]["outcome"] = "warning"
        page = cv.render_html(cv.validate(m))
        self.assertIn('<span class="outcome o-warning">warning</span>', page)
        self.assertIn(".o-warning", page)
        self.assertIn("**Loading box.toml** (fails silently \u2192 warning): ", cv.render_markdown(cv.validate(m)))

    def test_the_legend_shows_only_with_a_diagram(self):
        m = model()
        self.assertIn('class="legend"', cv.render_html(cv.validate(m)))
        for side in ("before", "after"):
            del m["boundaries"][0][side]["sequence"]
        self.assertNotIn('class="legend"', cv.render_html(cv.validate(m)))

    def test_one_or_two_files_are_a_sentence_not_a_chart(self):
        m = cv.validate(model())
        page, text = cv.render_html(m), cv.render_markdown(m)
        self.assertNotIn("Lines changed per file", page)
        self.assertNotIn("<h2>Files</h2>", page)
        self.assertIn('<p class="files">Files: <code>src/lib.rs</code> +12 \u22120, <code>docs/a.md</code> +1 \u22120</p>', page)
        self.assertIn("\u00b7 2 files, +13 \u22120\n", text)
        self.assertNotIn("src/lib.rs`", text)

    def test_three_files_get_the_chart_and_the_table(self):
        m = cv.validate(three_files(model()))
        page, text = cv.render_html(m), cv.render_markdown(m)
        self.assertIn("Lines changed per file", page)
        self.assertIn("tests: 1 file (+2 \u22121)", page)
        self.assertIn("\u00b7 3 files, +15 \u22121\n", text)
        self.assertNotIn("| File |", text)

    def test_counts_are_singular_for_one(self):
        m = model()
        m["files"] = m["files"][:1]
        page, text = cv.render_html(cv.validate(m)), cv.render_markdown(cv.validate(m))
        self.assertIn("<span>1 file, +12 \u22120</span>", page)
        self.assertNotIn("1 files", page + text)
        self.assertEqual(cv.count(2, "file"), "2 files")

    def test_count_labels_never_reach_the_paths(self):
        chart = cv.render_file_chart([{"path": "a.rs", "added": 1, "removed": 9, "group": "logic"},
                                      {"path": "b.rs", "added": 9, "removed": 1, "group": "logic"},
                                      {"path": "c.rs", "added": 1, "removed": 1, "group": "logic"}])
        label_end = 470 - 12
        for x in re.findall(r'<text x="(\d+)" y="\d+" text-anchor="end" font-size="12" fill="var\(--bad\)">', chart):
            self.assertGreater(int(x) - 30, label_end, "the removed count sits clear of the path")
        for x in re.findall(r'<text x="(\d+)" y="\d+" font-size="12" fill="var\(--ok\)">', chart):
            self.assertLessEqual(int(x) + 30, 470 + 600 + 40)


class GateTest(RepoTest):
    """Only a change big enough to earn a view gets one posted; tests, docs and locks do not count."""

    def gate(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cv.main([str(a) for a in argv])
        return code, out.getvalue(), err.getvalue()

    def test_tests_docs_and_lock_files_do_not_count(self):
        uncounted = ["tests/a.rs", "crates/x/tests/b.rs", "src/run_tests.rs", "src/a_test.rs",
                     "scripts/test_x.py", "web/a.test.ts", "web/a.spec.js", "docs/x.html", "README.md",
                     "Cargo.lock", "web/package-lock.json", "test-corpus/x/y.py", "a/fixtures/b.json",
                     "snap/a.snap", "requirements.txt", "crates/cli/app/src/tests.rs", "src/test.rs",
                     "test-integ/tests/a.rs", "test-common/src/lib.rs"]
        for path in uncounted:
            with self.subTest(path=path):
                self.assertEqual(cv.view_size({path: (500, 0)}), (0, 0))
        counted = ["src/lib.rs", "src/testing.rs", "scripts/latest_x.py", "crates/test-x/src/lib.rs", "src/contests.rs", ".github/workflows/ci.yml", "scripts/change_view.py",
                   "src/latest/a.rs", "Cargo.toml"]
        for path in counted:
            with self.subTest(path=path):
                self.assertEqual(cv.view_size({path: (3, 2)}), (1, 5))

    def test_either_size_earns_a_view(self):
        files = {f"src/{i}.rs": (1, 0) for i in range(cv.GATE_FILES)}
        self.assertTrue(cv.worth_a_view(files))
        self.assertFalse(cv.worth_a_view(dict(list(files.items())[1:])))
        self.assertTrue(cv.worth_a_view({"src/a.rs": (cv.GATE_LINES - 1, 1)}))
        self.assertFalse(cv.worth_a_view({"src/a.rs": (cv.GATE_LINES - 2, 1), "tests/a.rs": (900, 0)}))

    def test_the_gate_reads_the_diff_from_git(self):
        pr = self.model["pr"]
        code, out, err = self.gate("--gate", pr["base"], pr["head"], "--check", self.repo)
        self.assertEqual((code, out), (0, "skip\n"))
        self.assertIn("1 counted file, 12 changed lines", err)
        self.commit({"src/big.rs": b"x\n" * cv.GATE_LINES})
        code, out, _ = self.gate("--gate", pr["base"], self.model["pr"]["head"], "--check", self.repo)
        self.assertEqual((code, out), (0, "post\n"))

    def test_the_gate_takes_shas_only_and_no_model_or_output(self):
        pr = self.model["pr"]
        code, out, err = self.gate("--gate", "HEAD~1", pr["head"], "--check", self.repo)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--gate BASE: expected a full 40-character commit sha", err)
        code, _, err = self.gate("--gate", "3" * 40, pr["head"], "--check", self.repo)
        self.assertEqual(code, 3)
        self.assertIn("is not in", err)
        model_path = Path(self.dir.name) / "m.json"
        model_path.write_text(json.dumps(self.model))
        for extra in ([model_path], ["--markdown", Path(self.dir.name) / "c.md"],
                      ["--html", Path(self.dir.name) / "c.md"], ["--html-link", "https://example.com/p"]):
            with self.subTest(extra=extra):
                code, out, err = self.gate(*extra, "--gate", pr["base"], pr["head"], "--check", self.repo)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("--gate takes no model and writes nothing", err)
        self.assertFalse((Path(self.dir.name) / "c.md").exists())
        code, _, err = self.gate("--check", self.repo, "--markdown", Path(self.dir.name) / "c.md")
        self.assertEqual(code, 2)
        self.assertIn("give a model, or --gate BASE HEAD", err)


def many_boundaries(n):
    m = model()
    first = m["boundaries"][0]
    m["boundaries"] = []
    for i in range(n):
        b = copy.deepcopy(first)
        b["title"] = f"Boundary {i}"
        b["before"]["summary"] = "x" * 400
        b["after"]["summary"] = "y" * 400
        m["boundaries"].append(b)
    return cv.validate(m)


class CommentTest(unittest.TestCase):
    """The comment leads with what the reviewer acts on and keeps the rest folded and short."""

    def test_the_summary_and_checklist_are_in_view_and_the_boundaries_folded(self):
        text = cv.render_markdown(cv.validate(model()), "https://example.com/p")
        head, folded = text.split("<details><summary>Before \u2192 after at each boundary</summary>")
        self.assertIn("**Change view** \u00b7 1 boundary \u00b7 2 files, +13 \u22120", head)
        self.assertIn("Load now refuses a thing.", head)
        self.assertIn("**Check before you approve**\n\n1. Configs that loaded now fail.", head)
        self.assertIn("**Loading box.toml** (fails silently \u2192 refused): It loads. \u2192 It refuses.", folded)
        self.assertNotIn("What the user sees", text)
        self.assertNotIn("Unchanged", text)
        self.assertNotIn("| File |", text)

    def test_outcomes_show_only_when_a_side_does_not_simply_work(self):
        m = model()
        b = m["boundaries"][0]
        b["before"]["outcome"] = b["after"]["outcome"] = "ok"
        self.assertIn("**Loading box.toml**: It loads.", cv.render_markdown(cv.validate(m)))
        del b["before"]["outcome"]
        self.assertIn("**Loading box.toml**: It loads.", cv.render_markdown(cv.validate(m)))
        b["after"]["outcome"] = "error"
        self.assertIn("**Loading box.toml** (after: error): ", cv.render_markdown(cv.validate(m)))

    def test_a_citation_is_named_by_its_symbol_or_its_file(self):
        self.assertEqual(cv.short_label({"path": "a/b/c.rs", "side": "head", "line": 4, "symbol": "go"}), "go")
        self.assertEqual(cv.short_label({"path": "a/b/c.rs", "side": "head", "line": 4}), "c.rs:4")
        self.assertEqual(cv.short_label({"path": "c.rs", "side": "head"}), "c.rs")
        text = cv.render_markdown(cv.validate(model()))
        self.assertIn(f"[`refuse`](https://github.com/strands-agents/box/blob/{HEAD}/src/lib.rs#L2)", text)
        self.assertNotIn("src/lib.rs:2", text)

    def test_the_comment_links_one_citation_per_claim_and_the_page_all(self):
        m = model()
        m["boundaries"][0]["evidence"].append({"path": "src/lib.rs", "side": "base", "line": 1, "symbol": "second"})
        m["checklist"][0]["evidence"].append({"path": "docs/a.md", "side": "head", "symbol": "third"})
        m = cv.validate(m)
        text, page = cv.render_markdown(m), cv.render_html(m)
        self.assertEqual(len(re.findall(r"(?<!\\)\]\(https://github", text)), 2)
        self.assertNotIn("second", text)
        self.assertNotIn("third", text)
        self.assertIn("second (src/lib.rs:1)", page)
        self.assertIn("third (docs/a.md)", page)

    def test_a_small_model_fits_whole(self):
        text = cv.render_markdown(cv.validate(model()), "https://example.com/p")
        self.assertLessEqual(cv.visible_length(text), cv.COMMENT_BUDGET)
        self.assertIn("```mermaid", text)
        self.assertIn("~~~text", text)
        self.assertNotIn("full page._", text)

    def test_over_budget_diagrams_go_first_then_outputs_then_boundaries(self):
        m, link = many_boundaries(3), "https://example.com/p"
        sizes = [cv.visible_length(cv._compose(m, link, d, o, n))
                 for d, o, n in ((True, True, 3), (False, True, 3), (False, False, 3), (False, False, 2))]
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        with mock.patch.object(cv, "COMMENT_BUDGET", sizes[1]):
            text = cv.render_markdown(m, link)
        self.assertNotIn("```mermaid", text)
        self.assertIn("~~~text", text)
        self.assertIn("_The diagrams are on the full page._", text)
        with mock.patch.object(cv, "COMMENT_BUDGET", sizes[2]):
            text = cv.render_markdown(m, link)
        self.assertNotIn("~~~text", text)
        self.assertIn("**Boundary 2**", text)
        self.assertIn("_The diagrams and the output blocks are on the full page._", text)
        with mock.patch.object(cv, "COMMENT_BUDGET", sizes[3]):
            text = cv.render_markdown(m, link)
            self.assertIn("are left out to keep this short._", cv.render_markdown(m))
        self.assertIn("**Boundary 1**", text)
        self.assertNotIn("**Boundary 2**", text)
        self.assertIn("_1 more boundary and the diagrams and the output blocks are on the full page._", text)
        self.assertIn("1. Configs that loaded now fail.", text, "the checklist always stays")

    def test_the_largest_model_fits_the_budget(self):
        text = cv.render_markdown(many_boundaries(10), "https://example.com/p")
        self.assertLessEqual(cv.visible_length(text), cv.COMMENT_BUDGET)
        self.assertIn("**Boundary 0**", text)
        self.assertIn("more boundaries and the diagrams and the output blocks are on the full page._", text)

    def test_link_targets_do_not_count_toward_the_budget(self):
        self.assertEqual(cv.visible_length("[`a`](https://github.com/x/y/blob/z/p#L1) b"), len("[`a`] b"))
        hidden = cv._md("](https://" + "a" * 500 + ")")
        self.assertEqual(cv.visible_length(hidden), len(hidden), "model text cannot hide from the budget")


if __name__ == "__main__":
    unittest.main()
