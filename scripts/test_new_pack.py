"""Check scripts/new-pack.py on a copy of the files it writes, and the tree for its marker."""

from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/new-pack.py"
LIB = "crates/cli/pack-tests/src/lib.rs"
NPM = "crates/cli/pack-tests/src/npm.rs"
LIST = "docs/cli/README.md"
MARKER = "TODO(new-pack)"
# The unknown-tool list in npm.rs, and the name of each pack line in docs/cli/README.md.
KNOWN = re.compile(r'known == "([^"]*)"')
LISTED = re.compile(r"- \[?`@box/([^`]+)`")

# Each refusal: the arguments, and the words of its error.
REFUSALS = [
    (["Rg", "--kind", "tool"], "'Rg' is not 1 to 32 lowercase letters, digits, and dashes"),
    (["a" * 33, "--kind", "tool"], "is not 1 to 32 lowercase letters"),
    (["../etc", "--kind", "tool"], "'../etc' is not 1 to 32 lowercase letters"),
    (["1pass", "--kind", "tool"], "'1pass' starts with a digit"),
    (["gen", "--kind", "tool"], "'gen' is a Rust keyword"),
    (["main", "--kind", "tool"], "'main' gives `mod main;`"),
    (["fake--tool", "--kind", "tool"], "'fake--tool' has two dashes in a row or a dash at its end"),
    (["fake-", "--kind", "tool"], "'fake-' has two dashes in a row or a dash at its end"),
    (["base", "--kind", "tool"], "resources/packs/base exists"),
    (["support", "--kind", "tool"], "crates/cli/pack-tests/src/support.rs exists"),
    (["lib", "--kind", "tool"], "crates/cli/pack-tests/src/lib.rs exists"),
    (["fake-tool", "--kind", "tool", "--summary", "two\nlines"], "--summary holds a line break"),
    (["fake-tool", "--kind", "tool", "--summary", "one line\n"], "--summary holds a line break"),
    (["fake-provider", "--kind", "support", "--group", "Model\nproviders"],
     "--group holds a line break"),
    (["fake-provider", "--kind", "support"], "a support pack needs --group"),
    (["fake-provider", "--kind", "support", "--group", ""], "a support pack needs --group"),
    (["fake-tool", "--kind", "tool", "--group", "Agents"], "a tool pack is listed under Tools"),
    (["fake-agent", "--kind", "agent", "--no-readme"], "an agent pack needs a README"),
    (["fake-agent", "--kind", "agent"], "an agent or support pack needs --summary"),
    (["fake-provider", "--kind", "support", "--group", "Model providers", "--summary", ""],
     "an agent or support pack needs --summary"),
]

# Each tree the script cannot edit: the file, the text replaced in it (None deletes the file), and
# the words of the error.
BROKEN_TREES = [
    (LIB, None, "crates/cli/pack-tests/src/lib.rs is missing"),
    (LIB, ("mod support;\n\n", "mod support;\n"), "lib.rs has no `mod support;` followed by"),
    (LIST, None, "docs/cli/README.md is missing"),
    (LIST, ("\n## Packs\n", "\n## Pack list\n"), "docs/cli/README.md has no `## Packs` section"),
    (NPM, None, "crates/cli/pack-tests/src/npm.rs is missing"),
    (NPM, ('known == "', 'known.eq("'), "npm.rs has no `known == \"...\"` list of tool packs"),
]


class NewPackTests(unittest.TestCase):
    def setUp(self):
        self.copy_tree()

    def copy_tree(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for folder in ["resources/packs", "crates/cli/pack-tests/src"]:
            shutil.copytree(ROOT / folder, self.root / folder)
        (self.root / LIST).parent.mkdir(parents=True)
        shutil.copy(ROOT / LIST, self.root / LIST)

    def run_script(self, *arguments):
        return subprocess.run(
            [sys.executable, SCRIPT, *arguments, "--root", self.root],
            capture_output=True,
            text=True,
        )

    def scaffold(self, *arguments):
        result = self.run_script(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def tree(self):
        # A folder counts too, so a refusal that leaves an empty folder fails.
        return {
            str(path.relative_to(self.root)): path.read_bytes() if path.is_file() else "folder"
            for path in self.root.rglob("*")
        }

    def changed(self, before):
        after = self.tree()
        return sorted(path for path in before.keys() | after.keys()
                      if before.get(path) != after.get(path))

    def read(self, path):
        return (self.root / path).read_text()

    def assert_refused(self, arguments, error):
        before = self.tree()
        result = self.run_script(*arguments)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(error, result.stderr)
        self.assertEqual(self.changed(before), [])

    def test_each_refusal_writes_nothing(self):
        for arguments, error in REFUSALS:
            with self.subTest(arguments=arguments):
                self.copy_tree()
                self.assert_refused(arguments, error)

    def test_each_tree_it_cannot_edit_is_refused_with_nothing_written(self):
        for path, replaced, error in BROKEN_TREES:
            with self.subTest(path=path, replaced=replaced):
                self.copy_tree()
                file = self.root / path
                if replaced:
                    self.assertIn(replaced[0], file.read_text())
                    file.write_text(file.read_text().replace(*replaced))
                else:
                    file.unlink()
                self.assert_refused(["fake-tool", "--kind", "tool"], error)

    def test_a_tool_pack_gets_its_files_and_a_sorted_line_in_each_list(self):
        lib, npm, page = self.read(LIB), self.read(NPM), self.read(LIST)
        before = self.tree()
        result = self.scaffold("fake-tool", "--kind", "tool", "--summary", "a tool for this test")
        self.assertTrue(result.stdout.startswith("Wrote @box/fake-tool. Before it ships:\n"),
                        result.stdout)
        self.assertIn("crates/cli/pack-tests/src/fake_tool.rs", result.stdout)
        self.assertEqual(
            self.changed(before),
            sorted([LIB, NPM, LIST, "crates/cli/pack-tests/src/fake_tool.rs",
                    "resources/packs/fake-tool", "resources/packs/fake-tool/README.md",
                    "resources/packs/fake-tool/pack.toml"]),
        )

        written = self.read(LIB)
        self.assertEqual(written.replace("mod fake_tool;\n", "", 1), lib)
        modules = written.split("mod support;\n\n", 1)[1].splitlines()
        self.assertIn("mod fake_tool;", modules)
        self.assertEqual(modules, sorted(modules, key=lambda line: line.rstrip(";")))

        known = KNOWN.search(self.read(NPM)).group(1)
        old = KNOWN.search(npm).group(1)
        self.assertEqual(known.split(", "), sorted(old.split(", ") + ["fake-tool"]))
        self.assertEqual(self.read(NPM).replace(known, old, 1), npm)

        line = ("- [`@box/fake-tool`](../../resources/packs/fake-tool/README.md): "
                "a tool for this test\n")
        self.assertEqual(self.read(LIST).replace(line, "", 1), page)
        tools = self.read(LIST).split("\n**Tools**\n\n", 1)[1].split("\n\n", 1)[0].splitlines()
        names = [LISTED.match(entry).group(1) for entry in tools]
        self.assertIn("fake-tool", names)
        self.assertEqual(names, sorted(names))

        pack = tomllib.loads(self.read("resources/packs/fake-tool/pack.toml"))
        self.assertEqual(pack["pack"], {"name": "@box/fake-tool", "version": 1, "kind": "tool"})
        self.assertEqual(pack["inputs"]["fake-tool"]["path"]["program"], "fake-tool")
        self.assertEqual(pack["run"]["command"], ["${{ inputs.fake-tool.path }}"])
        readme = self.read("resources/packs/fake-tool/README.md")
        for heading in ["# fake-tool in a box (`@box/fake-tool`)\n", "\n## Limitations\n",
                        "\n## Troubleshooting\n"]:
            self.assertIn(heading, readme)
        test = self.read("crates/cli/pack-tests/src/fake_tool.rs")
        self.assertIn("#[test]\nfn fake_tool_grants_what_it_needs() {\n", test)
        for path in ["resources/packs/fake-tool/pack.toml", "resources/packs/fake-tool/README.md",
                     "crates/cli/pack-tests/src/fake_tool.rs"]:
            self.assertIn(MARKER, self.read(path), path)

    def test_an_agent_or_support_pack_toml_parses_as_its_kind(self):
        for name, arguments in [
            ("fake-agent", ["--kind", "agent", "--summary", "an agent for this test"]),
            ("fake-provider", ["--kind", "support", "--group", "Model providers", "--summary",
                               "a provider for this test"]),
        ]:
            with self.subTest(name=name):
                self.scaffold(name, *arguments)
                pack = tomllib.loads(self.read(f"resources/packs/{name}/pack.toml"))
                self.assertEqual(pack["pack"]["name"], f"@box/{name}")
                self.assertEqual(pack["pack"]["kind"], arguments[1])
        agent = tomllib.loads(self.read("resources/packs/fake-agent/pack.toml"))
        self.assertEqual(agent["pack"]["extend"], ["@box/base"])
        self.assertEqual(agent["run"]["command"],
                         ["${{ inputs.fake-agent.path }}", {"slot": "agent-args"}])
        self.assertIn("\n## How fake-agent asks before it acts\n",
                      self.read("resources/packs/fake-agent/README.md"))

    def test_a_packs_section_at_the_end_of_the_page_takes_the_line(self):
        page = self.read(LIST)
        after = page.find("\n## ", page.index("\n## Packs\n") + 1)
        page = page if after < 0 else page[:after]
        (self.root / LIST).write_text(page)
        self.scaffold("fake-tool", "--kind", "tool")
        line = "- [`@box/fake-tool`](../../resources/packs/fake-tool/README.md)\n"
        self.assertIn(line, self.read(LIST))
        self.assertEqual(self.read(LIST).replace(line, "", 1), page)

    def test_each_command_in_contributing_scaffolds_its_kind(self):
        page = (ROOT / "CONTRIBUTING.md").read_text()
        lines = re.findall(r"^scripts/new-pack\.py (.+)$", page, re.M)
        commands = [shlex.split(line) for line in lines]
        for arguments in commands:
            with self.subTest(arguments=arguments):
                self.scaffold(*arguments)
        kinds = sorted(arguments[arguments.index("--kind") + 1] for arguments in commands)
        self.assertEqual(kinds, ["agent", "support", "tool"])

    def test_a_module_line_sorts_by_name_as_rustfmt_does(self):
        for name in ["go2", "node3", "node22"]:
            self.scaffold(name, "--kind", "tool")
        lines = self.read(LIB).splitlines()
        # rustfmt 1.9 (edition 2024) orders these lines so: by name, one character at a time.
        for run in [["mod go;", "mod go2;"], ["mod node;", "mod node22;", "mod node3;"]]:
            start = lines.index(run[0])
            self.assertEqual(lines[start:start + len(run)], run)

    def test_the_rust_lines_fit_rustfmts_width_for_the_longest_name(self):
        name = "a-thirty-two-character-pack-name"
        self.assertEqual(len(name), 32)
        self.scaffold(name, "--kind", "tool")
        test = self.read("crates/cli/pack-tests/src/a_thirty_two_character_pack_name.rs")
        self.assertIn("mod a_thirty_two_character_pack_name;\n", self.read(LIB))
        self.assertLessEqual(max(len(line) for line in test.splitlines()), 100, test)


class ShippedTreeTests(unittest.TestCase):
    def test_no_shipped_pack_or_pack_test_keeps_a_scaffold_marker(self):
        left = [
            str(path.relative_to(ROOT))
            for folder in ["resources/packs", "crates/cli/pack-tests/src"]
            for path in sorted((ROOT / folder).rglob("*"))
            if path.is_file() and MARKER.encode() in path.read_bytes()
        ]
        self.assertEqual(left, [], f"replace each {MARKER} before the pack ships")


if __name__ == "__main__":
    unittest.main()
