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
# The decision that a toolchain's first pack is a corpus pack, which the script cites.
CORPUS_DECISION = "docs/design/cli/decisions.md#the-scripted-layer-gates-pack-coverage"
# A corpus pack that each copy of the tree holds, as the real test-corpus/packs/ holds several.
CORPUS_PACK = "test-corpus/packs/fake-corpus-tool"
# The unknown-tool list in npm.rs, and the name of each pack line in docs/cli/README.md.
KNOWN = re.compile(r'known == "([^"]*)"')
LISTED = re.compile(r"- \[?`@box/([^`]+)`")
# A scaffold of each kind: the name, and the arguments that kind needs.
KINDS = [
    ("fake-tool", ["--kind", "tool"]),
    ("fake-agent", ["--kind", "agent", "--summary", "an agent for this test"]),
    ("fake-provider", ["--kind", "support", "--group", "Model providers", "--summary",
                       "a provider for this test"]),
]
# Each step the script prints, in order, as what it names; a tool pack gets the bench step too.
STEPS = [
    [f"Replace each {MARKER} in resources/packs/{{name}}/ and "
     "crates/cli/pack-tests/src/{module}.rs", "rg.rs and stash.rs"],
    ["document it in docs/cli/packs-reference.md"],
    ["cargo test --all-features -p strands-box-cli-pack-tests",
     "cargo test --all-features -p strands-box-cli -p strands-box-cli-profile --lib every_shipped",
     "python3 scripts/test_new_pack.py"],
]
# The bench step links to the corpus page, which owns what the bench needs for a new tool.
BENCH_STEP = [
    "test-corpus/README.md#add-a-test says for a tool the cells need",
    "but write no pack in test-corpus/packs/: name @box/{name} in `packs`",
    "dispatch the bench on your branch with that cell's id "
    "(test-corpus/README.md#run-the-cells-on-the-bench)",
]
# What a step names: a path, which holds a slash as @box/NAME does not, and its anchor; a Rust file
# beside the test module; and a package.
STEP_PATH = re.compile(r"(?<![\w/.@-])((?:[\w.-]+/)+[\w.-]*[\w/-])(?:#([\w-]+))?")
STEP_FILE = re.compile(r"(?<![\w/.-])(\w+\.rs)\b")
STEP_PACKAGE = re.compile(r"-p (\S+)")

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
    (["support", "--kind", "tool"], "crates/cli/pack-tests/src/support.rs exists"),
    (["lib", "--kind", "tool"], "crates/cli/pack-tests/src/lib.rs exists"),
    (["fake-tool", "--kind", "tool", "--summary", "two\nlines"], "--summary holds a line break"),
    (["fake-tool", "--kind", "tool", "--summary", "one line\n"], "--summary holds a line break"),
    (["fake-provider", "--kind", "support", "--group", "Model\nproviders"],
     "--group holds a line break"),
    (["fake-provider", "--kind", "support"], "a support pack needs --group"),
    (["fake-provider", "--kind", "support", "--group", ""], "a support pack needs --group"),
    (["fake-tool", "--kind", "tool", "--group", "Agents"], "a tool pack is listed under Tools"),
    (["fake-provider", "--kind", "support", "--group", "Tools", "--summary", "a provider"],
     "a support pack is not listed under Tools, which lists only tool packs"),
    (["fake-provider", "--kind", "support", "--group", "Agents", "--summary", "a provider"],
     "a support pack is not listed under Agents, which lists only agent packs"),
    (["fake-provider", "--kind", "support", "--group", "MCP Servers", "--summary", "a provider"],
     "docs/cli/README.md has no **MCP Servers** group in `## Packs`"),
    (["fake-provider", "--kind", "support", "--group", "MCP Servers", "--new-group", "--summary",
      "a provider"], "docs/cli/README.md has a **MCP servers** group already"),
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
    (LIST, ("\n**Tools**\n", "\n**Tool packs**\n"), "docs/cli/README.md has no **Tools** group"),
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
        (self.root / CORPUS_PACK).mkdir(parents=True)
        (self.root / CORPUS_PACK / "pack.toml").write_text(
            '[pack]\nname = "fake-corpus-tool"\nkind = "tool"\n')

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
        return result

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
        # A corpus profile is read only for a corpus pack, so one that is not TOML stops no other.
        broken = self.root / "test-corpus/profiles/broken/profile.toml"
        broken.parent.mkdir(parents=True)
        broken.write_text("packs = [\n")
        before = self.tree()
        self.scaffold("fake-tool", "--kind", "tool", "--summary", "a tool for this test")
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

    def test_a_new_group_goes_at_the_end_of_the_packs_section(self):
        page = self.read(LIST)
        self.scaffold("fake-provider", "--kind", "support", "--group", "Fake providers",
                      "--new-group", "--summary", "a provider for this test")
        group = ("\n**Fake providers**\n\n- [`@box/fake-provider`]"
                 "(../../resources/packs/fake-provider/README.md): a provider for this test\n")
        written = self.read(LIST)
        self.assertEqual(written.replace(group, "", 1), page)
        after = written.find("\n## ", written.index("\n## Packs\n") + 1)
        self.assertEqual(written.index(group) + len(group), after)

    def test_a_corpus_pack_is_refused_with_its_move_and_each_profile_that_lists_it(self):
        profiles = {
            "a": 'packs = ["@box/git", "fake-corpus-tool"]\n',
            "b": 'packs = ["fake-corpus-tool"]\n',
            # The name outside `packs` only.
            "c": '# fake-corpus-tool\npacks = ["@box/git"]\n\n[tool.fake-corpus-tool.env]\n'
                 'A = "fake-corpus-tool"\n',
            # No `packs`, as the probe profile has.
            "d": '[project]\naccess = "write"\n',
        }
        for folder, text in profiles.items():
            path = self.root / "test-corpus/profiles" / folder / "profile.toml"
            path.parent.mkdir(parents=True)
            path.write_text(text)
        refusal = self.assert_refused(["fake-corpus-tool", "--kind", "tool"], CORPUS_DECISION)
        rename = ('  in test-corpus/profiles/{}/profile.toml, change "fake-corpus-tool" in `packs` '
                  'to "@box/fake-corpus-tool"')
        self.assertEqual(refusal.stderr.split(" Move it:\n", 1)[1].splitlines(), [
            "  git mv test-corpus/packs/fake-corpus-tool resources/packs/fake-corpus-tool",
            '  in resources/packs/fake-corpus-tool/pack.toml, set its name to '
            '"@box/fake-corpus-tool"',
            rename.format("a"),
            rename.format("b"),
            "  then run this command again",
        ])

    def test_a_corpus_pack_moved_as_its_refusal_says_gets_the_rest_of_its_files(self):
        # The second run writes a README only when the moved pack has none.
        for readme in [None, "# The corpus pack's own README\n"]:
            with self.subTest(readme=readme):
                self.copy_tree()
                profile = self.root / "test-corpus/profiles/corpus/profile.toml"
                profile.parent.mkdir(parents=True)
                profile.write_text('packs = ["@box/git", "fake-corpus-tool"]\n')
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    "then run this command again")
                # Each step that the refusal gives, done by hand.
                folder = self.root / "resources/packs/fake-corpus-tool"
                (self.root / CORPUS_PACK).rename(folder)
                pack = folder / "pack.toml"
                pack.write_text(pack.read_text().replace('"fake-corpus-tool"',
                                                         '"@box/fake-corpus-tool"'))
                profile.write_text('packs = ["@box/git", "@box/fake-corpus-tool"]\n')
                if readme:
                    (folder / "README.md").write_text(readme)
                # Refused on the second run, with nothing written: another kind, and a corpus
                # profile that still names the pack before its move.
                self.assert_refused(["fake-corpus-tool", "--kind", "agent", "--summary", "a pack"],
                                    'resources/packs/fake-corpus-tool/pack.toml has kind "tool", '
                                    'not "agent"')
                profile.write_text('packs = ["@box/git", "fake-corpus-tool"]\n')
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    "the corpus still names the pack before its move:\n"
                                    f"  in {profile.relative_to(self.root)}, change")
                profile.write_text('packs = ["@box/git", "@box/fake-corpus-tool"]\n')
                # A pack.toml with no kind, and a corpus pack copied rather than moved.
                moved_toml = pack.read_text()
                pack.write_text(moved_toml.replace('kind = "tool"\n', ""))
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    'resources/packs/fake-corpus-tool/pack.toml has no kind, '
                                    'not "tool"')
                pack.write_text(moved_toml)
                shutil.copytree(folder, self.root / CORPUS_PACK)
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    "resources/packs/fake-corpus-tool is the moved pack, so remove "
                                    "fake-corpus-tool from test-corpus/packs/")
                shutil.rmtree(self.root / CORPUS_PACK)
                # The one overwrite guard left on this path: an existing test module.
                module = self.root / "crates/cli/pack-tests/src/fake_corpus_tool.rs"
                module.write_text("// a pack test someone already wrote\n")
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    "crates/cli/pack-tests/src/fake_corpus_tool.rs exists")
                module.unlink()
                before = self.tree()
                printed = self.scaffold("fake-corpus-tool", "--kind", "tool").stdout
                written = [LIB, NPM, LIST, "crates/cli/pack-tests/src/fake_corpus_tool.rs"]
                if not readme:
                    written.append("resources/packs/fake-corpus-tool/README.md")
                self.assertEqual(self.changed(before), sorted(written))
                self.assertIn("mod fake_corpus_tool;\n", self.read(LIB))
                self.assertIn("fake-corpus-tool", KNOWN.search(self.read(NPM)).group(1).split(", "))
                self.assertIn("- [`@box/fake-corpus-tool`](../../resources/packs/fake-corpus-tool/"
                              "README.md)\n", self.read(LIST))
                self.assertIn("4. For the corpus bench to test @box/fake-corpus-tool", printed)
                # Its line in the list makes it a shipped pack, which a third run refuses.
                self.assert_refused(["fake-corpus-tool", "--kind", "tool"],
                                    "resources/packs/fake-corpus-tool exists")

    def test_a_pack_folder_that_is_not_a_moved_corpus_pack_is_refused(self):
        # Each shipped pack names itself @box/NAME, as a moved one does, and has its list line.
        kind_arguments = {"tool": [], "agent": ["--summary", "a pack"],
                          "support": ["--group", "Model providers", "--summary", "a pack"]}
        before = self.tree()
        for folder in sorted((self.root / "resources/packs").iterdir()):
            kind = tomllib.loads((folder / "pack.toml").read_text())["pack"]["kind"]
            with self.subTest(pack=folder.name):
                result = self.run_script(folder.name, "--kind", kind, *kind_arguments[kind])
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"resources/packs/{folder.name} exists", result.stderr)
        self.assertEqual(self.changed(before), [])
        # A folder with no pack.toml, one that is not TOML, one whose `pack` is no table, and
        # ones that name another pack.
        folder = self.root / "resources/packs/fake-tool"
        folder.mkdir()
        for text in [None, "[pack\n", 'pack = "@box/fake-tool"\n', '[pack]\nname = "fake-tool"\n',
                     '[pack]\nname = "@box/fake-other"\n']:
            with self.subTest(text=text):
                if text is not None:
                    (folder / "pack.toml").write_text(text)
                self.assert_refused(["fake-tool", "--kind", "tool"],
                                    "resources/packs/fake-tool exists")

    def test_each_kind_prints_each_of_its_steps_in_order(self):
        for name, arguments in KINDS:
            with self.subTest(name=name):
                printed = self.scaffold(name, *arguments).stdout
                head, *steps = re.split(r"^\d+\. ", printed, flags=re.M)
                self.assertEqual(head, f"Wrote @box/{name}. Before it ships:\n")
                numbers = re.findall(r"^(\d+)\. ", printed, re.M)
                self.assertEqual(numbers, [str(number) for number in range(1, len(steps) + 1)])
                expected = STEPS + ([BENCH_STEP] if arguments[1] == "tool" else [])
                self.assertEqual(len(steps), len(expected), printed)
                for number, (step, names) in enumerate(zip(steps, expected), 1):
                    for words in names:
                        words = words.format(name=name, module=name.replace("-", "_"))
                        self.assertIn(words, " ".join(step.split()), f"step {number}")

    def test_each_file_anchor_and_package_the_steps_name_exists(self):
        packages = {tomllib.loads(path.read_text()).get("package", {}).get("name")
                    for path in ROOT.glob("crates/**/Cargo.toml")}
        for name, arguments in KINDS:
            with self.subTest(name=name):
                printed = self.scaffold(name, *arguments).stdout
                for path, anchor in STEP_PATH.findall(printed):
                    found = [base / path for base in [self.root, ROOT] if (base / path).exists()]
                    self.assertTrue(found, path)
                    if anchor:
                        self.assertIn(anchor, anchors(found[0].read_text()), path)
                for file in STEP_FILE.findall(printed):
                    self.assertTrue((self.root / LIB).with_name(file).is_file(), file)
                for package in STEP_PACKAGE.findall(printed):
                    self.assertIn(package, packages)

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


def anchors(page):
    """The anchors of a Markdown page: each `<a id>`, and GitHub's anchor for each heading."""
    headings = re.findall(r"^#+ (.+)$", page, re.M)
    return set(re.findall(r'<a id="([^"]+)"></a>', page)) | {
        re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings
    }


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
