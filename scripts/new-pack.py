#!/usr/bin/env python3
"""Write a new shipped pack's files and add it to each list that names the shipped packs.

    scripts/new-pack.py NAME --kind tool
    scripts/new-pack.py NAME --kind agent --summary "Its product name"
    scripts/new-pack.py NAME --kind support --group "Model providers" --summary "..."

What only a person can write carries TODO(new-pack). The pack's test module fails with todo!()
until a person writes its test, and scripts/test_new_pack.py fails while a marker is left.
For a name that has a corpus pack, it prints the move; run it again after the move for the rest.
It reads TOML with tomllib, so it needs Python 3.11 or later, as its test does.
"""

import argparse
from pathlib import Path
import re
import sys
import tomllib

MARKER = "TODO(new-pack)"
# crates/cli/telemetry/build.rs refuses a pack ID outside these bounds.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
# The strict and reserved keywords of Rust 2024, none of which names a module.
RUST_KEYWORDS = frozenset(
    "abstract as async await become box break const continue crate do dyn else enum extern false "
    "final fn for gen if impl in let loop macro match mod move mut override priv pub ref return "
    "self static struct super trait true try type typeof unsafe unsized use virtual where while "
    "yield".split()
)
# docs/cli/README.md: the list group of each kind; a support pack names its own.
KIND_GROUPS = {"agent": "Agents", "tool": "Tools"}
# A toolchain's first pack is a corpus pack, and the shipped pack starts as that one.
CORPUS_DECISION = "docs/design/cli/decisions.md#the-scripted-layer-gates-pack-coverage"
# A pack module's line in crates/cli/pack-tests/src/lib.rs.
MOD_LINE = re.compile(r"mod ([a-z0-9_]+);\n")
# A pack's line in the `## Packs` list of docs/cli/README.md, and the name it lists.
LIST_LINE = re.compile(r"^- \[?`@box/([^`]+)`", re.M)

PROGRAM_INPUT = """\
[inputs.{name}.path]
description = "The {name} program."
type = "program"
program = "{name}"
search = [{{ env = "PATH" }}]
"""

PACK_TOML = {
    "tool": """\
# {name}, as the operator's PATH finds it. {marker}: where it comes from, the versions you
# tested, and what it reaches.
[pack]
name = "@box/{name}"
version = 1
kind = "tool"

{program}
[run]
command = ["${{{{ inputs.{name}.path }}}}"]

# {marker}: each grant the tool needs, with what breaks without it, beside it.
""",
    "agent": """\
# {name} in a box, tested with {marker}: the program, its version, and the platform.
[pack]
name = "@box/{name}"
version = 1
kind = "agent"
extend = ["@box/base"]

[run]
command = [
    "${{{{ inputs.{name}.path }}}}",
    {{ slot = "agent-args" }},
]

{program}
# {marker}: give the agent each *_NOTE in crates/cli/pack-tests/src/support.rs, word for
# word, in box.md or in this file, and each grant the agent needs, with its reason beside it.
""",
    "support": """\
# {marker}: what this pack sets up, and the versions you tested.
[pack]
name = "@box/{name}"
version = 1
kind = "support"
""",
}

README = """\
# {name} in a box (`@box/{name}`)

The `@box/{name}` pack {marker}: what it lets the agent do, and how to add it to a profile.
{agent}
## Limitations

- {marker}: each limit of this pack, or delete this section.

## Troubleshooting

- {marker}: each error that only this pack prints, and its fix, or delete this section.
"""

AGENT_README = """
## How {name} asks before it acts

{marker}: which actions {name} asks about in a box, and the option that turns its prompts off.
"""

# Its longest line, for a 32-character name, stays inside rustfmt's 100 columns.
TEST_MODULE = """\
#[test]
fn {module}_grants_what_it_needs() {{
    todo!("{marker}: test what @box/{name} grants, and why")
}}
"""

STEPS = """\
Wrote @box/{name}. Before it ships:
1. Replace each {marker} in resources/packs/{name}/ and crates/cli/pack-tests/src/{module}.rs.
   rg.rs and stash.rs beside the test module show the shape of a pack's tests.
2. If the pack adds a pack-only key, document it in docs/cli/packs-reference.md.
3. Run: cargo test --all-features -p strands-box-cli-pack-tests
   and: cargo test --all-features -p strands-box-cli -p strands-box-cli-profile --lib every_shipped
   and: python3 scripts/test_new_pack.py
"""

# The scripted layer runs bash as the agent under profiles that list their packs by hand, so of
# the three kinds only a tool pack runs there, and only once a profile lists it.
BENCH_STEP = """\
4. For the corpus bench to test @box/{name}, do what test-corpus/README.md#add-a-test says for a
   tool the cells need, but write no pack in test-corpus/packs/: name @box/{name} in `packs`. Then
   dispatch the bench on your branch with that cell's id
   (test-corpus/README.md#run-the-cells-on-the-bench).
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name", help="the pack's folder, as in @box/NAME")
    parser.add_argument("--kind", required=True, choices=sorted(PACK_TOML))
    parser.add_argument("--group", help="the docs/cli/README.md list group, for a support pack")
    parser.add_argument("--new-group", action="store_true",
                        help="add --group to the end of the list, as a group it lacks")
    parser.add_argument("--summary", help="the text after the name in the list, for an agent or "
                        "support pack")
    parser.add_argument("--no-readme", action="store_true", help="a tool or support pack only")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    arguments = parser.parse_args()
    try:
        scaffold(arguments)
    except ValueError as error:
        print(f"new-pack: {error}", file=sys.stderr)
        return 1
    return 0


def scaffold(arguments: argparse.Namespace) -> None:
    name, kind, root = arguments.name, arguments.kind, arguments.root
    if not NAME.fullmatch(name):
        raise ValueError(f"{name!r} is not 1 to 32 lowercase letters, digits, and dashes")
    module = name.replace("-", "_")
    if module[0].isdigit():
        raise ValueError(f"{name!r} starts with a digit, so no Rust module can be named for it")
    if module in RUST_KEYWORDS:
        raise ValueError(f"{name!r} is a Rust keyword, so no Rust module can be named for it")
    # rustc's special_module_name lint; lib.rs exists, so the check below refuses `lib`.
    if module == "main":
        raise ValueError(f"{name!r} gives `mod main;`, which rustc warns about in a library")
    # rustc's non_snake_case lint: `__` in the module, or in `{module}_grants_what_it_needs`.
    if "--" in name or name.endswith("-"):
        raise ValueError(f"{name!r} has two dashes in a row or a dash at its end, so rustc warns")
    for option, value in [("--group", arguments.group), ("--summary", arguments.summary)]:
        if value and value.splitlines() != [value]:
            raise ValueError(f"{option} holds a line break, and its list line must stay one line")
    folder = root / "resources/packs" / name
    tests = root / "crates/cli/pack-tests/src"
    test_module = tests / f"{module}.rs"
    # A corpus pack moved as the refusal below says keeps its pack.toml and gets the rest.
    moved_pack = moved_corpus_pack(root, name)
    moved = moved_pack is not None
    for path in [test_module] if moved else [folder, test_module]:
        if path.exists():
            raise ValueError(f"{path.relative_to(root)} exists")
    corpus_pack = root / "test-corpus/packs" / name
    renames = "".join(
        f"\n  in {profile}, change \"{name}\" in `packs` to \"@box/{name}\""
        for profile in corpus_profiles_listing(root, name)
    ) if moved or corpus_pack.exists() else ""
    if moved:
        if corpus_pack.exists():
            raise ValueError(f"resources/packs/{name} is the moved pack, so remove {name} from "
                             f"test-corpus/packs/")
        found = moved_pack.get("kind")
        if found != kind:
            has = "no kind" if found is None else f"kind \"{found}\""
            raise ValueError(f"resources/packs/{name}/pack.toml has {has}, not \"{kind}\"")
        # the move took test-corpus/packs/NAME, so the plain name no longer loads
        if renames:
            raise ValueError(f"the corpus still names the pack before its move:{renames}")
    elif corpus_pack.exists():
        raise ValueError(
            f"test-corpus/packs/{name} is the pack the corpus tested, and a shipped pack starts as "
            f"that one ({CORPUS_DECISION}). Move it:\n"
            f"  git mv test-corpus/packs/{name} resources/packs/{name}\n"
            f"  in resources/packs/{name}/pack.toml, set its name to \"@box/{name}\"{renames}\n"
            f"  then run this command again"
        )
    group = KIND_GROUPS.get(kind, arguments.group)
    if not group:
        raise ValueError(f"a {kind} pack needs --group")
    if arguments.group not in (None, group):
        raise ValueError(f"a {kind} pack is listed under {group}")
    # A kind's group lists only that kind; --tools takes only a tool pack (Lookup::tool_packs).
    group_kind = {label: listed for listed, label in KIND_GROUPS.items()}.get(group)
    if kind == "support" and group_kind:
        raise ValueError(f"a support pack is not listed under {group}, which lists only "
                         f"{group_kind} packs")
    readme = not arguments.no_readme
    if kind == "agent" and not readme:
        raise ValueError("an agent pack needs a README, which says how its agent asks")
    # docs/cli/README.md: each line outside the tools group says what its pack is.
    if kind != "tool" and not arguments.summary:
        raise ValueError("an agent or support pack needs --summary, the text after its name")
    edits = {
        tests / "lib.rs": declare_module(read(tests / "lib.rs"), module),
        root / "docs/cli/README.md": list_pack(
            read(root / "docs/cli/README.md"), name, group, arguments.summary or "", readme,
            arguments.new_group,
        ),
    }
    if kind == "tool":
        edits[tests / "npm.rs"] = name_tool(read(tests / "npm.rs"), name)
    fill = {"name": name, "module": module, "marker": MARKER}
    if not moved:
        program = PROGRAM_INPUT.format(**fill)
        edits[folder / "pack.toml"] = PACK_TOML[kind].format(program=program, **fill)
    if readme and not (folder / "README.md").exists():
        agent = AGENT_README.format(**fill) if kind == "agent" else ""
        edits[folder / "README.md"] = README.format(agent=agent, **fill)
    edits[test_module] = TEST_MODULE.format(**fill)
    folder.mkdir(parents=True, exist_ok=moved)
    for path, text in edits.items():
        path.write_text(text)
    steps = STEPS + (BENCH_STEP if kind == "tool" else "")
    print(steps.format(**fill), end="")


def moved_corpus_pack(root: Path, name: str) -> dict | None:
    """The [pack] table of resources/packs/NAME, if it names itself @box/NAME and has no list line.

    Each shipped pack has that line, so it is refused as a pack folder that exists.
    """
    try:
        pack_toml = (root / "resources/packs" / name / "pack.toml").read_text()
        pack = tomllib.loads(pack_toml).get("pack")
    except (OSError, tomllib.TOMLDecodeError):
        return None
    if not isinstance(pack, dict) or pack.get("name") != f"@box/{name}":
        return None
    return None if name in LIST_LINE.findall(read(root / "docs/cli/README.md")) else pack


def corpus_profiles_listing(root: Path, pack: str) -> list[str]:
    """Each corpus profile whose `packs` names the corpus pack `pack`, which its move breaks."""
    return [
        str(path.relative_to(root))
        for path in sorted((root / "test-corpus/profiles").glob("*/profile.toml"))
        if pack in tomllib.loads(path.read_text()).get("packs", [])
    ]


def read(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"{path} is missing")
    return path.read_text()


def declare_module(lib: str, module: str) -> str:
    """Add `mod module;` to the pack modules after `mod support;`, in rustfmt's order."""
    head, marker, modules = lib.partition("mod support;\n\n")
    if not marker:
        raise ValueError("lib.rs has no `mod support;` followed by a blank line")
    lines = modules.splitlines(keepends=True)
    names = []
    for line in lines:
        declared = MOD_LINE.fullmatch(line)
        if not declared:
            break
        names.append(declared.group(1))
    # rustfmt sorts a run of `mod` lines by name, character by character: go before go2.
    at = next((i for i, declared in enumerate(names) if declared > module), len(names))
    return head + marker + "".join(lines[:at] + [f"mod {module};\n"] + lines[at:])


def list_pack(page: str, name: str, group: str, summary: str, readme: bool, new_group: bool) -> str:
    """Add the pack's line to its group in `## Packs`, before the first name after it.

    A new group goes at the end of `## Packs`, and a group that is not there needs `new_group`.
    """
    start = page.find("\n## Packs\n")
    if start < 0:
        raise ValueError("docs/cli/README.md has no `## Packs` section")
    end = page.find("\n## ", start + 1)
    end = len(page) if end < 0 else end
    shown = f"`@box/{name}`"
    line = f"- [{shown}](../../resources/packs/{name}/README.md)" if readme else f"- {shown}"
    line += f": {summary}\n" if summary else "\n"
    section = page[start:end]
    groups = re.findall(r"\n\*\*(.+?)\*\*\n\n", section)
    if new_group:
        # A group that differs only in case is a misspelling, as "MCP Servers" is of "MCP servers".
        same = [listed for listed in groups if listed.casefold() == group.casefold()]
        if same:
            raise ValueError(f"docs/cli/README.md has a **{same[0]}** group already")
        return page[:start] + section.rstrip("\n") + f"\n\n**{group}**\n\n{line}" + page[end:]
    if group not in groups:
        raise ValueError(f"docs/cli/README.md has no **{group}** group in `## Packs` "
                         f"({', '.join(groups)}); add one with --new-group")
    label = f"\n**{group}**\n\n"
    at = section.find(label)
    position = at + len(label)
    while section.startswith("- ", position):
        current = LIST_LINE.match(section, position)
        if current and current.group(1) > name:
            break
        position = section.index("\n", position) + 1
    return page[:start] + section[:position] + line + section[position:] + page[end:]


def name_tool(npm: str, name: str) -> str:
    """Add the tool to the list of tool packs that npm.rs expects an unknown tool to name."""
    found = re.search(r'known == "([^"]*)"', npm)
    if not found:
        raise ValueError("npm.rs has no `known == \"...\"` list of tool packs")
    tools = sorted(set(found.group(1).split(", ")) | {name})
    return npm[: found.start(1)] + ", ".join(tools) + npm[found.end(1) :]


if __name__ == "__main__":
    sys.exit(main())
