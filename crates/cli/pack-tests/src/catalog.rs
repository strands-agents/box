//! The pieces that every pack and plugin that `box` ships needs, checked across all of them.

use std::collections::{BTreeMap, BTreeSet};

use crate::support::*;

/// The source folder of this crate, which holds `lib.rs` and each module it declares.
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// The list group of each pack kind that has one; a `support` pack picks its own group.
const KIND_GROUPS: [(&str, &str); 2] = [("agent", "Agents"), ("tool", "Tools")];

/// The two README sections that the generic pointers in `docs/cli/` name, and the word of each.
const POINTED_SECTIONS: [(&str, &str); 2] = [
    ("Limitations", "limitation"),
    ("Troubleshooting", "troubleshoot"),
];

// crates/cli/AGENTS.md, Pack READMEs: one list in docs/cli/README.md, and a README is linked there.
#[test]
fn the_pack_list_names_each_shipped_pack_once_under_its_kind_and_links_its_readme() {
    let packs = shipped("packs", "pack.toml");
    let page = cli_readme();
    let mut problems = Vec::new();
    let mut listed = BTreeMap::new();
    for entry in entries(section(&page, "## Packs"), &mut problems) {
        if let Some(twice) = listed.insert(entry.name.clone(), entry) {
            problems.push(format!(
                "docs/cli/README.md: `## Packs` lists {} twice",
                twice.name
            ));
        }
    }
    for (name, folder) in &packs {
        let short = format!("@box/{name}");
        let Some(entry) = listed.get(&short) else {
            problems.push(format!(
                "docs/cli/README.md: `## Packs` does not list {short}"
            ));
            continue;
        };
        let readme = format!("../../resources/packs/{name}/README.md");
        match (folder.join("README.md").is_file(), entry.link.as_deref()) {
            (true, Some(link)) if link == readme => {}
            (true, _) => problems.push(format!(
                "docs/cli/README.md: {short} does not link {readme}"
            )),
            (false, Some(link)) => problems.push(format!(
                "docs/cli/README.md: {short} links {link}, and the pack has no README.md"
            )),
            (false, None) => {}
        }
        let kind = pack_kind(folder);
        if let Some((_, group)) = KIND_GROUPS.iter().find(|(own, _)| *own == kind)
            && entry.group != *group
        {
            problems.push(format!(
                "docs/cli/README.md: the {kind} pack {short} is under **{}**, not **{group}**",
                entry.group
            ));
        }
    }
    for name in listed.keys() {
        if !name
            .strip_prefix("@box/")
            .is_some_and(|short| packs.contains_key(short))
        {
            problems.push(format!(
                "docs/cli/README.md: `## Packs` lists {name}, which resources/packs does not hold"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// docs/cli/README.md, Plugins: each plugin that Box ships says in its README how to sign in.
#[test]
fn the_plugin_list_links_each_shipped_plugin_readme() {
    let plugins = shipped("plugins", "plugin.toml");
    let page = cli_readme();
    let mut problems = Vec::new();
    let links: Vec<String> = entries(section(&page, "## Plugins"), &mut problems)
        .into_iter()
        .filter_map(|entry| entry.link)
        .collect();
    for (name, folder) in &plugins {
        let readme = format!("../../resources/plugins/{name}/README.md");
        if !folder.join("README.md").is_file() {
            problems.push(format!("resources/plugins/{name}: no README.md"));
        }
        if links.iter().filter(|link| **link == readme).count() != 1 {
            problems.push(format!(
                "docs/cli/README.md: `## Plugins` does not link {readme} once"
            ));
        }
    }
    for link in &links {
        let named = link
            .strip_prefix("../../resources/plugins/")
            .and_then(|rest| rest.strip_suffix("/README.md"));
        if !named.is_some_and(|name| plugins.contains_key(name)) {
            problems.push(format!(
                "docs/cli/README.md: `## Plugins` links {link}, which is no shipped plugin's README"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// docs/cli/limitations.md: "read the pack's README, which says how its agent asks". support.rs: the
// notes "each agent pack gives its agent, word for word"; each agent gets them its own way, so only
// the pack's own module can check what reaches the agent.
#[test]
fn each_agent_pack_has_a_readme_and_a_test_module_that_checks_each_shared_note() {
    let support =
        std::fs::read_to_string(Path::new(SOURCE).join("support.rs")).expect("support.rs");
    let notes: Vec<&str> = support
        .lines()
        .filter_map(|line| line.strip_prefix("pub(crate) const ")?.split_once(':'))
        .map(|(name, _)| name)
        .filter(|name| name.ends_with("_NOTE"))
        .collect();
    assert!(!notes.is_empty(), "support.rs declares no shared note");
    let mut problems = Vec::new();
    for (name, folder) in shipped("packs", "pack.toml") {
        if pack_kind(&folder) != "agent" {
            continue;
        }
        if !folder.join("README.md").is_file() {
            problems.push(format!(
                "resources/packs/{name}: an agent pack with no README.md"
            ));
        }
        let module = Path::new(SOURCE).join(format!("{}.rs", name.replace('-', "_")));
        let Ok(tests) = std::fs::read_to_string(&module) else {
            problems.push(format!(
                "{}: no test module for the agent pack @box/{name}",
                shown(&module)
            ));
            continue;
        };
        let names = code_names(&tests);
        for note in &notes {
            if !names.contains(note) {
                problems.push(format!("{}: checks no {note}", shown(&module)));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// No agent pack's module names a note in a comment or a literal, so only this test fails when the
// rule reads one.
#[test]
fn the_note_rule_skips_comments_and_string_and_character_literals() {
    let code = r##"
let checked = guidance.contains(SHELL_NOTE); // A_NOTE
/* B_NOTE /* nested */ C_NOTE */
let quoted = "D_NOTE \" E_NOTE";
let raw = r#"F_NOTE "G_NOTE" "#;
let quotes = ('"', '\"', TICK_NOTE);
fn kept<'a>(text: &str) -> bool { text.contains(DNS_NOTE) } fn other<'b>() {}
"##;
    let notes: Vec<&str> = code_names(code)
        .into_iter()
        .filter(|name| name.ends_with("_NOTE"))
        .collect();
    assert_eq!(notes, ["DNS_NOTE", "SHELL_NOTE", "TICK_NOTE"]);
}

// crates/cli/AGENTS.md, Pack READMEs: exact headings, so the generic pointers in docs/cli/ work.
#[test]
fn a_shipped_readme_spells_the_limitations_and_troubleshooting_headings_exactly() {
    let mut problems = Vec::new();
    for (kind, file) in [("packs", "pack.toml"), ("plugins", "plugin.toml")] {
        for (name, folder) in shipped(kind, file) {
            let Ok(readme) = std::fs::read_to_string(folder.join("README.md")) else {
                continue;
            };
            for heading in misnamed_headings(&readme) {
                problems.push(format!(
                    "resources/{kind}/{name}/README.md: {heading:?} is not `## Limitations` or \
                     `## Troubleshooting`, or a subsection of the one it names"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// No shipped README has a `#` line in a code fence, or a subsection that names its section.
#[test]
fn the_heading_rule_skips_fenced_code_and_accepts_subsections_of_the_exact_headings() {
    let readme = "\
# @box/example

## Known limitations

## Limitations

### Limitations on Linux

### Troubleshoot the proxy

## Troubleshooting

```sh
# troubleshooting: print what the box refused
```

~~~md
```sh
# limitations of the shell
~~~

### Troubleshooting on Linux

## Setup

### Setup limitations

## Limitations

# Appendix

### Appendix limitations
";
    assert_eq!(
        misnamed_headings(readme),
        [
            "## Known limitations",
            "### Troubleshoot the proxy",
            "### Setup limitations",
            "### Appendix limitations",
        ]
    );
}

// lib.rs: a module named for a pack tests that pack; cargo skips a file that no `mod` names.
#[test]
fn each_pack_test_module_is_declared_and_names_a_shipped_pack() {
    let source = Path::new(SOURCE);
    let lib = std::fs::read_to_string(source.join("lib.rs")).expect("lib.rs");
    let declared: Vec<&str> = lib
        .lines()
        .filter_map(|line| line.strip_prefix("mod ")?.strip_suffix(';'))
        .collect();
    let packs = shipped("packs", "pack.toml");
    let mut problems = Vec::new();
    let mut sources: Vec<PathBuf> = std::fs::read_dir(source)
        .expect("the source folder")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .collect();
    sources.sort();
    for path in sources {
        let module = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();
        if module != "lib" && !declared.contains(&module) {
            problems.push(format!("{}: no `mod {module};` in lib.rs", shown(&path)));
        }
    }
    for module in declared {
        if !["support", "catalog"].contains(&module)
            && !packs.contains_key(&module.replace('_', "-"))
        {
            problems.push(format!("lib.rs: `mod {module};` names no shipped pack"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// --- the shipped tree ---

/// Each folder under `resources/<kind>` that holds `file`, by folder name.
fn shipped(kind: &str, file: &str) -> BTreeMap<String, PathBuf> {
    let root = resources().join(kind);
    std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
        .map(|entry| entry.expect("an entry").path())
        .filter(|folder| folder.join(file).is_file())
        .map(|folder| {
            let name = folder.file_name().expect("a name").to_string_lossy();
            (name.into_owned(), folder)
        })
        .collect()
}

/// `path` from the repository root.
fn shown(path: &Path) -> String {
    let root = resources();
    let root = root.parent().expect("the repository");
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// The `[pack] kind` of the pack in `folder`, which every pack states.
fn pack_kind(folder: &Path) -> String {
    let path = folder.join("pack.toml");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", shown(&path)));
    let table: toml::Table =
        toml::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", shown(&path)));
    table
        .get("pack")
        .and_then(|pack| pack.get("kind"))
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("{}: no `[pack] kind`", shown(&path)))
        .to_string()
}

// --- the list in docs/cli/README.md ---

/// One entry of a list in `docs/cli/README.md`: the bold group above it, its name, and its link.
struct Entry {
    group: String,
    name: String,
    link: Option<String>,
}

/// The text of `docs/cli/README.md`.
fn cli_readme() -> String {
    let path = resources()
        .parent()
        .expect("the repository")
        .join("docs/cli/README.md");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The text after `heading` up to the next `## ` heading.
fn section<'a>(page: &'a str, heading: &str) -> &'a str {
    let start = page
        .split_once(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("docs/cli/README.md has no {heading}"))
        .1;
    start.split_once("\n## ").map_or(start, |(body, _)| body)
}

/// The list lines of `section`, each under the last `**Group**` line above it.
fn entries(section: &str, problems: &mut Vec<String>) -> Vec<Entry> {
    let mut group = String::new();
    let mut entries = Vec::new();
    for line in section.lines() {
        if let Some(label) = line
            .strip_prefix("**")
            .and_then(|rest| rest.strip_suffix("**"))
        {
            group = label.to_string();
            continue;
        }
        let Some(item) = line.strip_prefix("- ") else {
            continue;
        };
        let parsed = match item.strip_prefix('[') {
            Some(rest) => rest.split_once("](").and_then(|(name, rest)| {
                let link = rest.split_once(')')?.0;
                Some((name.trim_matches('`'), Some(link.to_string())))
            }),
            None => item
                .strip_prefix('`')
                .and_then(|rest| rest.split_once('`'))
                .map(|(name, _)| (name, None)),
        };
        match parsed {
            Some((name, link)) => entries.push(Entry {
                group: group.clone(),
                name: name.to_string(),
                link,
            }),
            None => problems.push(format!(
                "docs/cli/README.md: cannot read the entry {line:?}"
            )),
        }
    }
    entries
}

// --- the names in a test module ---

/// Each name in the Rust source `code`, outside comments and string and character literals.
fn code_names(code: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let mut rest = code;
    while let Some(first) = rest.chars().next() {
        let skipped = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            // block comments nest
            let mut depth = 0;
            let mut at = 0;
            while let Some(next) = rest[at..].chars().next() {
                if rest[at..].starts_with("/*") {
                    depth += 1;
                    at += 2;
                } else if rest[at..].starts_with("*/") {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    at += next.len_utf8();
                }
            }
            at
        } else if first == '"' {
            let mut escaped = false;
            rest.char_indices()
                .skip(1)
                .find(|&(_, c)| {
                    let closes = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    closes
                })
                .map_or(rest.len(), |(at, _)| at + 1)
        } else if first == '\'' {
            let mut chars = rest.chars().skip(1);
            match (chars.next(), chars.next()) {
                (Some('\\'), _) => rest
                    .get(3..)
                    .and_then(|tail| tail.find('\''))
                    .map_or(rest.len(), |end| 3 + end + 1),
                (Some(c), Some('\'')) => 1 + c.len_utf8() + 1,
                // a lifetime or a loop label
                _ => 1,
            }
        } else if first.is_alphabetic() || first == '_' {
            let name = &rest[..rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(rest.len())];
            let after = &rest[name.len()..];
            let hashes = after.len() - after.trim_start_matches('#').len();
            if ["r", "br", "cr"].contains(&name) && after[hashes..].starts_with('"') {
                let close = format!("\"{}", &after[..hashes]);
                let body = &after[hashes + 1..];
                let end = body
                    .find(&close)
                    .map_or(body.len(), |end| end + close.len());
                rest.len() - body.len() + end
            } else {
                names.insert(name);
                name.len()
            }
        } else {
            first.len_utf8()
        };
        rest = &rest[skipped..];
    }
    names
}

// --- the headings of a README ---

/// Each heading of `readme` that names one of the pointed sections and is not in that section.
fn misnamed_headings(readme: &str) -> Vec<String> {
    let mut misnamed = Vec::new();
    let mut section = "";
    for (level, title) in headings(readme) {
        if level <= 2 {
            section = if level == 2 { title } else { "" };
        }
        let words = title.to_lowercase();
        let named = POINTED_SECTIONS
            .iter()
            .any(|(_, word)| words.contains(word));
        let fits = POINTED_SECTIONS
            .iter()
            .any(|(exact, word)| section == *exact && words.contains(word));
        if named && !fits {
            misnamed.push(format!("{} {title}", "#".repeat(level)));
        }
    }
    misnamed
}

/// The level and title of each `#` heading of `page`, outside fenced code.
fn headings(page: &str) -> Vec<(usize, &str)> {
    let mut fence = None;
    let mut headings = Vec::new();
    for line in page.lines() {
        let marker = ["```", "~~~"]
            .into_iter()
            .find(|marker| line.trim_start().starts_with(marker));
        match (fence, marker) {
            (None, Some(_)) => fence = marker,
            (Some(open), Some(close)) if open == close => fence = None,
            (Some(_), _) => {}
            (None, None) => {
                let title = line.trim_start_matches('#');
                let level = line.len() - title.len();
                if (1..=6).contains(&level) && (title.is_empty() || title.starts_with(' ')) {
                    headings.push((level, title.trim()));
                }
            }
        }
    }
    headings
}
