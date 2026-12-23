//! The files that a run starts or reads, and what a box could write.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::compile::{argument_files, interpreters, reaches};
use crate::host::{expand_home, is_executable_file, resolved, within};
use crate::lang::{links, process_paths};
use crate::profile::Resolved;
use crate::program::candidates;

/// The real paths that one process of a box could write, and those closed to it.
#[derive(Debug)]
pub struct Grants {
    write: Vec<PathBuf>,
    closed: Vec<PathBuf>,
}

impl Grants {
    /// The grants of each process of `box_toml`, with each path as `real` resolves it.
    pub fn of(box_toml: &str, home: &Path, real: impl Fn(&PathBuf) -> PathBuf) -> Vec<Self> {
        // Box Core starts no box from a file that does not parse, so such a box wrote nothing
        let table: toml::Table = toml::from_str(box_toml).unwrap_or_default();
        let listed = |lists| {
            let processes = process_paths(&table, home, lists).into_iter();
            processes.map(|paths| paths.iter().map(&real).collect())
        };
        listed(["write", "write_file"])
            .zip(listed(["deny", "deny_write"]))
            .map(|(write, closed)| Self { write, closed })
            .collect()
    }

    /// Whether the process could write one of `places`.
    pub fn cover(&self, places: &[PathBuf]) -> bool {
        let listed = |list: &[PathBuf], place| list.iter().any(|entry| within(place, entry));
        places
            .iter()
            .any(|place| listed(&self.write, place) && !listed(&self.closed, place))
    }
}

/// Where a box can change what `file` leads to: its real path, then the folder of each link to it.
pub fn places(file: &Path) -> Vec<PathBuf> {
    let holders = links(file).into_iter().map(|(holder, _)| holder);
    std::iter::once(resolved(file)).chain(holders).collect()
}

/// A file that a run starts or reads.
pub struct Used<'t> {
    pub file: PathBuf,
    /// Its text, when the run has read it.
    pub text: Option<&'t str>,
    /// Whether it is an argument that the run's own box can write, which its profile accepts.
    pub own: bool,
    /// Whether it is the profile file, or a rule file of it, of a run by its path.
    pub by_path: bool,
}

impl From<PathBuf> for Used<'_> {
    fn from(file: PathBuf) -> Self {
        Self {
            file,
            text: None,
            own: false,
            by_path: false,
        }
    }
}

/// Each program that a run of `profile` starts, with its `#!` interpreters, each file that it copies,
/// each script of an imported hook, and each file that a command names as an argument or a process as
/// the value of a variable, where the run's box has the grants `own`.
pub fn used_files(
    mut profile: Resolved,
    workspace: &Path,
    home: &Path,
    search_path: &OsStr,
    own: &[Grants],
) -> Vec<Used<'static>> {
    let storage = &profile.storage;
    let copied = storage.files.iter().map(|row| &row.source);
    let mut used: Vec<Used> = copied
        .chain(&storage.hook_scripts)
        .map(|file| file.clone().into())
        .collect();
    for mut reach in reaches(&mut profile) {
        let path = reach.search_path.as_deref().map_or(search_path, OsStr::new);
        let folders: Vec<PathBuf> = std::env::split_paths(path).collect();
        let program = reach
            .command
            .first()
            .and_then(|name| match name.contains('/') {
                true => Some(workspace.join(expand_home(home, Path::new(name)))),
                false => candidates(folders.clone(), name).find(|path| is_executable_file(path)),
            });
        if let Some(program) = program {
            used.extend(
                interpreters(&program, &folders)
                    .0
                    .into_iter()
                    .map(Used::from),
            );
            used.push(program.into());
        }
        reach.arguments.extend(reach.command.into_iter().skip(1));
        reach.arguments.append(&mut reach.variables);
        for file in argument_files(&reach.arguments, workspace, home) {
            let places = places(&file);
            let own = own.iter().any(|grants| grants.cover(&places));
            used.push(Used { own, ..file.into() });
        }
    }
    used
}

/// The files that need an answer before a run starts.
#[derive(Debug, Clone)]
pub struct SharedFiles {
    /// The profile of the run.
    pub profile: String,
    /// Why each file needs an answer, one line for each.
    pub text: String,
    /// The contents to show before the question.
    pub contents: String,
    /// What to keep on a yes, by real path, with each earlier answer: the text of a file whose
    /// contents the question shows, and the SHA-256 of another.
    pub answers: BTreeMap<String, String>,
}

/// The lines without a change that [`marked`] keeps on each side of the change.
const CONTEXT: usize = 3;

/// `new` with a `+` before each line that `old` may not have, and each line of `old` that `new` may
/// not have after a `-`: all the lines between the first and the last change, with [`CONTEXT`].
pub fn marked(old: &str, new: &str) -> String {
    let lines = |text| str::split_terminator(text, '\n').collect();
    let (old, new): (Vec<_>, Vec<_>) = (lines(old), lines(new));
    let same = |pairs: &mut dyn Iterator<Item = (&&str, &&str)>| {
        pairs.take_while(|(old, new)| old == new).count()
    };
    let top = same(&mut old.iter().zip(&new));
    let end = same(&mut old[top..].iter().rev().zip(new[top..].iter().rev()));
    let part = |mark: char, lines: &[&str]| -> String {
        let shown = |line: &&str| format!("{mark} {}\n", visible(line));
        lines.iter().map(shown).collect()
    };
    let omitted = |count: usize| match count {
        0 => String::new(),
        _ => format!("  … {count} without a change\n"),
    };
    let bottom = new.len() - end;
    let above = top.saturating_sub(CONTEXT);
    let below = new.len().min(bottom + CONTEXT);
    [
        omitted(above),
        part(' ', &new[above..top]),
        part('-', &old[top..old.len() - end]),
        part('+', &new[top..bottom]),
        part(' ', &new[bottom..below]),
        omitted(new.len() - below),
    ]
    .concat()
}

/// `line` with an escape for each character that a terminal does not show as itself.
fn visible(line: &str) -> String {
    let keep = |c: &char| matches!(c, '"' | '\'' | '\\' | '\t');
    let shown = |c: char| match keep(&c) {
        true => c.to_string(),
        false => c.escape_debug().to_string(),
    };
    line.chars().map(shown).collect()
}

#[cfg(test)]
mod tests {
    use super::marked;

    #[test]
    fn a_changed_text_marks_each_line_between_the_first_and_the_last_change() {
        for (old, new, expected) in [
            ("", "a\nb", "+ a\n+ b\n"),
            ("a\nb\nc", "a\nc", "  a\n- b\n  c\n"),
            // the second `a` is new, not the first one again
            ("a\nb", "a\na\nb", "  a\n+ a\n  b\n"),
            // a line that moves to another table changes what it means
            (
                "[x]\na\n[y]",
                "[x]\n[y]\na",
                "  [x]\n- a\n- [y]\n+ [y]\n+ a\n",
            ),
            (
                "1\n2\n3\n4\n5\n6\n7\n8\n9",
                "1\n2\n3\n4\nx\n6\n7\n8\n9",
                "  … 1 without a change\n  2\n  3\n  4\n- 5\n+ x\n  6\n  7\n  8\n  … 1 without a change\n",
            ),
            ("a\n", "a\r\n", "- a\n+ a\\r\n"),
            // no character can hide or reorder text in the terminal
            (
                "",
                "\u{1b}[2Ka\u{202e}b\r\t\"'\\",
                "+ \\u{1b}[2Ka\\u{202e}b\\r\t\"'\\\n",
            ),
        ] {
            assert_eq!(marked(old, new), expected, "{old:?} to {new:?}");
        }
    }
}
