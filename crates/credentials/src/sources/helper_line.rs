//! The files that a `credential_process` line names, read as `/bin/sh` reads the line.
//!
//! | Step | Owner |
//! |---|---|
//! | Split the line into words, with quotes and variables read | [`words`] |
//! | Find the file that each word can name | [`named_files`] |
//! | Find a name that the search path holds only in a folder that is left out | [`found_only_in`] |

use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::str::Chars;

/// Each file that `line` can start or open for a helper that starts in `/` with the folders of
/// `search_path`, or `None` when only a shell can tell what a word is.
///
/// A word that is no program, such as `--profile`, adds a file only when a folder of `search_path`
/// holds that name.
pub(super) fn named_files(line: &str, search_path: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let named = nested_words(line)?;
    let mut files = Vec::new();
    // `--config=/a/file` and `NAME=/a/file` name a file after the `=`, which a full path can hold too
    let full_paths = named.iter().filter(|word| is_full_path(word));
    let parts = named.iter().flat_map(|word| word.split('='));
    for name in full_paths.map(String::as_str).chain(parts) {
        if let Some(below) = name.strip_prefix("~/") {
            files.push(PathBuf::from(std::env::var_os("HOME")?).join(below));
        } else if name.contains('/') {
            files.push(Path::new("/").join(name));
        } else if !name.is_empty() {
            let found = search_path.iter().map(|folder| folder.join(name));
            files.extend(found.filter(|file| file.symlink_metadata().is_ok()));
        }
    }
    // a missing file can appear later; a folder and `/dev/null` are no program
    files.retain(|file| file.is_file() || !file.exists());
    files.sort();
    files.dedup();
    Some(files)
}

/// The first word of `line` that names a file in no folder of `search_path`, and in one of `left_out`,
/// with that folder and the reason beside it.
pub(super) fn found_only_in<'a>(
    line: &str,
    search_path: &[PathBuf],
    left_out: &'a [(PathBuf, String)],
) -> Option<(String, &'a (PathBuf, String))> {
    let holds = |folder: &Path, name: &str| folder.join(name).is_file();
    nested_words(line)?
        .into_iter()
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .filter(|name| !search_path.iter().any(|folder| holds(folder, name)))
        .find_map(|name| {
            let found = left_out.iter().find(|(folder, _)| holds(folder, &name))?;
            Some((name, found))
        })
}

/// The [`words`] of `line`, with those of each word that `sh -c` reads as a line of its own.
fn nested_words(line: &str) -> Option<Vec<String>> {
    let mut named = words(line)?;
    let nested = named
        .iter()
        .filter(|word| word.contains(char::is_whitespace));
    let nested: Vec<String> = nested.filter_map(|line| words(line)).flatten().collect();
    named.retain(|word| is_full_path(word) || !word.contains(char::is_whitespace));
    named.extend(nested);
    Some(named)
}

fn is_full_path(word: &str) -> bool {
    word.starts_with('/') || word.starts_with("~/")
}

/// The words of the shell line `line`, or `None` when it holds a command substitution, a `${…}` form
/// other than `${NAME}`, a `~user`, a `{one,two}`, or a file pattern.
fn words(line: &str) -> Option<Vec<String>> {
    let mut words = vec![String::new()];
    let mut quote = None;
    let mut rest = line.chars().peekable();
    while let Some(next) = rest.next() {
        let word = words.last_mut()?;
        match (quote, next) {
            (Some(open), _) if next == open => quote = None,
            (Some('\''), _) => word.push(next),
            (None, '\'' | '"') => quote = Some(next),
            (Some(_), '\\') if !matches!(rest.peek(), Some('$' | '`' | '"' | '\\')) => {
                word.push(next);
            }
            (_, '\\') => word.extend(rest.next()),
            (_, '$') => word.push_str(&variable(&mut rest)?),
            (_, '`') | (None, '*' | '?') => return None,
            // `~user/file`
            (None, '~')
                if word.is_empty() && rest.peek().is_some_and(char::is_ascii_alphanumeric) =>
            {
                return None;
            }
            // alone, it is the `[` command
            (None, '[') if !word.is_empty() => return None,
            // `{one,two}`; alone, it opens a group of commands
            (None, '{') if rest.peek().is_some_and(|next| !next.is_whitespace()) => return None,
            (None, _) if next.is_whitespace() || "|&;<>()".contains(next) => {
                words.push(String::new());
            }
            _ => word.push(next),
        }
    }
    Some(words)
}

/// The value of the variable that `rest` names after a `$`, which is empty when it is not set.
fn variable(rest: &mut Peekable<Chars<'_>>) -> Option<String> {
    let braced = rest.next_if_eq(&'{').is_some();
    let mut name = String::new();
    while let Some(next) = rest.next_if(|next| next.is_ascii_alphanumeric() || *next == '_') {
        name.push(next);
    }
    if braced {
        rest.next_if_eq(&'}')?;
    }
    if name.is_empty() || name.starts_with(|first: char| first.is_ascii_digit()) {
        return None;
    }
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => Some(String::new()),
        Err(std::env::VarError::NotUnicode(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell line gives each file that one of its words names: by a full path, `~/`, or a variable,
    /// from the folders of `PATH`, after an `=`, and in a line for `sh -c`.
    #[test]
    fn a_line_gives_each_file_that_its_words_name() {
        let folder = std::env::temp_dir().join(format!("box-helper-line-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder of PATH");
        let found = folder.join("helper");
        std::fs::write(&found, "").expect("a program");
        let dangling = folder.join("dangling");
        std::os::unix::fs::symlink("/absent/program", &dangling).expect("a link");
        let home = std::env::var("HOME").expect("HOME");
        let below_home = format!("{home}/absent/helper");
        let path = [folder.clone()];
        for (line, expected) in [
            ("helper --profile dev", vec![found.clone()]),
            ("dangling", vec![dangling]),
            ("missing", vec![]),
            ("/a/helper --json", vec!["/a/helper".into()]),
            ("a/helper", vec!["/a/helper".into()]),
            (
                r#""/a b/helper" x"#,
                vec!["/a b/helper".into(), "/a".into(), "/b/helper".into()],
            ),
            (r"'/a'/\h\elper", vec!["/a/helper".into()]),
            ("~/absent/helper", vec![below_home.clone().into()]),
            (
                r"~/absent\ folder/helper",
                vec![
                    format!("{home}/absent").into(),
                    format!("{home}/absent folder/helper").into(),
                    "/folder/helper".into(),
                ],
            ),
            ("$HOME/absent/helper", vec![below_home.clone().into()]),
            (r#""${HOME}/absent/helper""#, vec![below_home.into()]),
            (
                "/a/python /a/helper.py",
                vec!["/a/helper.py".into(), "/a/python".into()],
            ),
            (
                "KEY=/a/key /a/helper --config=/a/c",
                vec!["/a/c".into(), "/a/helper".into(), "/a/key".into()],
            ),
            (
                "/a/first|/a/second>/a/third;/a/fourth",
                vec![
                    "/a/first".into(),
                    "/a/fourth".into(),
                    "/a/second".into(),
                    "/a/third".into(),
                ],
            ),
            (
                "sh -c 'helper | /a/jq \"{x: $y}\"'",
                vec![found.clone(), "/a/jq".into()],
            ),
            (
                "{ [ -f /a/helper ] && /a/helper; } 2>/dev/null",
                vec!["/a/helper".into()],
            ),
            (
                "/a=b/helper",
                vec!["/a".into(), "/a=b/helper".into(), "/b/helper".into()],
            ),
            ("/a/helper --cache /tmp", vec!["/a/helper".into()]),
        ] {
            let files = named_files(line, &path).unwrap_or_else(|| panic!("{line} is read"));
            let mut expected: Vec<PathBuf> = expected;
            expected.sort();
            assert_eq!(files, expected, "{line}");
        }
        for line in [
            "$(echo /a/helper)",
            "`echo /a/helper`",
            "\"$(echo /a/helper)\"",
            "${HOME:-/a}/helper",
            "/a/$1",
            "~root/helper",
            "/a/*/helper",
            "/a/helpe?",
            "/a/[h]elper",
            "/a/{helper,other}",
        ] {
            assert_eq!(named_files(line, &path), None, "{line}");
        }
        std::fs::remove_dir_all(folder).expect("remove the folder");
    }
}
