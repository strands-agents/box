//! The files that a `credential_process` line names.
//!
//! Box runs the line through `/bin/sh`, and accepts only a line that no shell reads in another way than
//! [`words`] does.

use std::path::{Path, PathBuf};

/// Each character that a shell gives a meaning of its own, beside quotes and `\`.
const SYNTAX: &str = "|&;<>()$`*?[{!#\n";

/// Each file that `line` can start or open for a helper that starts in `/` with the folders of
/// `search_path`, or `None` when the line is more than a program with its arguments.
///
/// A word that is no program, such as `--profile`, adds a file only when a folder of `search_path`
/// holds that name.
pub(super) fn named_files(line: &str, search_path: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let mut files = Vec::new();
    for name in names(line)? {
        if let Some(below) = name.strip_prefix("~/") {
            files.push(Path::new(&std::env::var_os("HOME")?).join(below));
        } else if name.contains('/') {
            files.push(Path::new("/").join(name));
        } else if !name.is_empty() {
            let found = search_path.iter().map(|folder| folder.join(&name));
            files.extend(found.filter(|file| file.symlink_metadata().is_ok()));
        }
    }
    // a missing file can appear later; a folder is no program
    files.retain(|file| file.is_file() || !file.exists());
    files.sort();
    files.dedup();
    Some(files)
}

/// The first name in `line` that no folder of `search_path` holds and one of `left_out` does, with that
/// folder and the reason beside it.
pub(super) fn found_only_in<'a>(
    line: &str,
    search_path: &[PathBuf],
    left_out: &'a [(PathBuf, String)],
) -> Option<(String, &'a (PathBuf, String))> {
    let holds = |folder: &Path, name: &str| folder.join(name).is_file();
    names(line)?
        .into_iter()
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .filter(|name| !search_path.iter().any(|folder| holds(folder, name)))
        .find_map(|name| {
            let found = left_out.iter().find(|(folder, _)| holds(folder, &name))?;
            Some((name, found))
        })
}

/// Each part of `line` that can name a file: a whole word, and what a space, a quote, `=` or `:` inside
/// it separates, as in `sh -c 'exec /a/file'`, `--config=/a/file` and `file:///a/file`.
fn names(line: &str) -> Option<Vec<String>> {
    let words = words(line)?;
    let is_unknown = |name: &str| {
        let other_home = name.starts_with('~') && name != "~" && !name.starts_with("~/");
        name.starts_with("./") || name.starts_with("../") || other_home
    };
    let mut names = Vec::new();
    for word in &words {
        let parts = word.split(|next: char| next.is_whitespace() || "\"'\\=:".contains(next));
        names.extend(parts.map(String::from));
        if word.starts_with('/') || word.starts_with("~/") {
            names.push(word.clone());
        }
    }
    (!names.iter().any(|name| is_unknown(name))).then_some(names)
}

/// The words of `line`, or `None` when it holds shell syntax, also inside quotes, where another shell can
/// read it, or when it sets a variable before the program.
fn words(line: &str) -> Option<Vec<String>> {
    if line.contains(|next| SYNTAX.contains(next)) {
        return None;
    }
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut rest = line.chars().peekable();
    while let Some(next) = rest.next() {
        match (quote, next) {
            (Some(open), _) if next == open => quote = None,
            (None, '\'' | '"') => {
                quote = Some(next);
                word.get_or_insert_default();
            }
            (None, _) if next.is_whitespace() => words.extend(word.take()),
            (None, '\\') => word.get_or_insert_default().extend(rest.next()),
            (Some('"'), '\\') if matches!(rest.peek(), Some('"' | '\\')) => {
                word.get_or_insert_default().extend(rest.next());
            }
            _ => word.get_or_insert_default().push(next),
        }
    }
    words.extend(word);
    let before_equals = words.first().and_then(|word| word.split_once('='));
    let sets_variable = before_equals.is_some_and(|(name, _)| !name.contains('/'));
    (quote.is_none() && !sets_variable).then_some(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line gives each file that one of its words names: by a full path, `~/`, from the folders of
    /// `PATH`, after an `=` or a `:`, and inside a quoted word. A line that is more than a program with its
    /// arguments gives none.
    #[test]
    fn a_line_gives_each_file_that_its_words_name() {
        let folder = std::env::temp_dir().join(format!("box-helper-line-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder of PATH");
        let found = folder.join("helper");
        std::fs::write(&found, "").expect("a program");
        let dangling = folder.join("dangling");
        std::os::unix::fs::symlink("/absent/program", &dangling).expect("a link");
        let home = std::env::var("HOME").expect("HOME");
        let path = [folder.clone()];
        let found = found.display().to_string();
        let below_home = format!("{home}/absent/helper");
        for (line, expected) in [
            ("helper --profile dev", vec![found.as_str()]),
            ("dangling", vec![dangling.to_str().expect("a name")]),
            ("missing", vec![]),
            ("/a/helper --json ''", vec!["/a/helper"]),
            ("a/helper", vec!["/a/helper"]),
            (r#""/a b/helper" x"#, vec!["/a b/helper", "/a", "/b/helper"]),
            (r"/a\ b/helper", vec!["/a b/helper", "/a", "/b/helper"]),
            (r"'/a'/\h\elper", vec!["/a/helper"]),
            (r#""/a/\"b\"" x"#, vec!["/a/\"b\"", "/a"]),
            ("~/absent/helper", vec![below_home.as_str()]),
            ("/a/python /a/helper.py", vec!["/a/helper.py", "/a/python"]),
            ("/a/helper --config=/a/c", vec!["/a/c", "/a/helper"]),
            ("/a=b/helper", vec!["/a", "/a=b/helper", "/b/helper"]),
            ("/a/helper --cache /tmp", vec!["/a/helper"]),
            ("helper file:///a/b:/a/c", vec![&found, "/a/b", "/a/c"]),
            (
                "helper --role-arn arn:aws:iam::1:role/dev",
                vec![&found, "/role/dev"],
            ),
            ("env KEY=/a/key /a/helper", vec!["/a/helper", "/a/key"]),
            ("sh -c 'exec /a/helper'", vec!["/a/helper"]),
            (r#"sh -c "sh -c 'exec /a/helper'""#, vec!["/a/helper"]),
        ] {
            let files = named_files(line, &path).unwrap_or_else(|| panic!("{line} is read"));
            let mut expected: Vec<PathBuf> = expected.into_iter().map(PathBuf::from).collect();
            expected.sort();
            assert_eq!(files, expected, "{line}");
        }
        for line in [
            "$(echo /a/helper)",
            "`echo /a/helper`",
            "$HOME/helper",
            "/a/helper | /a/jq .x",
            "/a/helper 2>/dev/null",
            "/a/first; /a/second",
            "cd /a && ./helper",
            "/a/*/helper",
            "/a/helpe?",
            "/a/[h]elper",
            "/a/{helper,other}",
            "helper # a note",
            "! helper",
            "~root/helper",
            "KEY=/a/key helper",
            "PATH=/a helper",
            "env -C /a ./helper",
            "env -C /a sh --rcfile=../helper",
            "'/a/helper",
            // another shell reads the word again
            "sh -c 'exec /a/hel$1' x per",
            "sh -c 'cd /a; b/helper'",
            "sh -c 'x `finder`'",
            "sh -c '~root/helper'",
        ] {
            assert_eq!(named_files(line, &path), None, "{line}");
        }
        std::fs::remove_dir_all(folder).expect("remove the folder");
    }
}
