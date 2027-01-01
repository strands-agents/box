//! The files that a `credential_process` line names.
//!
//! Box runs the line through `/bin/sh`, and accepts only a line that no shell reads in another way than
//! [`words`] does.

use std::path::{Path, PathBuf};

/// Each character that a shell gives a meaning of its own, beside quotes and `\`. A `#` only hides words
/// from the shell, so [`words`] gives those too.
const SYNTAX: &str = "|&;<>()$`*?[{!";

/// Each file that `line` can start or open for a helper that starts in `/` with the folders of
/// `search_path`, or `None` when the line is more than a program with its arguments.
///
/// A word that is no program, such as `--profile`, adds a file only when a folder of `search_path`
/// holds that name. A path counts whatever is there, because a file can appear or replace a folder later.
pub(super) fn named_files(line: &str, search_path: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let mut files = Vec::new();
    for name in names(line)? {
        if let Some(below) = name.strip_prefix("~/") {
            let below = below.trim_start_matches('/');
            files.push(Path::new(&std::env::var_os("HOME")?).join(below));
        } else if name.contains('/') {
            files.push(Path::new("/").join(name));
        } else if !name.is_empty() {
            let found = search_path.iter().map(|folder| folder.join(&name));
            files.extend(found.filter(|file| file.symlink_metadata().is_ok()));
        }
    }
    files.sort();
    files.dedup();
    Some(files)
}

/// The program of `line` when no folder of `search_path` holds it and one of `left_out` does, with that
/// folder and the reason beside it.
pub(super) fn found_only_in<'a>(
    line: &str,
    search_path: &[PathBuf],
    left_out: &'a [(PathBuf, String)],
) -> Option<(String, &'a (PathBuf, String))> {
    let program = words(line)?.into_iter().next()?;
    let holds = |folder: &PathBuf| !program.contains('/') && folder.join(&program).is_file();
    if search_path.iter().any(holds) {
        return None;
    }
    let found = left_out.iter().find(|(folder, _)| holds(folder))?;
    Some((program, found))
}

/// Each part of `line` that can name a file: a whole word, a path after `=` or an option, each word of a
/// line inside a word, as in `sh -c 'exec /a/file'`, and what `=` or `:` separates, as in
/// `file:///a/file`. A line that sets a variable before the program, or `PATH` anywhere, gives `None`.
fn names(line: &str) -> Option<Vec<String>> {
    let mut words = words(line)?;
    let before_equals = words.first().and_then(|word| word.split_once('='));
    let sets_variable = before_equals.is_some_and(|(name, _)| !name.contains('/'));
    let is_unknown = |name: &str| {
        let other_home = name.starts_with('~') && name != "~" && !name.starts_with("~/");
        name.starts_with("./") || name.starts_with("../") || other_home
    };
    let mut names = Vec::new();
    while let Some(word) = words.pop() {
        if sets_variable || word.starts_with("PATH=") {
            return None;
        }
        names.extend(
            word.split([' ', '\t', '"', '\'', '\\', '=', ':'])
                .map(String::from),
        );
        // a path can hold a space
        match word.find('/').map(|at| word.split_at(at)) {
            Some(("" | "~", _)) => names.push(word.clone()),
            Some((before, path)) if before.starts_with('-') || before.ends_with('=') => {
                names.push(path.to_string());
            }
            _ => {}
        }
        if word.contains([' ', '\t', '"', '\'', '\\']) {
            words.extend(self::words(&word).unwrap_or_default());
        }
    }
    (!names.iter().any(|name| is_unknown(name))).then_some(names)
}

/// The words of `line`, or `None` when it holds shell syntax, also inside quotes, where another shell can
/// read it.
fn words(line: &str) -> Option<Vec<String>> {
    // shells differ on any other blank
    let is_syntax =
        |next: char| SYNTAX.contains(next) || next.is_whitespace() && !matches!(next, ' ' | '\t');
    if line.contains(is_syntax) {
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
            (None, ' ' | '\t') => words.extend(word.take()),
            (None, '\\') => word.get_or_insert_default().extend(rest.next()),
            (Some('"'), '\\') if matches!(rest.peek(), Some('"' | '\\')) => {
                word.get_or_insert_default().extend(rest.next());
            }
            _ => word.get_or_insert_default().push(next),
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::test_env::{EnvRestore, lock_env};

    /// A line gives each file that one of its words names: by a full path, `~/`, from the folders of
    /// `PATH`, after an `=` or a `:`, and inside a quoted word. A line that is more than a program with its
    /// arguments gives none.
    #[test]
    fn a_line_gives_each_file_that_its_words_name() {
        let _environment = lock_env();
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
            (r#""/a/\"b\"" x"#, vec!["/a/\"b\"", "/a", "/a/b"]),
            ("~/absent/helper", vec![below_home.as_str()]),
            ("~//absent/helper", vec![below_home.as_str()]),
            ("/a/python /a/helper.py", vec!["/a/helper.py", "/a/python"]),
            ("/a/helper --config=/a/c", vec!["/a/c", "/a/helper"]),
            ("/a=b/helper", vec!["/a", "/a=b/helper", "/b/helper"]),
            ("/a/helper --cache /tmp", vec!["/a/helper", "/tmp"]),
            ("helper file:///a/b:/a/c", vec![&found, "/a/b", "/a/c"]),
            (
                "helper --role-arn arn:aws:iam::1:role/dev",
                vec![&found, "/role/dev"],
            ),
            ("env KEY=/a/key /a/helper", vec!["/a/helper", "/a/key"]),
            (
                "helper --url https://a.test/start#/",
                vec![&found, "/a.test/start#/"],
            ),
            ("/a/helper # not /a/other", vec!["/a/helper", "/a/other"]),
            ("sh -c 'exec /a/helper'", vec!["/a/helper"]),
            (r#"sh -c "sh -c 'exec /a/helper'""#, vec!["/a/helper"]),
            (
                r#"/a/helper --config="/b c/d""#,
                vec!["/a/helper", "/b", "/b c/d", "/c/d"],
            ),
            ("/a/helper -c/b", vec!["/a/helper", "/b", "/-c/b"]),
            (
                r#"sh -c 'exec "/b c/helper"'"#,
                vec!["/b", "/b c/helper", "/c/helper"],
            ),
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
            "! helper",
            "~root/helper",
            "KEY=/a/key helper",
            "PATH=/a helper",
            "env PATH=/a helper",
            "sh -c 'PATH=/a helper'",
            "/a/b\u{a0}c/helper",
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

    /// Each file that `sh` really runs for a line of these pieces is one that Box read in the line before
    /// the file was there.
    #[test]
    fn a_line_runs_only_files_that_box_reads_in_it() {
        let _environment = lock_env();
        let _home = EnvRestore::capture(&["HOME"]);
        let home = std::env::temp_dir().join(format!("box-helper-home-{}", std::process::id()));
        // SAFETY: the lock keeps each other test away from the environment.
        unsafe { std::env::set_var("HOME", &home) };
        let program = home.join("o p/echo");
        std::fs::create_dir_all(home.join("o p")).expect("a folder of the home");
        let mut ran = 0;
        for start in ["", "/usr/bin/env "] {
            for folder in ["@/", "~//"] {
                for name in ["o\\ p/echo", "'o p/echo'", "\"o p/echo\""] {
                    let line = format!("{start}{folder}{name}");
                    let line = line.replace('@', &home.display().to_string());
                    let files = named_files(&line, &[]).unwrap_or_else(|| panic!("{line} is read"));
                    std::os::unix::fs::symlink("/bin/echo", &program).expect("a program");
                    let mut shell = std::process::Command::new("/bin/sh");
                    let output = shell.args(["-c", &line]).current_dir("/").output();
                    std::fs::remove_file(&program).expect("no program");
                    if !output.expect("a shell").stdout.is_empty() {
                        assert!(files.contains(&program), "{line}: {files:?}");
                        ran += 1;
                    }
                }
            }
        }
        std::fs::remove_dir_all(home).expect("remove the home");
        assert!(ran == 12, "{ran} lines ran a program");
    }
}
