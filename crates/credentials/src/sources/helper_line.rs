//! The files that a `credential_process` line names, read as `/bin/sh` reads the line.
//!
//! | Step | Owner |
//! |---|---|
//! | Split the line, and each line inside it, into words | [`all_words`] |
//! | Find the file that each word can name | [`named_files`] |
//! | Find a name that the search path holds only in a folder that is left out | [`found_only_in`] |

use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::str::Chars;

/// The characters that make a word a line of its own once a shell reads it again.
const SYNTAX: &str = "|&;<>()$`'\"\\";

/// How many lines can sit inside each other, because the value of a variable can hold its own name.
const DEEPEST: usize = 8;

/// Each file that `line` can start or open for a helper that starts in `/` with the folders of
/// `search_path`, or `None` when only a shell can tell which files these are.
///
/// A word that is no program, such as `--profile`, adds a file only when a folder of `search_path`
/// holds that name.
pub(super) fn named_files(line: &str, search_path: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let named = all_words(line)?;
    let mut files = Vec::new();
    // `--config=/a/file`, `NAME=/a/file:/b/file`, and `file:///a/file`; a full path can hold both signs too
    let full_paths = named.iter().filter(|word| is_full_path(word));
    let parts = named.iter().flat_map(|word| word.split(['=', ':']));
    for name in full_paths.map(String::as_str).chain(parts) {
        if is_below_an_unknown_folder(name) {
            return None;
        }
        if name.contains('/') {
            let file = match name.strip_prefix("~/") {
                Some(below) => Path::new(&value(line, "HOME")?).join(below),
                None => Path::new("/").join(name),
            };
            if is_pattern(&file) {
                return None;
            }
            files.push(file);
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
    all_words(line)?
        .into_iter()
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .filter(|name| !search_path.iter().any(|folder| holds(folder, name)))
        .find_map(|name| {
            let found = left_out.iter().find(|(folder, _)| holds(folder, &name))?;
            Some((name, found))
        })
}

fn is_full_path(word: &str) -> bool {
    word.starts_with('/') || word.starts_with("~/")
}

/// Whether `file` can be a pattern for the files of a folder that exists.
///
/// The text of an address for `sed` or `awk`, such as `/key.*/`, starts with no such folder.
fn is_pattern(file: &Path) -> bool {
    let name = file.to_string_lossy();
    let before = name.split_once(['*', '?', '[', '{']);
    let folder = before.and_then(|(before, _)| before.rsplit_once('/'));
    folder.is_some_and(|(folder, _)| !folder.is_empty() && Path::new(folder).is_dir())
}

/// Whether `name` starts with `./`, with `../`, or with the home of another user.
fn is_below_an_unknown_folder(name: &str) -> bool {
    let other_home = name.starts_with('~') && name != "~" && !name.starts_with("~/");
    name.starts_with("./") || name.starts_with("../") || other_home
}

fn is_syntax(next: char) -> bool {
    next.is_whitespace() || SYNTAX.contains(next)
}

/// The words of `line` and of each line inside it, or `None` when only a shell can read one of them.
fn all_words(line: &str) -> Option<Vec<String>> {
    if named_in(line, "PATH").next().is_some() {
        return None;
    }
    let mut all = Vec::new();
    add_words(line, line, 0, &mut all)?;
    Some(all)
}

/// Add to `all` the words of `text`, and of each word that `sh -c` can read as a line of its own.
///
/// `text` is `line` itself at `depth` 0, and a part of it below that.
fn add_words(text: &str, line: &str, depth: usize, all: &mut Vec<String>) -> Option<()> {
    if depth > DEEPEST {
        return None;
    }
    for word in words(text, line, depth == 0)? {
        if word == "cd" || word == "pushd" {
            return None;
        }
        let is_line = word.contains(is_syntax);
        if is_line && word != text {
            add_words(&word, line, depth + 1, all)?;
        }
        if !is_line || is_full_path(&word) {
            all.push(word);
        }
    }
    // text for another program can end a path where a shell reads on, as in `["/a file","b"]`
    if depth > 0 {
        let quoted = text.split(['"', '\'']).filter(|part| is_full_path(part));
        all.extend(text.split(is_syntax).chain(quoted).map(String::from));
    }
    Some(())
}

/// The words of `text`, or `None` when only a shell can read one of them.
///
/// Text that is not `certain` to be a shell line can be a filter for `jq`. So a command substitution or an
/// unknown variable counts there only where it touches a path or gives the name of a program.
fn words(text: &str, line: &str, certain: bool) -> Option<Vec<String>> {
    let mut words = vec![String::new()];
    let mut command_start = 0;
    let mut quote = None;
    let mut in_backquotes = false;
    let mut rest = text.chars().peekable();
    while let Some(next) = rest.next() {
        // no word before this one names the program of the command
        let names_program = words[command_start..].iter().rev().skip(1).all(|word| {
            word.is_empty()
                || word.contains('=')
                || ["exec", "eval", "env"].contains(&word.as_str())
        });
        let word = words.last_mut()?;
        match (quote, next) {
            (Some(open), _) if next == open => quote = None,
            (Some('\''), _) => word.push(next),
            (None, '\'' | '"') => quote = Some(next),
            (Some(_), '\\') if !matches!(rest.peek(), Some('$' | '`' | '"' | '\\')) => {
                word.push(next);
            }
            (_, '\\') => word.extend(rest.next()),
            (_, '`') if in_backquotes => in_backquotes = false,
            (_, '$' | '`') => {
                in_backquotes = next == '`';
                let known = match next {
                    '$' => variable(&mut rest, line)?,
                    _ => None,
                };
                let substitutes = in_backquotes || rest.peek() == Some(&'(');
                let before = word.rsplit('=').next()?;
                let after: String = rest.clone().collect();
                let after = if substitutes {
                    after_substitution(next, &after)
                } else {
                    &after
                };
                let touches_a_path = if before.is_empty() {
                    after
                        .trim_start_matches(['"', '\''])
                        .starts_with(['/', '$'])
                } else {
                    is_full_path(before) && before.rsplit(is_syntax).next()?.contains('/')
                };
                match known {
                    Some(value) => word.push_str(&value),
                    None if certain || touches_a_path => return None,
                    None if substitutes && names_program && word.is_empty() => return None,
                    None => {}
                }
            }
            (None, '*' | '?') if certain => return None,
            // alone, it is the `[` command
            (None, '[') if certain && !word.is_empty() => return None,
            // `{one,two}`; alone, it opens a group of commands
            (None, '{') if certain && rest.peek().is_some_and(|next| !next.is_whitespace()) => {
                return None;
            }
            (None, _) if next.is_whitespace() || "|&;<>()".contains(next) => {
                words.push(String::new());
                if "|&;(".contains(next) {
                    command_start = words.len() - 1;
                }
            }
            _ => word.push(next),
        }
    }
    Some(words)
}

/// What follows the command substitution that `sign` opens, where `rest` starts after that sign.
fn after_substitution(sign: char, rest: &str) -> &str {
    let mut open = 0;
    let end = rest.find(|next| {
        open += i32::from(next == '(') - i32::from(next == ')');
        if sign == '`' { next == '`' } else { open == 0 }
    });
    end.map_or("", |end| &rest[end + 1..])
}

/// The text that a shell puts for the `$` before `rest`, with `Some(None)` when Box can't know it, or
/// `None` when it is a `${…}` form other than `${NAME}` or a variable that the line gives a value.
fn variable(rest: &mut Peekable<Chars<'_>>, line: &str) -> Option<Option<String>> {
    let braced = rest.next_if_eq(&'{').is_some();
    let mut name = String::new();
    while let Some(next) = rest.next_if(|next| is_of_a_name(*next)) {
        name.push(next);
    }
    if braced {
        rest.next_if_eq(&'}')?;
    }
    // `$(…)`, `$@`, and the like; before any other character, a `$` is no variable, as in `s/ *$//`
    if name.is_empty() {
        let special = rest.peek().is_some_and(|next| "(@*#?-$!".contains(*next));
        return Some((!special).then(String::new));
    }
    let value = value(line, &name);
    let given = named_in(line, &name).any(|after| after.starts_with('='));
    (value.is_some() || !given).then_some(value)
}

/// The value of the variable `name`, or `None` when it has none or `line` can change it.
fn value(line: &str, name: &str) -> Option<String> {
    let kept = named_in(line, name).next().is_none();
    kept.then(|| std::env::var(name).ok()).flatten()
}

/// What follows each place where `line` can set the variable `name`: `NAME=…`, `read NAME`, or
/// `for NAME in`, but not `$NAME`, or `.NAME` in a filter for `jq`.
fn named_in<'a>(line: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    line.match_indices(name).filter_map(move |(at, _)| {
        let (before, after) = (&line[..at], &line[at + name.len()..]);
        let whole = !before.ends_with(is_of_a_name) && !after.starts_with(is_of_a_name);
        (whole && !before.ends_with(['$', '.']) && !before.ends_with("${")).then_some(after)
    })
}

fn is_of_a_name(next: char) -> bool {
    next.is_ascii_alphanumeric() || next == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell line gives each file that one of its words names: by a full path, `~/`, or a variable,
    /// from the folders of `PATH`, after an `=`, and in each line that another word holds. A line that
    /// only a shell can read gives none.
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
            (
                r#""${HOME}/absent/helper""#,
                vec![below_home.clone().into()],
            ),
            (
                "MY_HOME=/a $HOME/absent/helper",
                vec![below_home.clone().into(), "/a".into()],
            ),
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
            (
                "LIBRARIES=/a/one:/a/two helper file:///a/three",
                vec![
                    found.clone(),
                    "/a/one".into(),
                    "/a/two".into(),
                    "/a/three".into(),
                ],
            ),
            (
                r#""/a/b's c/helper" x"#,
                vec![
                    "/a/b's c/helper".into(),
                    "/a/b".into(),
                    "/a/bs".into(),
                    "/a/bs c/helper".into(),
                    "/c/helper".into(),
                ],
            ),
            (
                "helper --role-arn arn:aws:iam::1:role/dev",
                vec![found.clone(), "/role/dev".into()],
            ),
            // a line inside a word, at each depth
            ("sh -c 'x;/a/helper'", vec!["/a/helper".into()]),
            (
                r#"sh -c "sh -c 'exec /a/helper'""#,
                vec!["/a/helper".into()],
            ),
            ("sh -c 'exec /a/helper $(echo x)'", vec!["/a/helper".into()]),
            ("sh -c 'exec /a/helper `echo x`'", vec!["/a/helper".into()]),
            (
                r#"sh -c '"/a b/helper" $(echo x)'"#,
                vec!["/a b/helper".into(), "/a".into(), "/b/helper".into()],
            ),
            (
                r#"python3 -c 'run("/a b/helper","x")'"#,
                vec![
                    "/a".into(),
                    "/a b/helper".into(),
                    "/a b/helper,x".into(),
                    "/b/helper".into(),
                    "/b/helper,x".into(),
                ],
            ),
        ] {
            let files = named_files(line, &path).unwrap_or_else(|| panic!("{line} is read"));
            let mut expected: Vec<PathBuf> = expected;
            expected.sort();
            assert_eq!(files, expected, "{line}");
        }
        // a filter or a pattern for another program stops no box
        for line in [
            r#"helper | jq --arg y x '{y:$y,arn:"role/\($y)/\(.z)"}'"#,
            r#"helper | sed 's/ *$//' | awk '/Key/{gsub(/"/,"");print $2,$3}'"#,
            r#"sh -c 'helper | jq "{x: .y}"'"#,
            "helper | jq --arg y x '.y=$y'",
            r#"sh -c 'jq -n --arg k "$(pass show id)" "{k:\$k}"'"#,
            r#"sh -c 'helper --id "$(sed -n "s/^id=\(.*\)/\1/p" ~/.keys)" --key "${BOX_TEST_UNSET}"'"#,
            "sh -c 'KEY=$(cat /k/id) helper --id `cat /k/id`'",
            r#"sh -c 'curl "https://a.example/$(whoami)/dev?x=y"'"#,
            r"sh -c 'helper | sed -n /\[dev\]/,/x*/p'",
            r#"helper | awk '/^[Kk]ey.*=/{print $3,$4} /id$/{print}'"#,
        ] {
            assert!(named_files(line, &path).is_some(), "{line}");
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
            r"/a\ b/*/helper",
            "helper $BOX_TEST_UNSET",
            "D=/a; $D/helper",
            "D=/a sh -c '$D/helper'",
            "for HOME in /a; do $HOME/helper; done",
            "HOME=/a sh -c '~/helper'",
            "PATH=/a helper",
            "cd /a && ./helper",
            "sh -c 'cd /a; b/helper'",
            "env -C /a ./helper",
            "env -C /a sh --rcfile=../helper",
            "sh -c 'D=/a/hel; $D\"per\"'",
            "sh -c '$1/helper' x /a",
            "sh -c '\"$1\"/helper' x /a",
            "sh -c '$1$2' x /a/ helper",
            "sh -c '/a/$1' x helper",
            "sh -c 'x $(echo /a)/helper'",
            "sh -c 'x `finder`/helper'",
            "sh -c '${HOME:-/a}/helper'",
            "sh -c 'helper --config=/a/$1' x y",
            "sh -c 'x; $(finder) y'",
            "sh -c 'env $(finder) y'",
            "sh -c 'eval \"$(settings)\"; helper'",
            "sh -c 'KEY=x exec \"`finder`\" y'",
            "sh -c 'pushd /a; b/helper'",
        ] {
            assert_eq!(named_files(line, &path), None, "{line}");
        }
        for pattern in ["*/helper", "{a,b}/helper", "hel?er", "h[e]lper"] {
            let line = format!("sh -c '{}/{pattern}'", folder.display());
            assert_eq!(named_files(&line, &path), None, "{line}");
        }
        let too_deep = (0..=DEEPEST).fold("x y".to_string(), |line, _| format!("sh -c {line:?}"));
        assert_eq!(named_files(&too_deep, &path), None);
        std::fs::remove_dir_all(folder).expect("remove the folder");
    }
}
