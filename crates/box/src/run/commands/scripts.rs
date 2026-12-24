//! The files that a process runs beside its program: each file that a later element of `command` names,
//! and each interpreter in a `#!` line.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::run::contain::executable::shebang_interpreter_chain;

/// Each file that an element of `arguments` names, in a process with `home` that starts in `folder`.
pub(super) fn named_files(arguments: &[String], home: &Path, folder: &Path) -> Vec<PathBuf> {
    let named = arguments.iter().flat_map(|argument| {
        let value = argument.split_once('=').map(|(_, value)| value);
        std::iter::once(argument.as_str()).chain(value)
    });
    named
        .map(|name| match name.strip_prefix("~/") {
            Some(below) => home.join(below),
            None => folder.join(name),
        })
        .filter(|file| file.is_file())
        .collect()
}

/// Each interpreter in a `#!` line of one of `files`, and of those in turn.
pub(super) fn interpreters<'a>(
    files: impl IntoIterator<Item = &'a PathBuf>,
    search_path: &OsStr,
) -> Vec<PathBuf> {
    let files = files.into_iter();
    files
        .flat_map(|file| shebang_interpreter_chain(file, search_path))
        .collect()
}
