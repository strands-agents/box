//! The files that a run starts or reads, and what a box could write.

use std::collections::{BTreeMap, BTreeSet};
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
    /// Whether it sets what the box can reach and came with a profile file that runs by its path.
    pub by_path: bool,
}

impl Used<'_> {
    /// The settings `file`, which can have come with a profile file in the folder `cloned`.
    pub fn settings(file: PathBuf, cloned: Option<&Path>) -> Self {
        let by_path = cloned.is_some_and(|folder| within(&resolved(&file), folder));
        Self {
            by_path,
            ..file.into()
        }
    }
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
/// each script of an imported hook, and each file that a command names as an argument. The same for
/// `arguments`, which follow `--`, and the values of variables, but for a file that the grants `own` of
/// the run's box let it write.
pub fn used_files(
    mut profile: Resolved,
    arguments: &[String],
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
    let is_own = |file: &Path| {
        let places = places(file);
        own.iter().any(|grants| grants.cover(&places))
    };
    let mut values = arguments.to_vec();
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
        for file in argument_files(&reach.arguments, workspace, home) {
            let own = is_own(&file);
            used.push(Used { own, ..file.into() });
        }
        values.append(&mut reach.variables);
    }
    let files = argument_files(&values, workspace, home).into_iter();
    used.extend(files.filter(|file| !is_own(file)).map(Used::from));
    used
}

/// The files that need an answer before a run starts.
#[derive(Debug, Clone)]
pub struct SharedFiles {
    /// The profile of the run.
    pub profile: String,
    /// Why each file needs an answer, one line for each.
    pub text: String,
    /// Whether `--no-ask` runs the files with no answer.
    pub no_ask_runs: bool,
    /// What to keep on a yes: the real path of each file, with the SHA-256 of each version.
    pub answers: BTreeMap<String, BTreeSet<String>>,
}
