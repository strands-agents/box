//! The startup check of each declared `file` telemetry target against the write grants of every
//! process table.
//!
//! | Finding | Outcome |
//! |---|---|
//! | The destination itself is a symbolic link | Refusal |
//! | A symbolic link on the path is in a folder that a write grant covers | Refusal: the process can change the link |
//! | A write grant covers the file or its folder | `B0219` warning: the process can truncate or replace the records |
//! | A write grant covers the folder of the file | The open refuses a file that is not a regular file |

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::{BoxError, ConfigError};
use crate::record::config::filesystem::{
    write_grant_that_changes, write_grant_that_covers, write_reach,
};
use crate::record::config::telemetry::file_destination;
use crate::record::config::{AuthoritySource, Record};
use crate::record::layout::{canonical, resolved_through_links};

/// What an operator does about a symbolic link that Box refuses.
const LINK_ADVICE: &str = "If you made this link, name the file you intend by a path with no \
                           symbolic link. Otherwise, remove the link";

/// One declared `file` target as the run checked it.
#[derive(Debug, Clone)]
pub(crate) struct CheckedFile {
    /// The path that the destination resolves to.
    pub(crate) path: PathBuf,
    /// The process that can write the folder of `path`, and its write grant.
    pub(crate) replacer: Option<(String, PathBuf)>,
}

/// Each declared `file` target of `record` as checked, keyed by label, after a refusal of each one
/// whose path passes a symbolic link that a process table can change and a warning on
/// `output` of each one that a process table can write.
pub(crate) fn judge(
    record: &Record,
    home: &Path,
    protected_sources: &[AuthoritySource],
    mut output: impl std::io::Write,
) -> Result<BTreeMap<String, CheckedFile>, BoxError> {
    let targets: Vec<(&String, PathBuf)> = record
        .telemetry
        .iter()
        .filter_map(|(label, entry)| Some((label, file_destination(entry, Some(home))?)))
        .collect();
    // The default target lies in the private tree, which no grant reaches.
    let mut judged = BTreeMap::new();
    if targets.is_empty() {
        return Ok(judged);
    }
    // This check refuses a link and no filesystem entry. A later step judges each entry, after Box
    // has made the folder of the records and opened them, so a refusal there is recorded.
    let operator_home = canonical(home);
    let authority_directories: Vec<PathBuf> = protected_sources
        .iter()
        .filter_map(|source| source.path().parent().map(Path::to_path_buf))
        .collect();
    let tables = record.process_tables();
    let reaches: Vec<_> = tables
        .tables
        .iter()
        .map(|table| {
            let lists = &table.spec.filesystem;
            let reach = write_reach(lists, &operator_home, &authority_directories);
            (table.name.as_str(), reach)
        })
        .collect();
    for (label, destination) in targets {
        let refuse = |reason: String| -> BoxError {
            ConfigError::Telemetry {
                name: label.clone(),
                reason,
            }
            .into()
        };
        if std::fs::symlink_metadata(&destination).is_ok_and(|metadata| metadata.is_symlink()) {
            return Err(refuse(format!(
                "{} is a symbolic link, and a file destination must name the file itself. \
                 {LINK_ADVICE}",
                destination.display()
            )));
        }
        let (resolved, links) = resolved_through_links(&destination).map_err(|source| {
            refuse(format!(
                "{} cannot be resolved: {source}",
                destination.display()
            ))
        })?;
        for link in &links {
            let writer = reaches.iter().find_map(|(table, reach)| {
                write_grant_that_changes(reach, link).map(|grant| (table, grant))
            });
            if let Some((table, grant)) = writer {
                return Err(refuse(format!(
                    "{} is a symbolic link on the path of {}, and the {table} process can change it \
                     through its write grant {}. {LINK_ADVICE}",
                    link.display(),
                    destination.display(),
                    grant.resolved.display()
                )));
            }
        }
        let writer = reaches.iter().find_map(|(table, reach)| {
            write_grant_that_covers(reach, &resolved).map(|grant| (table, grant))
        });
        if let Some((table, grant)) = writer {
            ::diagnostics::diag!(
                into output,
                B0219,
                "[telemetry.{label}] {} lies inside the {table} write grant {}, so that process \
                 can truncate or replace the records; name a destination outside every write grant",
                resolved.display(),
                grant.resolved.display()
            )
            .map_err(|source| ConfigError::Disclosure { source })?;
        }
        // The folder alone decides here, so a `deny` entry on the file does not exempt it. That can
        // refuse a special file that the process did not make, which is the safe side.
        let replacer = reaches.iter().find_map(|(table, reach)| {
            write_grant_that_changes(reach, &resolved)
                .map(|grant| (table.to_string(), grant.resolved.clone()))
        });
        judged.insert(
            label.clone(),
            CheckedFile {
                path: resolved,
                replacer,
            },
        );
    }
    Ok(judged)
}
