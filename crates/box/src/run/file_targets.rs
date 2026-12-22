//! The startup check of each declared `file` telemetry target against the write grants of every
//! process table.
//!
//! | Finding | Outcome |
//! |---|---|
//! | The destination itself is a symbolic link | Refusal |
//! | A symbolic link on the path is in a folder that a write grant covers | Refusal: the process can change the link |
//! | A write grant covers the file or its folder | `B0219` warning: the process can truncate or replace the records |

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use containment::{Operation, Scope};

use crate::error::{BoxError, ConfigError};
use crate::record::config::filesystem::DirectReach;
use crate::record::config::telemetry::file_destination;
use crate::record::config::{AuthoritySource, Record};
use crate::record::layout::{lies_within, resolved_through_links};
use crate::run::contain::boundary::judge_lists;

/// What an operator does about a symbolic link that Box refuses.
const LINK_ADVICE: &str = "If you made this link, name the file you intend by a path with no \
                           symbolic link. Otherwise, remove the link";

/// The path each declared `file` target of `record` resolves to, keyed by label, after a refusal of
/// each one whose path passes a symbolic link that a process table can change and a warning on
/// `output` of each one that a process table can write.
pub(crate) fn judge(
    record: &Record,
    home: Option<&Path>,
    protected_sources: &[AuthoritySource],
    mut output: impl std::io::Write,
) -> Result<BTreeMap<String, PathBuf>, BoxError> {
    let targets: Vec<(&String, PathBuf)> = record
        .telemetry
        .iter()
        .filter_map(|(label, entry)| Some((label, file_destination(entry, home)?)))
        .collect();
    // The default target lies in the private tree, which no grant reaches.
    let mut judged = BTreeMap::new();
    if targets.is_empty() {
        return Ok(judged);
    }
    let tables = record.process_tables();
    let mut reaches = Vec::new();
    for table in &tables.tables {
        let reach = judge_lists(&table.spec, &table.name, &tables, protected_sources)?;
        reaches.push((table.name.as_str(), reach));
    }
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
        // A change to a link needs a write to its folder, so the folder is what no grant may reach.
        for link in &links {
            let Some(folder) = link.parent() else {
                continue;
            };
            if let Some((table, grant)) = writer(&reaches, folder) {
                return Err(refuse(format!(
                    "{} is a symbolic link on the path of {}, and the {table} process can change it \
                     through its write grant {}. {LINK_ADVICE}",
                    link.display(),
                    destination.display(),
                    grant.display()
                )));
            }
        }
        let folder = resolved.parent().unwrap_or(&resolved);
        if let Some((table, grant)) =
            writer(&reaches, &resolved).or_else(|| writer(&reaches, folder))
        {
            ::diagnostics::diag!(
                into output,
                B0219,
                "[telemetry.{label}] {} lies inside the {table} write grant {}, so that process \
                 can truncate or replace the records; name a destination outside every write grant",
                resolved.display(),
                grant.display()
            )
            .map_err(|source| ConfigError::Disclosure { source })?;
        }
        judged.insert(label.clone(), resolved);
    }
    Ok(judged)
}

/// The first process table, with its grant, whose write grants reach `path` and whose `deny` and
/// `deny_write` entries leave it writable.
fn writer<'a>(reaches: &'a [(&'a str, DirectReach)], path: &Path) -> Option<(&'a str, &'a Path)> {
    reaches.iter().find_map(|(table, reach)| {
        let refused = reach.refusals.iter().any(|refusal| match refusal.scope {
            Scope::Root => lies_within(path, &refusal.path),
            _ => path == refusal.path,
        }) || reach
            .write_protections
            .iter()
            .any(|protected| lies_within(path, protected));
        if refused {
            return None;
        }
        reach
            .grants
            .iter()
            .find(|grant| {
                grant.operation == Operation::Write
                    && match grant.scope {
                        Scope::Root => lies_within(path, &grant.resolved),
                        _ => path == grant.resolved,
                    }
            })
            .map(|grant| (*table, grant.resolved.as_path()))
    })
}
