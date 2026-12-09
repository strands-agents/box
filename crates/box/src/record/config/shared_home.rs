//! Read-only settings directories shared by an agent and its local programs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use containment::{ContainmentConfig, Operation};

use super::Record;
use super::filesystem::DirectReach;
use super::process::ProcessSpec;
use crate::error::{BoxError, ConfigError};
use crate::record::layout::{disk_identity, lies_within, resolved_through_links};

type Identity = (u64, u64);

#[derive(Debug, Default)]
pub(crate) struct SharedHomes(Vec<Profile>);

#[derive(Debug)]
struct Profile {
    root: PathBuf,
    /// Keep the approved directory alive through the run so its inode cannot be reused.
    directory: File,
    tables: Vec<String>,
    /// The operator's authored names, including symbolic links in their ancestors.
    names: BTreeMap<PathBuf, Identity>,
    /// Entries whose replacement would redirect an authored home to another directory.
    links: BTreeSet<PathBuf>,
    /// All directory and file identities, including descendants reachable by another mount name.
    entries: Inventory,
}

impl SharedHomes {
    pub(crate) fn load(record: &Record, operator: &Path) -> Result<Self, ConfigError> {
        let mut homes = Self::default();
        if !record.experimental_features.inherit_agent_home {
            return Ok(homes);
        }
        let Some(agent) = &record.agent else {
            return Ok(homes);
        };
        let agent_home = agent.home().path(operator);
        if same_directory(agent_home, operator) {
            return Ok(homes);
        }
        let agent_resolved =
            crate::record::layout::resolved_to_its_deepest_existing_ancestor(agent_home);
        let mut selected: BTreeMap<PathBuf, (Vec<String>, BTreeSet<PathBuf>)> = BTreeMap::new();
        let tools = record.tool.iter().map(|(name, spec)| ("tool", name, spec));
        let servers = record
            .contained_mcp
            .iter()
            .map(|(name, server)| ("mcp", name, &server.spec));
        for (kind, name, spec) in tools.chain(servers) {
            let home = record.local_home(spec).path(operator);
            if same_directory(home, operator) {
                continue;
            }
            let resolved = crate::record::layout::resolved_to_its_deepest_existing_ancestor(home);
            if !lies_within(&resolved, &agent_resolved) {
                continue;
            }
            let table = format!("[{kind}.{}]", super::grammar::key_segment(name));
            let names = selected.entry(resolved).or_default();
            names.0.push(table);
            names.1.insert(home.to_owned());
            names.1.insert(agent_home.to_owned());
        }
        for (root, (tables, names)) in selected {
            let profile =
                Profile::open(&root, &tables, names).map_err(|err| ConfigError::Filesystem {
                    table: tables[0].clone(),
                    entry: root.display().to_string(),
                    reason: format!("cannot protect the shared settings directory: {err}"),
                })?;
            homes.0.push(profile);
        }
        Ok(homes)
    }

    pub(crate) fn disclosures(&self) -> impl Iterator<Item = (&Path, &[String])> {
        self.0
            .iter()
            .map(|p| (p.root.as_path(), p.tables.as_slice()))
    }

    pub(crate) fn verify(&self) -> Result<(), ConfigError> {
        for p in &self.0 {
            p.verify()?;
        }
        Ok(())
    }

    pub(crate) fn validate_reach(
        &self,
        table: &str,
        spec: &ProcessSpec,
        reach: &DirectReach,
    ) -> Result<(), ConfigError> {
        if self.0.is_empty() {
            return Ok(());
        }
        // A received mount can introduce a writable name for a previously inspected file at any time.
        if let Some(mount) = spec.filesystem.receive_mounts.first() {
            return Err(self.0[0].refusal(
                table,
                mount,
                "receive_mounts can introduce writable aliases after startup",
            ));
        }
        for p in &self.0 {
            for grant in reach
                .grants
                .iter()
                .filter(|g| g.operation == Operation::Write)
            {
                if p.overlaps(&grant.resolved)
                    || p.overlaps(&grant.lexical)
                    || crate::run::commands::contains_protected_identity(
                        &grant.resolved,
                        &p.entries.identities,
                    )
                    .map_err(|err| {
                        p.refusal(
                            table,
                            &grant.resolved,
                            &format!("cannot inspect {} grant: {err}", grant.kind.key()),
                        )
                    })?
                {
                    return Err(p.refusal(table, Path::new(&grant.authored), grant.kind.key()));
                }
            }
            for (path, operation, _) in containment::os_minimum_cells() {
                if operation == Operation::Write && p.overlaps(&path) {
                    return Err(p.refusal(
                        table,
                        &path,
                        "operating system runtime write permission",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Subtract write and hard-link operations on macOS; Linux grants separate, disjoint mount trees.
    pub(crate) fn protect(&self, config: ContainmentConfig) -> Result<ContainmentConfig, BoxError> {
        #[cfg(target_os = "macos")]
        let config = self
            .0
            .iter()
            .try_fold(config, |config, p| config.deny_tree_mutation(&p.root))?;
        Ok(config)
    }

    /// The settings directory a mediated mutation could change, or whose identity can no longer be verified.
    pub(crate) fn mutation_refusal(&self, named: &Path) -> Option<String> {
        self.0.iter().find_map(|p| {
            if let Err(error) = p.verify() {
                return Some(error.to_string());
            }
            // A directory rename or recursive deletion can move a second mount name for a
            // protected descendant without naming that descendant directly.
            if !p.overlaps(named) {
                match crate::run::commands::contains_protected_identity(named, &p.entries.identities) {
                    Ok(false) => return None,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
                    Err(error) => return Some(format!(
                        "cannot check {} for an alias of the shared settings directory {}: {error}",
                        named.display(), p.root.display()
                    )),
                    Ok(true) => {}
                }
            }
            Some(format!(
                "would change the read-only settings directory {} shared by {}",
                p.root.display(), p.tables.join(", ")
            ))
        })
    }
}

impl Profile {
    fn open(root: &Path, tables: &[String], names: BTreeSet<PathBuf>) -> io::Result<Self> {
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)?;
        let entries = inventory(root)?;
        let mut links = BTreeSet::new();
        let names = names
            .into_iter()
            .map(|name| {
                let metadata = fs::metadata(&name)?;
                let (_, through) = resolved_through_links(&name)?;
                links.extend(through);
                Ok((name, (metadata.dev(), metadata.ino())))
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            root: root.to_owned(),
            directory,
            tables: tables.to_vec(),
            names,
            links,
            entries,
        })
    }

    fn refusal(&self, table: &str, path: &Path, grant: &str) -> ConfigError {
        ConfigError::Filesystem {
            table: table.to_owned(),
            entry: path.display().to_string(),
            reason: format!(
                "{grant} conflicts with the read-only settings directory {} shared by {}",
                self.root.display(),
                self.tables.join(", ")
            ),
        }
    }

    fn verify(&self) -> Result<(), ConfigError> {
        let id = self.directory.metadata().ok().map(|m| (m.dev(), m.ino()));
        if id.is_none()
            || id != disk_identity(&self.root)
            || self
                .names
                .iter()
                .any(|(name, id)| disk_identity(name) != Some(*id))
            || self.entries.directories.iter().any(|(path, stamp)| {
                fs::symlink_metadata(path).map_or(true, |m| *stamp != directory_stamp(&m))
            })
        {
            return Err(self.refusal(
                &self.tables[0],
                &self.root,
                "settings directory entries or their identities changed after startup",
            ));
        }
        Ok(())
    }

    fn overlaps(&self, path: &Path) -> bool {
        lies_within(path, &self.root)
            || lies_within(&self.root, path)
            || path
                .ancestors()
                .filter_map(disk_identity)
                .any(|id| self.entries.identities.contains(&id))
            || self
                .names
                .keys()
                .chain(&self.links)
                .any(|name| name.starts_with(path))
    }
}

fn same_directory(a: &Path, b: &Path) -> bool {
    a == b || disk_identity(a).is_some_and(|id| disk_identity(b) == Some(id))
}

/// Inventory the trusted directory once; every hard link to a settings file must be accounted for within it.
fn inventory(root: &Path) -> io::Result<Inventory> {
    let mut entries = Inventory::default();
    let mut links = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        let id = (metadata.dev(), metadata.ino());
        if metadata.is_dir() {
            if !entries.identities.insert(id) {
                return Err(io::Error::other(format!(
                    "directory {} has another mount name in the profile",
                    path.display()
                )));
            }
            entries
                .directories
                .push((path.clone(), directory_stamp(&metadata)));
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            entries.identities.insert(id);
            if metadata.nlink() > 1 {
                let (count, _, _) = links.entry(id).or_insert((0_u64, metadata.nlink(), path));
                *count += 1;
            }
        } else if metadata.is_symlink() {
            if !lies_within(&path.canonicalize()?, root) {
                return Err(io::Error::other(format!(
                    "symbolic link {} points outside the shared settings directory",
                    path.display()
                )));
            }
        } else {
            return Err(io::Error::other(format!(
                "{} must be a regular settings file or directory",
                path.display()
            )));
        }
    }
    for (_, (count, total, path)) in links {
        if count != total {
            return Err(io::Error::other(format!(
                "{} has a hard link outside the shared settings directory",
                path.display()
            )));
        }
    }
    Ok(entries)
}

#[derive(Default, Debug)]
struct Inventory {
    identities: BTreeSet<Identity>,
    directories: Vec<(PathBuf, (Identity, i64, i64))>,
}

fn directory_stamp(m: &fs::Metadata) -> (Identity, i64, i64) {
    ((m.dev(), m.ino()), m.ctime(), m.ctime_nsec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_run_refuses_mutations_after_its_settings_directory_is_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profile");
        fs::create_dir(&root).unwrap();
        let settings = root.join("preferences");
        fs::write(&settings, "blue").unwrap();
        let profile = Profile::open(
            &root,
            &["[tool.viewer]".into()],
            BTreeSet::from([root.clone()]),
        )
        .unwrap();
        let homes = SharedHomes(vec![profile]);
        let session = temp.path().join("session-state");
        assert!(homes.mutation_refusal(&settings).is_some());
        assert!(homes.mutation_refusal(temp.path()).is_some());
        assert!(homes.mutation_refusal(&session).is_none());
        fs::rename(&root, temp.path().join("previous-profile")).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(homes.verify().is_err());
        assert!(
            homes
                .mutation_refusal(&session)
                .unwrap()
                .contains("changed after startup")
        );
    }
}
