//! What `box run` asks before it uses a file that an earlier box could write, or a profile file that
//! it runs by its path.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::{Hold, Instance, Launcher, PROFILE_RECORD, Preparation, hold, profile_of, replace};
use crate::error::Error;
use crate::files::{create_real_directory, io_error, open_regular};
use crate::host::{box_home_base, resolved, tilde};
use crate::shared::{Grants, SharedFiles, Used, places};

/// The record of the operator's answers: in the profile's storage folder, beside its namespaces,
/// where no box can write.
const ANSWERS: &str = ".shared-files.json";

/// The largest file whose contents `box` reads at a start, which takes about a second.
const READ_AT_MOST: u64 = 256 << 20;

pub(super) const STILL_RUNNING: &str = "Still running:";

/// The [`version`] of each file that the operator said yes to, by real path.
pub(super) type Answers = BTreeMap<String, BTreeSet<String>>;

/// What the earlier boxes could write, and what the operator answered.
#[derive(Debug)]
pub(crate) struct Shared {
    profile: String,
    /// What follows `--` on `box run`.
    pub(super) arguments: Vec<String>,
    /// Whether a profile file by its path runs with no answer.
    no_ask: bool,
    home: PathBuf,
    runs: PathBuf,
    /// The box ID of this run, whose folder this process has locked.
    current: String,
    /// The box ID of each box, with what one of its processes could write.
    boxes: Vec<(String, Grants)>,
    answers: Answers,
    /// The answers for the large files, which hold for this run alone.
    once: Answers,
}

impl Shared {
    /// Refuse the files of `used` that need an answer. The first use of a file decides its contents.
    pub(crate) fn check<'t>(&self, used: impl IntoIterator<Item = Used<'t>>) -> Result<(), Error> {
        let mut seen = BTreeSet::new();
        let (mut answers, mut once) = (self.answers.clone(), self.once.clone());
        let mut text = Vec::new();
        let mut running = BTreeSet::new();
        let mut no_ask_runs = true;
        for used in used {
            if used.text.is_none() && !used.file.is_file() {
                continue;
            }
            let places = places(&used.file);
            let boxes = self.boxes.iter();
            let boxes = boxes.filter(|(_, grants)| grants.cover(&places));
            let writers: Vec<_> = boxes
                .map(|(id, _)| {
                    let record = self.runs.join(id).join(PROFILE_RECORD);
                    let record = std::fs::read_to_string(record).unwrap_or_default();
                    (id, profile_of(&record).map(str::to_string))
                })
                .filter(|(_, name)| !used.own || name.as_ref() != Some(&self.profile))
                .collect();
            let asks = !writers.is_empty() || (used.by_path && !self.no_ask);
            if !asks || !seen.insert(places[0].clone()) {
                continue;
            }
            let (read, large) = match used.text {
                Some(text) => (format!("{:x}", Sha256::digest(text)), false),
                None => version(&places[0])?,
            };
            let kept = if large { &mut once } else { &mut answers };
            let approved = kept.entry(places[0].display().to_string()).or_default();
            let changed = match (large, approved.is_empty()) {
                (true, _) => ". It is over 256 MiB, so `box` asks at each run",
                (false, true) => "",
                (false, false) => ". It changed since your last yes",
            };
            if !approved.insert(read) {
                continue;
            }
            if writers.is_empty() {
                text.push(format!(
                    "{:?} sets what the box of `{}` can reach, such as your files and your keys{changed}",
                    tilde(&self.home, &used.file),
                    self.profile
                ));
                continue;
            }
            no_ask_runs = false;
            for (id, _) in &writers {
                if **id != self.current && matches!(hold(&self.runs, id)?, Hold::Running) {
                    running.insert(id.as_str());
                }
            }
            let names = writers.into_iter().filter_map(|(_, name)| name);
            let profiles: BTreeSet<String> = names.map(|name| format!("`{name}`")).collect();
            let of = if profiles.is_empty() { "" } else { " of " };
            text.push(format!(
                "a box{of}{} could write {:?}, which `{}` uses{changed}",
                Vec::from_iter(profiles).join(" or "),
                tilde(&self.home, &used.file),
                self.profile
            ));
        }
        if text.is_empty() {
            return Ok(());
        }
        if !running.is_empty() {
            text.push(format!(
                "{STILL_RUNNING} {}. A running box can change a file after you check it, so stop it \
                 first.",
                Vec::from_iter(running).join(", ")
            ));
        }
        Err(Error::SharedFiles(SharedFiles {
            profile: self.profile.clone(),
            text: text.join("\n"),
            no_ask_runs,
            answers,
            once,
        }))
    }
}

/// What tells the contents of the file `path` from others, and whether it is a large file: its
/// SHA-256, or metadata, which XFS can keep while the contents change.
fn version(path: &Path) -> Result<(String, bool), Error> {
    let read = || {
        let file = open_regular(path)?;
        let data = file.metadata()?;
        if data.len() > READ_AT_MOST {
            let changed = (data.ctime(), data.ctime_nsec());
            return Ok((format!("{} {} {changed:?}", data.ino(), data.len()), true));
        }
        let mut hash = Sha256::new();
        std::io::copy(&mut file.take(READ_AT_MOST), &mut hash)?;
        Ok((format!("{:x}", hash.finalize()), false))
    };
    read().map_err(|source| io_error("read", path, source))
}

/// The answers in the record `path`, where an absent or unreadable one holds none.
fn answers(path: &Path) -> Answers {
    let text = std::fs::read_to_string(path).ok();
    text.and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

impl Launcher {
    /// What each box with a `box.toml` could write, for a run of the profile `name` in `instance`.
    pub(super) fn shared(&self, name: &str, instance: &Instance) -> Result<Shared, Error> {
        let known = RefCell::new(HashMap::new());
        let real = |path: &PathBuf| {
            let mut known = known.borrow_mut();
            let real = known.entry(path.clone()).or_insert_with(|| resolved(path));
            real.clone()
        };
        let mut boxes = Vec::new();
        for id in self.runs()? {
            let config = self.runs_root().join(&id).join("box.toml");
            match std::fs::read_to_string(&config) {
                Ok(text) => boxes.extend(
                    Grants::of(&text, &self.host.home, real)
                        .into_iter()
                        .map(|grants| (id.clone(), grants)),
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(io_error("read", &config, source)),
            }
        }
        let arguments = self.agent_arguments.iter();
        Ok(Shared {
            profile: name.to_string(),
            arguments: arguments.map(|it| it.to_string_lossy().into()).collect(),
            no_ask: self.no_ask,
            home: self.host.home.clone(),
            runs: self.runs_root(),
            current: instance.name.clone(),
            boxes,
            answers: answers(&self.storage_folder(name).join(ANSWERS)),
            once: self.once.clone(),
        })
    }

    /// Prepare a run as [`Self::prepare_with_context`] does, where `ask` allows the files that need an
    /// answer, or fails. With [`Self::no_ask`] it is not called.
    pub fn prepare_asking(
        &self,
        name: &str,
        workspace: &Path,
        box_id: Option<&str>,
        mut ask: impl FnMut(&SharedFiles) -> Result<(), Error>,
    ) -> Preparation {
        let mut launcher = self.clone();
        loop {
            let prepared = launcher.prepare_with_context(name, workspace, box_id);
            let shared = match &prepared.result {
                Err(Error::SharedFiles(shared)) if !self.no_ask => shared,
                _ => return prepared,
            };
            // The next pass reads the files again, so one that changed meanwhile asks again.
            if let Err(error) = ask(shared).and_then(|()| self.allow(shared)) {
                return Preparation {
                    result: Err(error),
                    ..prepared
                };
            }
            launcher.once = shared.once.clone();
        }
    }

    /// Add the operator's yes to `shared` to the record, which another run can have changed.
    pub(super) fn allow(&self, shared: &SharedFiles) -> Result<(), Error> {
        let folder = self.storage_folder(&shared.profile);
        create_real_directory(&folder, box_home_base(&self.host.home, &self.host.box_home))?;
        let record = folder.join(ANSWERS);
        let mut all = answers(&record);
        for (file, versions) in &shared.answers {
            all.entry(file.clone())
                .or_default()
                .extend(versions.clone());
        }
        let text = serde_json::to_string_pretty(&all).expect("maps of strings");
        replace(&record, &text)
    }
}
