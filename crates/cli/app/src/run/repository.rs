//! A run in a folder of a repository, where the operator says once whether the agent gets all of it.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::{
    Launcher, box_home_base, is_profile_path, refuse_workspace_holding_profiles, replace,
    shell_word, shown,
};
use crate::error::Error;
use crate::files::{create_real_directory, io_error};
use crate::host::{canonical, resolved, within};

/// The folder of the operator's answers, beside the profile's storage namespaces, where no run can
/// write; `box profile reset` removes it with them.
const ANSWERS: &str = ".repositories";

/// A folder by its real path, with the device and the inode that `box` found there.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Folder {
    /// The real path.
    pub path: PathBuf,
    device: u64,
    inode: u64,
}

impl Folder {
    /// The folder that `path` names now.
    pub fn at(path: &Path) -> Result<Self, Error> {
        let real = canonical(path).unwrap_or_default();
        match std::fs::metadata(&real) {
            Ok(found) if found.is_dir() => Ok(Self {
                path: real,
                device: found.dev(),
                inode: found.ino(),
            }),
            _ => Err(Error::Project { path: path.into() }),
        }
    }

    /// Refuse this folder when its path names another one by now, such as after a question.
    pub fn refuse_replaced(&self) -> Result<(), Error> {
        if Self::at(&self.path).is_ok_and(|now| now == *self) {
            return Ok(());
        }
        let replaced = std::io::Error::other("it was moved or replaced");
        Err(io_error("work in", &self.path, replaced))
    }
}

/// A folder of a repository, with the operator's answer for the two of them.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Part {
    folder: Folder,
    /// The repository that starts in a folder above it.
    pub repository: Folder,
    /// Whether the agent gets all of the repository, when the operator said so.
    pub all: Option<bool>,
}

impl Part {
    /// What a run that does not ask says about the folder.
    pub fn notice(&self) -> String {
        let path = self.repository.path.to_string_lossy();
        if self.all == Some(true) {
            return format!(
                "the agent gets all of {path}, as you answered here. For only this folder, add \
                 --project . before any --"
            );
        }
        let answered = self.all.map_or("", |_| ", as you answered here");
        format!(
            "the agent gets only this folder{answered}, so git doesn't work. For all of the \
             repository, add --project {} before any --",
            shell_word(&path)
        )
    }

    /// The operator's answer in `--project <project>`, when that is this folder or its repository.
    pub fn answered_by(mut self, project: &Folder) -> Option<Self> {
        let all = *project == self.repository;
        self.all = Some(all);
        (all || *project == self.folder).then_some(self)
    }
}

impl Launcher {
    /// The repository that `folder` is part of, for a run of `profile` that gives the agent its project,
    /// when the agent can get all of it: not one that holds the home, the box home, or a profile file
    /// that a run loads.
    pub fn part_of_a_repository(&self, folder: &Folder, profile: &str) -> Option<Part> {
        let mut above = folder.path.ancestors();
        let repository = above.find(|above| above.join(".git").exists())?;
        let holds = |path: &Path| within(&resolved(path), repository);
        if repository == folder.path
            || !folder.path.to_str().is_some_and(shown)
            || !self.asks_about_the_project(profile)
            || holds(&self.host.home)
            || holds(&self.host.box_home)
            || refuse_workspace_holding_profiles(&self.host.box_home, repository, None).is_err()
        {
            return None;
        }
        let repository = Folder::at(repository).ok()?;
        let answer = std::fs::read(self.answer(profile, folder)).ok();
        let answer = answer.and_then(|text| serde_json::from_slice::<Part>(&text).ok());
        let answer = answer.filter(|it| it.folder == *folder && it.repository == repository);
        Some(Part {
            folder: folder.clone(),
            repository,
            all: answer.and_then(|answer| answer.all),
        })
    }

    /// Whether `profile` is a name, and gives the agent the project; a starter's new profile does.
    fn asks_about_the_project(&self, profile: &str) -> bool {
        !is_profile_path(profile)
            && match self.profiles().load(profile) {
                Ok(Some((profile, _))) => profile.table.get("project").is_some_and(|project| {
                    project.get("access").and_then(toml::Value::as_str) != Some("none")
                }),
                Ok(None) => self.is_starter(profile).unwrap_or(false),
                Err(_) => false,
            }
    }

    /// Keep the answer in `part` for the next runs of `profile` in that folder.
    pub fn remember(&self, profile: &str, part: &Part) -> Result<(), Error> {
        let answer = self.answer(profile, &part.folder);
        let base = box_home_base(&self.host.home, &self.host.box_home);
        create_real_directory(answer.parent().unwrap_or(base), base)?;
        let text = serde_json::to_string_pretty(part).expect("paths that are UTF-8");
        replace(&answer, &text)
    }

    /// The file of the answer for `folder` alone, so that runs that save at once lose none.
    fn answer(&self, profile: &str, folder: &Folder) -> PathBuf {
        let name = Sha256::digest(folder.path.as_os_str().as_encoded_bytes());
        let answers = self.storage_folder(profile).join(ANSWERS);
        answers.join(format!("{name:x}.json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FakeHost;

    /// The folder `name` of the repository `repository`, both made here.
    fn folder(repository: &Path, name: &str) -> Folder {
        let folder = repository.join(name);
        std::fs::create_dir_all(repository.join(".git")).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        Folder::at(&folder).unwrap()
    }

    /// **`box` offers no repository that every run of the agent would then be refused**, and none to a
    /// run at its top.
    #[test]
    fn a_repository_that_holds_the_home_or_the_box_home_is_not_offered() {
        let host = FakeHost::new();
        let (home, box_home) = (host.home(), host.home().join(".strands/box"));
        for (repository, name, box_home, offered) in [
            (home.join("app"), "part", box_home.clone(), true),
            (home.join("app"), "", box_home, false),
            (home.join("tools"), "part", home.join("tools/box"), false),
            (home.clone(), "part", host.scratch(), false),
        ] {
            let launcher = host.launcher().box_home(box_home);
            let part = launcher.part_of_a_repository(&folder(&repository, name), "claude");
            assert_eq!(part.is_some(), offered, "{} {name}", repository.display());
        }
    }

    /// **`box` asks what the agent gets only when its profile gives it the project.**
    #[test]
    fn a_profile_that_gives_no_project_asks_nothing() {
        let host = FakeHost::new();
        let folder = folder(&host.project(), "part");
        let profile = host.home().join(".strands/box/profiles/own/profile.toml");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        for (project, asks) in [
            ("", false),
            ("[project]\naccess = \"none\"\n", false),
            ("[project]\naccess = \"read\"\n", true),
        ] {
            let text = format!("packs = [\"@box/base\"]\n{project}");
            std::fs::write(&profile, text).unwrap();
            let part = host.launcher().part_of_a_repository(&folder, "own");
            assert_eq!(part.is_some(), asks, "{project}");
        }
    }

    /// **Each folder of a repository keeps its own answer**, so runs that save at once lose none.
    #[test]
    fn each_folder_keeps_its_own_answer() {
        let host = FakeHost::new();
        let launcher = host.launcher();
        let part = |name| {
            let folder = folder(&host.project(), name);
            launcher.part_of_a_repository(&folder, "claude").unwrap()
        };
        for (name, all) in [("one", true), ("two", false)] {
            let mut part = part(name);
            part.all = Some(all);
            launcher.remember("claude", &part).unwrap();
        }
        assert_eq!(part("one").all, Some(true));
        assert_eq!(part("two").all, Some(false));
    }
}
