//! The agent's code folder: the native libraries that its program unpacks at run time, copied before the run into a folder that the agent may read and map but never write.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::bun_table::{self, System};
use crate::error::Error;
use crate::files::{io_error, move_new_at, open_real_directory};
use crate::profile::{CodeRuntime, Resolved};

/// The folder of the box home that holds one code folder for each program file.
const CODE: &str = "code";

/// The mode of each copy: read only, and on Linux execute too, because Box Core grants exec only
/// on an executable file.
const COPY_MODE: u32 = if cfg!(target_os = "linux") {
    0o500
} else {
    0o400
};

/// One run's code folder, and the copies that fill it.
pub struct CodeFolder {
    /// The runtime that `[code]` names.
    runtime: CodeRuntime,
    /// The agent's program file.
    program: PathBuf,
    /// `<box home>/code/<sha256 of the program file>`.
    folder: PathBuf,
    /// The folder below which `box` makes `code/` without following a link.
    base: PathBuf,
    /// Each copy: the name that the runtime looks for, and the library's bytes.
    copies: Vec<(String, Vec<u8>)>,
}

impl CodeFolder {
    /// Read `program` once: the sha256 of its bytes names the folder in `box_home`, and its table
    /// gives the copies.
    pub fn for_program(
        runtime: CodeRuntime,
        program: &Path,
        home: &Path,
        box_home: &Path,
    ) -> Result<Self, Error> {
        let bytes = std::fs::read(program).map_err(|source| io_error("read", program, source))?;
        let digest: String = ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // Box Core maps the operator to user 0 of the box's user namespace on Linux, and keeps the
        // operator's user on macOS; Bun names each copy by the user it runs as.
        let user = if cfg!(target_os = "linux") {
            0
        } else {
            nix::unistd::geteuid().as_raw()
        };
        let libraries = match runtime {
            CodeRuntime::Bun => bun_table::native_libraries(&bytes, System::host(), user),
        }
        .map_err(|reason| Error::CodeTable {
            program: program.to_path_buf(),
            runtime: runtime.name(),
            reason,
        })?;
        Ok(Self {
            runtime,
            program: program.to_path_buf(),
            folder: box_home.join(CODE).join(digest),
            base: crate::host::box_home_base(home, box_home).to_path_buf(),
            copies: libraries
                .into_iter()
                .map(|library| (library.name, bytes[library.bytes].to_vec()))
                .collect(),
        })
    }

    /// The agent's program file.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The folder that holds the copies.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Point the runtime's variable at the folder, and grant the agent read on it and, on Linux,
    /// exec on each copy; refuse an agent whose environment already sets the variable.
    pub fn grant(&self, resolved: &mut Resolved) -> Result<(), String> {
        let variable = self.runtime.variable();
        if resolved.agent.env.contains_key(variable) {
            return Err(format!(
                "`[code] runtime = {:?}` points {variable} at the agent's code folder, so the \
                 agent's environment cannot set {variable} too; remove it",
                self.runtime.name()
            ));
        }
        let folder = self.folder.display().to_string();
        resolved
            .agent
            .env
            .insert(variable.to_string(), folder.clone());
        resolved.agent.filesystem.read.push(folder);
        // Box Core adds the libraries that a file links only for an exec grant on that one file.
        if cfg!(target_os = "linux") {
            resolved.agent.filesystem.exec.extend(
                self.copies
                    .iter()
                    .map(|(name, _)| self.folder.join(name).display().to_string()),
            );
        }
        Ok(())
    }

    /// Write the folder when it is missing, by one move that replaces nothing of a folder filled
    /// beside it, or check it when it is there; how many copies it wrote, when it wrote the folder.
    pub fn fill(&self) -> Result<Option<usize>, Error> {
        let code = self.folder.parent().expect("a code folder has a parent");
        let directory = open_real_directory(code, &self.base)?;
        if std::fs::symlink_metadata(&self.folder).is_ok() {
            return self.check().map(|()| None);
        }
        let staged = tempfile::Builder::new()
            .prefix(".fill-")
            // tempfile leaves a folder's mode to the umask unless it is given one.
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(code)
            .map_err(|source| io_error("create a folder in", code, source))?;
        for (name, bytes) in &self.copies {
            let path = staged.path().join(name);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|source| io_error("write", &path, source))?;
            file.write_all(bytes)
                .map_err(|source| io_error("write", &path, source))?;
            file.set_permissions(std::fs::Permissions::from_mode(COPY_MODE))
                .map_err(|source| io_error("protect", &path, source))?;
        }
        let moved = move_new_at(
            &directory,
            staged
                .path()
                .file_name()
                .expect("a staged folder has a name"),
            &directory,
            self.folder.file_name().expect("a code folder has a name"),
        )
        .map_err(|source| io_error("create", &self.folder, source))?;
        if !moved {
            // Another run filled the folder first.
            return self.check().map(|()| None);
        }
        let _ = staged.keep();
        Ok(Some(self.copies.len()))
    }

    /// Refuse a folder that is not a real folder holding exactly the copies, each a regular file
    /// of the operator's with one link and the copy's mode and bytes.
    fn check(&self) -> Result<(), Error> {
        let changed = |found: String| Error::CodeFolderChanged {
            folder: self.folder.clone(),
            program: self.program.clone(),
            found,
        };
        let metadata = std::fs::symlink_metadata(&self.folder)
            .map_err(|source| io_error("read", &self.folder, source))?;
        if !metadata.is_dir() {
            return Err(changed("it is not a folder".into()));
        }
        let mut found: Vec<String> = std::fs::read_dir(&self.folder)
            .and_then(|entries| {
                entries
                    .map(|entry| {
                        entry.map(|entry| entry.file_name().to_string_lossy().into_owned())
                    })
                    .collect()
            })
            .map_err(|source| io_error("read", &self.folder, source))?;
        found.sort();
        let mut expected: Vec<&str> = self.copies.iter().map(|(name, _)| name.as_str()).collect();
        expected.sort_unstable();
        if found != expected {
            return Err(changed(format!(
                "it holds {found:?}, and box writes {expected:?}"
            )));
        }
        let user = nix::unistd::geteuid().as_raw();
        for (name, bytes) in &self.copies {
            let path = self.folder.join(name);
            let mut held = Vec::new();
            let same = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .open(&path)
                .and_then(|file| {
                    let metadata = file.metadata()?;
                    let kept = metadata.is_file()
                        && metadata.nlink() == 1
                        && metadata.uid() == user
                        && metadata.mode() & 0o7777 == COPY_MODE
                        && metadata.len() == bytes.len() as u64;
                    if kept {
                        file.take(bytes.len() as u64 + 1).read_to_end(&mut held)?;
                    }
                    Ok(kept && held == *bytes)
                })
                .unwrap_or(false);
            if !same {
                return Err(changed(format!("{name} is not the copy that box writes")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bun_table::fixture;

    /// A code folder for a Bun program in `scratch` that packs `libraries`.
    fn code_folder(scratch: &Path, libraries: &[&[u8]]) -> CodeFolder {
        let system = System::host();
        let built: Vec<Vec<u8>> = libraries
            .iter()
            .map(|body| fixture::library(system, body))
            .collect();
        let names: Vec<String> = (0..built.len())
            .map(|index| format!("/$bunfs/root/lib{index}.{}", system.library_extension()))
            .collect();
        let files: Vec<(&str, u8, &[u8])> = names
            .iter()
            .zip(&built)
            .map(|(name, bytes)| (name.as_str(), 5, bytes.as_slice()))
            .collect();
        let program = scratch.join("agent");
        std::fs::write(&program, fixture::program(system, &files)).expect("a program");
        CodeFolder::for_program(CodeRuntime::Bun, &program, scratch, &scratch.join("box"))
            .expect("a code folder")
    }

    #[test]
    fn a_fill_writes_each_copy_once_and_a_later_run_checks_and_keeps_it() {
        let scratch = tempfile::tempdir().expect("a folder");
        let code = code_folder(scratch.path(), &[b"opentui", b"watcher"]);
        assert_eq!(code.fill().expect("a fill"), Some(2));
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode(code.folder()), 0o700);
        let mut written = Vec::new();
        for (name, bytes) in &code.copies {
            let path = code.folder().join(name);
            assert_eq!(std::fs::read(&path).expect("a copy"), *bytes);
            assert_eq!(mode(&path), COPY_MODE, "{name}");
            written.push(std::fs::metadata(&path).expect("metadata").ino());
        }
        assert_eq!(code.fill().expect("a check"), None);
        let kept: Vec<u64> = code
            .copies
            .iter()
            .map(|(name, _)| {
                std::fs::metadata(code.folder().join(name))
                    .expect("metadata")
                    .ino()
            })
            .collect();
        assert_eq!(kept, written);
        let left: Vec<_> = std::fs::read_dir(scratch.path().join("box").join(CODE))
            .expect("a listing")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(left, [code.folder().file_name().expect("a name")]);
    }

    #[test]
    fn a_code_folder_that_differs_from_what_box_writes_is_refused_not_used() {
        let scratch = tempfile::tempdir().expect("a folder");
        let code = code_folder(scratch.path(), &[b"opentui"]);
        code.fill().expect("a fill");
        let (name, bytes) = &code.copies[0];
        let copy = code.folder().join(name);
        let refused = |what: &str| {
            let refused = code.fill().expect_err(what);
            assert!(
                matches!(refused, Error::CodeFolderChanged { .. }),
                "{what}: {refused}"
            );
            refused.to_string()
        };
        let set_mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("a mode");
        };

        let planted = code.folder().join(".bun-0-1.so");
        std::fs::write(&planted, bytes).expect("a planted file");
        refused("a planted file");
        std::fs::remove_file(&planted).expect("removed");

        let aside = scratch.path().join("aside");
        std::fs::hard_link(&copy, &aside).expect("a second link");
        assert!(refused("a copy with a second link").contains(name.as_str()));
        std::fs::remove_file(&aside).expect("removed");

        set_mode(&copy, 0o600);
        assert!(refused("a writable copy").contains(name.as_str()));

        let elsewhere = scratch.path().join(name);
        std::fs::write(&elsewhere, bytes).expect("the same bytes elsewhere");
        set_mode(&elsewhere, COPY_MODE);
        std::fs::remove_file(&copy).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, &copy).expect("a link");
        assert!(refused("a link to the same bytes").contains(name.as_str()));

        std::fs::remove_file(&copy).expect("removed");
        let mut changed = bytes.clone();
        *changed.last_mut().expect("a byte") ^= 1;
        std::fs::write(&copy, &changed).expect("changed bytes");
        set_mode(&copy, COPY_MODE);
        assert!(refused("changed bytes").contains(name.as_str()));

        std::fs::remove_dir_all(code.folder()).expect("the folder removed");
        std::fs::write(code.folder(), bytes).expect("a file in place of the folder");
        assert!(refused("a file in place of the folder").contains("it is not a folder"));
    }

    #[test]
    fn a_fill_neither_makes_nor_uses_a_code_folder_through_a_link() {
        let scratch = tempfile::tempdir().expect("a folder");
        let code = code_folder(scratch.path(), &[b"opentui"]);
        let box_home = scratch.path().join("box");
        std::fs::create_dir_all(&box_home).expect("a box home");
        let elsewhere = scratch.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).expect("a folder");
        std::os::unix::fs::symlink(&elsewhere, box_home.join(CODE)).expect("a link");
        let refused = code.fill().expect_err("a link to an empty folder at code/");
        assert!(matches!(refused, Error::Symlink { .. }), "{refused}");
        assert_eq!(std::fs::read_dir(&elsewhere).expect("a folder").count(), 0);

        let other = scratch.path().join("other");
        CodeFolder::for_program(CodeRuntime::Bun, code.program(), scratch.path(), &other)
            .and_then(|written| written.fill())
            .expect("the same copies under another box home");
        std::fs::remove_file(box_home.join(CODE)).expect("the link removed");
        std::os::unix::fs::symlink(other.join(CODE), box_home.join(CODE)).expect("a link");
        let refused = code
            .fill()
            .expect_err("a link to the right copies at code/");
        assert!(matches!(refused, Error::Symlink { .. }), "{refused}");
    }
}
