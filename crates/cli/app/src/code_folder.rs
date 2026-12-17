//! The agent's code folder: the native code that its program unpacks before it maps it, kept where the agent may read and map it but never write it.

use std::io::Read as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

use crate::error::Error;
use crate::files::io_error;
use crate::profile::Resolved;

/// The folder of the box home that holds one code folder per program file.
const CODE: &str = "code";

/// The hidden `box` verb that runs Box Core once for a setup run, in a process of its own.
pub(crate) const SETUP_VERB: &str = "__code-setup";

/// How long a setup run may take before box stops it.
pub(crate) const SETUP_LIMIT: Duration = Duration::from_secs(60);

/// How long a stopped setup run has to exit before box kills it.
const STOP_LIMIT: Duration = Duration::from_secs(5);

/// How often box looks whether the setup run has exited.
const POLL: Duration = Duration::from_millis(100);

/// A setup run's policy: no permit, so no network, Shell, or MCP; absent policy denies.
const SETUP_POLICY: &str = "// A setup run only unpacks code, so it permits nothing.\n";

/// How many times the program's length in bytes the check of one file may compare, so a file
/// that the agent wrote cannot keep the trusted process busy.
const COMPARE_BUDGET: usize = 4;

/// One run's code folder.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CodeFolder {
    /// The variable that names the folder to the agent, such as `BUN_TMPDIR`.
    pub(crate) variable: String,
    /// The agent's program file, whose bytes hold the code.
    pub(crate) program: PathBuf,
    /// `<box home>/code/<sha256 of the program file>`.
    pub(crate) folder: PathBuf,
    /// The folder below which `box` makes `code/` without following a link.
    pub(crate) base: PathBuf,
}

/// What filling a code folder did.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Filled {
    /// Each file the folder took, because its bytes lie whole in the program file.
    pub(crate) kept: Vec<String>,
    /// Each file the setup run wrote that is not part of the program file, which box left out.
    pub(crate) refused: Vec<String>,
    /// Whether box stopped the setup run at its time limit, and so kept none of its files.
    pub(crate) stopped: bool,
}

impl CodeFolder {
    /// The code folder of `program` under the box home of `home`, named by the program file's
    /// sha256.
    pub(crate) fn for_program(
        variable: String,
        program: &Path,
        home: &Path,
        box_home: &Path,
    ) -> Result<Self, Error> {
        let mut file =
            std::fs::File::open(program).map_err(|source| io_error("read", program, source))?;
        let mut hash = Sha256::new();
        std::io::copy(&mut file, &mut hash).map_err(|source| io_error("read", program, source))?;
        Ok(Self {
            variable,
            program: program.to_path_buf(),
            folder: box_home.join(CODE).join(hex(&hash.finalize())),
            base: crate::host::box_home_base(home, box_home).to_path_buf(),
        })
    }

    /// Point the agent's variable at the folder and grant the agent read, and so the map, there.
    pub(crate) fn grant(&self, resolved: &mut Resolved) {
        let folder = self.folder.display().to_string();
        resolved
            .agent
            .env
            .insert(self.variable.clone(), folder.clone());
        resolved.agent.filesystem.read.push(folder);
    }

    /// Fill the folder, when it is missing or empty, from a setup run of the compiled run `config`,
    /// which `box` at `executable` runs in a process of its own and stops after `limit`.
    pub(crate) fn fill(
        &self,
        config: &str,
        executable: &Path,
        limit: Duration,
    ) -> Result<Option<Filled>, Error> {
        if std::fs::read_dir(&self.folder).is_ok_and(|mut entries| entries.next().is_some()) {
            return Ok(None);
        }
        let parent = self.folder.parent().expect("a code folder has a parent");
        crate::files::create_real_directory(parent, &self.base)?;
        let setup = tempfile::Builder::new()
            .prefix(".setup-")
            .tempdir_in(parent)
            .map_err(|source| io_error("create a directory in", parent, source))?;
        let unpacked = setup.path().join("unpacked");
        std::fs::create_dir(&unpacked).map_err(|source| io_error("create", &unpacked, source))?;
        let name = format!("b-{}", crate::run::random_digits()?);
        let derived = setup_config(config, &name, &setup.path().join("box"), &unpacked, self)?;
        let setup_toml = setup.path().join("box.toml");
        for (path, text) in [
            (&setup_toml, derived.as_str()),
            (
                &setup.path().join(crate::profile::POLICY_FILE),
                SETUP_POLICY,
            ),
        ] {
            std::fs::write(path, text).map_err(|source| io_error("write", path, source))?;
        }
        let log = setup.path().join("setup.log");
        let output =
            std::fs::File::create(&log).map_err(|source| io_error("write", &log, source))?;
        let errors = output
            .try_clone()
            .map_err(|source| io_error("write", &log, source))?;
        let mut child = Command::new(executable)
            .arg(SETUP_VERB)
            .arg(&setup_toml)
            .arg(&name)
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(errors)
            .spawn()
            .map_err(|source| io_error("start the setup run of", executable, source))?;
        let exited = wait_or_stop(&mut child, limit)
            .map_err(|source| io_error("wait for the setup run of", executable, source))?;
        let staged = setup.path().join("staged");
        std::fs::create_dir(&staged).map_err(|source| io_error("create", &staged, source))?;
        let filled = if exited {
            let program = std::fs::read(&self.program)
                .map_err(|source| io_error("read", &self.program, source))?;
            // The check trusts only the bytes that the folder's name was hashed from.
            if self.folder.file_name() != Some(hex(&Sha256::digest(&program)).as_ref()) {
                return Err(Error::Profile {
                    path: self.program.clone(),
                    line: None,
                    reason: "the agent program changed while `box` read it; run again".into(),
                });
            }
            vet(&program, &unpacked, &staged)?
        } else {
            // A stopped setup run can leave a library cut short, which is still a slice of the
            // program, so box keeps none of its files.
            Filled {
                stopped: true,
                ..Filled::default()
            }
        };
        // Box Core refuses a grant on a missing path, so an empty fill still lands; the rename
        // replaces an empty folder and fails on one that another run filled first.
        match std::fs::rename(&staged, &self.folder) {
            Ok(()) => {}
            Err(_) if self.folder.is_dir() => {}
            Err(source) => return Err(io_error("create", &self.folder, source)),
        }
        Ok(Some(filled))
    }
}

/// The compiled run `config`, changed for a setup run: its own name and box directory, the
/// variable on `unpacked` with write there, no code folder, and no routes, MCP, telemetry, or
/// ingress; the run's other grants and its arguments stay.
pub(crate) fn setup_config(
    config: &str,
    name: &str,
    box_dir: &Path,
    unpacked: &Path,
    code: &CodeFolder,
) -> Result<String, Error> {
    let invalid = |reason: String| Error::Profile {
        path: code.folder.clone(),
        line: None,
        reason,
    };
    let mut table: toml::Table =
        toml::from_str(config).map_err(|error| invalid(error.to_string()))?;
    for key in ["egress", "mcp", "telemetry"] {
        table.remove(key);
    }
    table.insert("name".into(), name.into());
    table.insert("box_dir".into(), box_dir.display().to_string().into());
    let agent = table
        .get_mut("agent")
        .and_then(toml::Value::as_table_mut)
        .ok_or_else(|| invalid("the run has no [agent]".into()))?;
    agent.remove("ingress");
    let unpacked = unpacked.display().to_string();
    let env = agent
        .entry("env")
        .or_insert_with(|| toml::Table::new().into())
        .as_table_mut()
        .ok_or_else(|| invalid("[agent.env] is not a table".into()))?;
    env.insert(code.variable.clone(), unpacked.clone().into());
    let filesystem = agent
        .entry("filesystem")
        .or_insert_with(|| toml::Table::new().into())
        .as_table_mut()
        .ok_or_else(|| invalid("[agent.filesystem] is not a table".into()))?;
    let folder = code.folder.display().to_string();
    for list in ["read", "write"] {
        let entries = filesystem
            .entry(list)
            .or_insert_with(|| toml::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| invalid(format!("[agent.filesystem] {list} is not a list")))?;
        entries.retain(|entry| entry.as_str() != Some(folder.as_str()));
        entries.push(unpacked.clone().into());
    }
    toml::to_string(&table).map_err(|error| invalid(error.to_string()))
}

/// `digest` as lowercase hexadecimal.
fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Copy into `staged` each regular file of `unpacked` whose bytes lie whole in `program`, readable
/// only, and name the others.
pub(crate) fn vet(program: &[u8], unpacked: &Path, staged: &Path) -> Result<Filled, Error> {
    let mut filled = Filled::default();
    let entries =
        std::fs::read_dir(unpacked).map_err(|source| io_error("read", unpacked, source))?;
    let mut names: Vec<std::ffi::OsString> = entries
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()
        .map_err(|source| io_error("read", unpacked, source))?;
    names.sort();
    for name in names {
        let path = unpacked.join(&name);
        let shown = name.to_string_lossy().into_owned();
        let Some(bytes) = regular_file_no_larger_than(&path, program.len()) else {
            filled.refused.push(shown);
            continue;
        };
        if !lies_whole_in(program, &bytes) {
            filled.refused.push(shown);
            continue;
        }
        let target = staged.join(&name);
        std::fs::write(&target, &bytes).map_err(|source| io_error("write", &target, source))?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400))
            .map_err(|source| io_error("protect", &target, source))?;
        filled.kept.push(shown);
    }
    Ok(filled)
}

/// The bytes of `path`, when it is a regular file, not a link, of at most `limit` bytes.
fn regular_file_no_larger_than(path: &Path, limit: usize) -> Option<Vec<u8>> {
    // No link is followed, and a FIFO opens without waiting for a writer.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

/// Whether `part`, which is not empty, appears in `whole` as one unbroken run of bytes, within
/// a budget of compared bytes that refuses a part made to be slow to find.
fn lies_whole_in(whole: &[u8], part: &[u8]) -> bool {
    let Some(&first) = part.first() else {
        return false;
    };
    let Some(last) = whole.len().checked_sub(part.len()) else {
        return false;
    };
    let mut budget = whole.len().saturating_mul(COMPARE_BUDGET);
    for at in (0..=last).filter(|at| whole[*at] == first) {
        let matched = whole[at..at + part.len()]
            .iter()
            .zip(part)
            .take_while(|(one, other)| one == other)
            .count();
        if matched == part.len() {
            return true;
        }
        let Some(left) = budget.checked_sub(matched) else {
            return false;
        };
        budget = left;
    }
    false
}

/// Wait for `child`, and stop it when it outlives `limit`: first politely, then by force.
/// Whether it exited by itself.
fn wait_or_stop(child: &mut std::process::Child, limit: Duration) -> std::io::Result<bool> {
    let started = Instant::now();
    while child.try_wait()?.is_none() {
        if started.elapsed() > limit {
            // SAFETY: kill takes a process ID and a signal number, and touches no memory.
            unsafe {
                nix::libc::kill(child.id() as nix::libc::pid_t, nix::libc::SIGTERM);
            }
            let stopping = Instant::now();
            while child.try_wait()?.is_none() {
                if stopping.elapsed() > STOP_LIMIT {
                    child.kill()?;
                    child.wait()?;
                    return Ok(false);
                }
                std::thread::sleep(POLL);
            }
            return Ok(false);
        }
        std::thread::sleep(POLL);
    }
    Ok(true)
}

/// Run Box Core once with the setup run's `config` as the box `box_id`, for `box __code-setup`.
pub fn setup_run(config: PathBuf, box_id: String) -> ExitCode {
    strands_box::run(
        config,
        Vec::new(),
        strands_box::RunOptions {
            box_id: Some(box_id),
            ..Default::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setup_run_writes_its_scratch_folder_and_has_no_code_folder_routes_mcp_or_telemetry() {
        let code = CodeFolder {
            variable: "BUN_TMPDIR".into(),
            program: "/bin/agent".into(),
            folder: "/h/.strands/box/code/ab".into(),
            base: "/h".into(),
        };
        let config = r#"
            name = "b-1"
            box_dir = "/h/.strands/box/r/b-1/box"
            [egress]
            allow = ["example.com"]
            [mcp.local]
            type = "stdio"
            [telemetry]
            endpoint = "http://127.0.0.1:4318"
            [agent]
            command = ["/bin/agent"]
            env.BUN_TMPDIR = "/h/.strands/box/code/ab"
            filesystem.read = ["/project", "/h/.strands/box/code/ab"]
            filesystem.write = ["/project"]
            [agent.ingress]
            workload_port = 4096
        "#;
        let derived: toml::Table = toml::from_str(
            &setup_config(
                config,
                "b-2",
                Path::new("/s/box"),
                Path::new("/s/unpacked"),
                &code,
            )
            .expect("a setup config"),
        )
        .expect("TOML");
        for key in ["egress", "mcp", "telemetry"] {
            assert!(!derived.contains_key(key), "{key}: {derived}");
        }
        assert_eq!(derived["name"].as_str(), Some("b-2"));
        assert_eq!(derived["box_dir"].as_str(), Some("/s/box"));
        let agent = &derived["agent"];
        assert!(agent.get("ingress").is_none(), "{agent}");
        assert_eq!(agent["env"]["BUN_TMPDIR"].as_str(), Some("/s/unpacked"));
        let list = |key: &str| -> Vec<&str> {
            agent["filesystem"][key]
                .as_array()
                .expect("a list")
                .iter()
                .filter_map(toml::Value::as_str)
                .collect()
        };
        assert_eq!(list("read"), ["/project", "/s/unpacked"]);
        assert_eq!(list("write"), ["/project", "/s/unpacked"]);
    }

    #[test]
    fn a_setup_run_that_unpacks_nothing_leaves_an_empty_folder_that_the_next_run_fills_again() {
        let scratch = tempfile::tempdir().expect("a folder");
        let program = scratch.path().join("agent");
        std::fs::write(&program, b"program bytes").expect("a program");
        let code = CodeFolder::for_program(
            "BUN_TMPDIR".into(),
            &program,
            scratch.path(),
            scratch.path(),
        )
        .expect("a code folder");
        let config = "[agent]\ncommand = [\"/bin/agent\"]\n";
        let nothing = Path::new("/usr/bin/true");
        for _ in 0..2 {
            let filled = code
                .fill(config, nothing, SETUP_LIMIT)
                .expect("a setup run");
            assert_eq!(filled, Some(Filled::default()));
            assert_eq!(
                std::fs::read_dir(&code.folder).expect("a folder").count(),
                0
            );
        }
        std::fs::write(code.folder.join(".bun-1.dylib"), b"program").expect("a file");
        assert_eq!(
            code.fill(config, nothing, SETUP_LIMIT)
                .expect("no setup run"),
            None
        );
        let left: Vec<_> = std::fs::read_dir(scratch.path().join(CODE))
            .expect("a listing")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(left, [code.folder.file_name().expect("a name")]);
    }

    #[test]
    fn a_setup_run_gets_a_policy_that_permits_nothing() {
        let scratch = tempfile::tempdir().expect("a folder");
        let program = scratch.path().join("agent");
        std::fs::write(&program, b"program bytes").expect("a program");
        let code = CodeFolder::for_program(
            "BUN_TMPDIR".into(),
            &program,
            scratch.path(),
            scratch.path(),
        )
        .expect("a code folder");
        let setup = scratch.path().join("setup");
        let kept = scratch.path().join("setup-policy");
        std::fs::write(
            &setup,
            format!(
                "#!/bin/sh\ncp \"$(dirname \"$2\")/{}\" \"{}\"\n",
                crate::profile::POLICY_FILE,
                kept.display()
            ),
        )
        .expect("a setup program");
        std::fs::set_permissions(&setup, std::fs::Permissions::from_mode(0o755))
            .expect("an executable");
        code.fill("[agent]\ncommand = [\"/bin/agent\"]\n", &setup, SETUP_LIMIT)
            .expect("a setup run");
        let policy = std::fs::read_to_string(&kept).expect("the setup run's policy");
        assert!(
            policy
                .lines()
                .all(|line| line.trim().is_empty() || line.trim_start().starts_with("//")),
            "a setup run's policy holds a rule: {policy}"
        );
    }

    #[test]
    fn a_setup_run_stopped_at_its_limit_leaves_the_folder_empty() {
        let scratch = tempfile::tempdir().expect("a folder");
        let program = scratch.path().join("agent");
        std::fs::write(&program, b"program bytes").expect("a program");
        let code = CodeFolder::for_program(
            "BUN_TMPDIR".into(),
            &program,
            scratch.path(),
            scratch.path(),
        )
        .expect("a code folder");
        let setup = scratch.path().join("setup");
        std::fs::write(
            &setup,
            "#!/bin/sh\nprintf program > \"$(dirname \"$2\")/unpacked/.bun-1.dylib\"\nexec sleep 30\n",
        )
        .expect("a setup program");
        std::fs::set_permissions(&setup, std::fs::Permissions::from_mode(0o755))
            .expect("an executable");
        let filled = code
            .fill(
                "[agent]\ncommand = [\"/bin/agent\"]\n",
                &setup,
                Duration::from_millis(500),
            )
            .expect("a setup run");
        assert_eq!(
            filled,
            Some(Filled {
                stopped: true,
                ..Filled::default()
            })
        );
        assert_eq!(
            std::fs::read_dir(&code.folder).expect("a folder").count(),
            0
        );
    }

    #[test]
    fn a_setup_run_makes_no_code_folder_through_a_link() {
        let scratch = tempfile::tempdir().expect("a folder");
        let program = scratch.path().join("agent");
        std::fs::write(&program, b"program bytes").expect("a program");
        let elsewhere = scratch.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("a folder");
        std::os::unix::fs::symlink(&elsewhere, scratch.path().join(CODE)).expect("a link");
        let code = CodeFolder::for_program(
            "BUN_TMPDIR".into(),
            &program,
            scratch.path(),
            scratch.path(),
        )
        .expect("a code folder");
        let refused = code
            .fill(
                "[agent]\ncommand = [\"/bin/agent\"]\n",
                Path::new("/usr/bin/true"),
                SETUP_LIMIT,
            )
            .expect_err("a link at code/");
        assert!(matches!(refused, Error::Symlink { .. }), "{refused}");
        assert_eq!(std::fs::read_dir(&elsewhere).expect("a folder").count(), 0);
    }

    #[test]
    fn a_file_that_would_take_too_long_to_find_in_the_program_is_left_out() {
        let mut program = vec![0_u8; 1 << 20];
        program.push(1);
        let mut part = vec![0_u8; 1 << 16];
        part.push(1);
        assert!(!lies_whole_in(&program, &part));
        assert!(lies_whole_in(&program, &[0, 0, 1]));
    }

    #[test]
    fn the_code_folder_takes_only_regular_files_that_lie_whole_in_the_program() {
        let program = b"\x7fELF header, then libopentui bytes, then more".to_vec();
        let scratch = tempfile::tempdir().expect("a folder");
        let unpacked = scratch.path().join("unpacked");
        let staged = scratch.path().join("staged");
        std::fs::create_dir(&unpacked).expect("a folder");
        std::fs::create_dir(&staged).expect("a folder");
        std::fs::write(unpacked.join(".bun-1.dylib"), b"libopentui bytes").expect("a file");
        std::fs::write(
            unpacked.join(".bun-2.dylib"),
            b"libopentui bytes, then planted",
        )
        .expect("a file");
        std::fs::write(unpacked.join(".bun-3.dylib"), b"").expect("a file");
        std::os::unix::fs::symlink("/bin/sh", unpacked.join(".bun-4.dylib")).expect("a link");
        std::fs::create_dir(unpacked.join(".bun-5")).expect("a folder");
        let filled = vet(&program, &unpacked, &staged).expect("a vet");
        assert_eq!(filled.kept, [".bun-1.dylib"]);
        assert_eq!(
            filled.refused,
            [".bun-2.dylib", ".bun-3.dylib", ".bun-4.dylib", ".bun-5"]
        );
        let copy = staged.join(".bun-1.dylib");
        assert_eq!(std::fs::read(&copy).expect("the copy"), b"libopentui bytes");
        assert_eq!(
            std::fs::metadata(&copy)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(std::fs::read_dir(&staged).expect("a listing").count(), 1);
    }
}
