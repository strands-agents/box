//! The end of a macOS run reaches every process that the run started, and no other, by the mark that
//! its sandbox carries.

#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use containment::{ContainmentConfig, ContainmentError, Network, Operation, RunMark, Scope};
use sha2::{Digest as _, Sha256};

/// How long the end of a run may take in these tests.
const LIMIT: Duration = Duration::from_secs(5);

/// Whether process `pid` exists, a dead one that nobody has collected included.
fn exists(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only tests for the process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Whether process `pid` is gone once launchd has had time to collect it.
fn is_gone(pid: libc::pid_t) -> bool {
    let deadline = Instant::now() + LIMIT;
    while exists(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    !exists(pid)
}

/// Start the probe in a sandbox that carries `mark`, as the leader of a process group of its own;
/// answer it and the file that holds what it prints.
fn launch(mark: &RunMark, work: &Path, arguments: &[&str]) -> (Child, PathBuf) {
    use std::os::unix::process::CommandExt as _;

    let probe = Path::new(env!("CARGO_BIN_EXE_containment-test-probe"))
        .canonicalize()
        .expect("the probe's executable identity");
    let config = ContainmentConfig::new()
        .allow(&probe, Operation::Exec, Scope::File)
        .expect("execute the probe")
        .allow(Path::new("/"), Operation::Read, Scope::Dir)
        .expect("the root's own entry")
        .allow(Path::new("/dev/null"), Operation::Read, Scope::File)
        .expect("read the null device")
        .set_network(Network::localhost().connect(43123))
        .expect("one proxy port")
        .mark(mark);
    let json = config.to_json().expect("config JSON");
    let digest: String = Sha256::digest(json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let folder = tempfile::tempdir_in(work)
        .expect("a folder for one launch")
        .keep();
    let config_path = folder.join("containment.json");
    std::fs::write(&config_path, json).expect("write the config");
    let said = folder.join("said.txt");
    let output = std::fs::File::create(&said).expect("the probe's output");
    let leader = Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
        .arg("--config")
        .arg(&config_path)
        .arg("--config-sha256")
        .arg(digest)
        .args(["--target-env-json", "{}", "--"])
        .arg(&probe)
        .args(arguments)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(output)
        .spawn()
        .expect("the trampoline starts");
    (leader, said)
}

/// The PIDs of the programs that said in `said` that they left, once there are `count`.
fn left_programs(said: &Path, count: usize) -> Vec<libc::pid_t> {
    let deadline = Instant::now() + LIMIT;
    loop {
        let text = std::fs::read_to_string(said).expect("the probe's output");
        let left: Vec<libc::pid_t> = text
            .lines()
            .filter_map(|line| line.strip_prefix("left ")?.split(' ').nth(1)?.parse().ok())
            .collect();
        if left.len() == count {
            return left;
        }
        assert!(Instant::now() < deadline, "{count} programs left {text:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run the probe in a sandbox that carries `mark`, leave one program for each way in `ways`, and kill
/// the probe's process group; answer their PIDs and the file that they write.
fn leave(mark: &RunMark, work: &Path, ways: &[&str]) -> (Vec<libc::pid_t>, PathBuf) {
    let (mut leader, said) = launch(mark, work, &[&["--leave"], ways].concat());
    let group = libc::pid_t::try_from(leader.id()).expect("a PID");
    let status = leader.wait().expect("the leader ends");
    assert!(status.success(), "the probe left its programs: {status:?}");
    let left = left_programs(&said, ways.len());
    // SAFETY: kill takes no pointer; the group was the leader's own.
    unsafe { libc::kill(-group, libc::SIGKILL) };
    (left, said)
}

/// **A program that left its process group in any way ends with its run, and another run's program
/// stays**: a kill of the group misses each one, and the mark finds it.
#[test]
fn each_program_that_left_the_group_ends_with_its_own_run() {
    let work = tempfile::tempdir().expect("a temporary directory");
    let (first, second) = (
        RunMark::draw().expect("a mark"),
        RunMark::draw().expect("a mark"),
    );
    // Many of each, so that some are still on their way out at the next look: each counts once.
    let ways = ["setsid", "daemon", "spawn"].repeat(12);
    let (of_first, _) = leave(&first, work.path(), &ways);
    let (of_second, _) = leave(&second, work.path(), &["setsid"]);
    for pid in of_first.iter().chain(&of_second) {
        assert!(
            exists(*pid),
            "a kill of the group ended {pid}, so it never left"
        );
    }

    let ended = first.end_processes(LIMIT).expect("the first run ends");
    assert_eq!(
        ended.into_iter().collect::<Vec<_>>(),
        [("containment-test-probe".to_string(), ways.len())]
    );
    for (way, pid) in ways.iter().zip(&of_first) {
        assert!(is_gone(*pid), "{way}: {pid} outlived its run");
    }
    assert!(
        exists(of_second[0]),
        "the end of one run ended another's program"
    );
    second.end_processes(LIMIT).expect("the second run ends");
    assert!(is_gone(of_second[0]), "{} outlived its run", of_second[0]);
}

/// **A program that forks and exits in a loop ends too**, although its PID changes faster than one
/// look at every process takes: no link of a chain writes another line once the run has ended.
#[test]
fn a_program_that_forks_forever_ends_with_its_run() {
    let work = tempfile::tempdir().expect("a temporary directory");
    let mark = RunMark::draw().expect("a mark");
    let (_, said) = leave(&mark, work.path(), &["hop"; 24]);
    let ended = mark.end_processes(LIMIT).expect("every chain ends");
    assert!(!ended.is_empty(), "the chains ran when the run ended");
    let length = || std::fs::metadata(&said).expect("the chains' output").len();
    let at_the_end = length();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(length(), at_the_end, "a chain outlived the run");
}

/// **A process that the box kills itself is no program that outlived the run**, although the end of
/// the run finds it at its first look and nobody has collected it yet.
#[test]
fn a_process_that_the_box_kills_itself_is_not_counted() {
    let work = tempfile::tempdir().expect("a temporary directory");
    let mark = RunMark::draw().expect("a mark");
    let (mut leader, said) = launch(&mark, work.path(), &["--stay"]);
    left_programs(&said, 1);
    let ended = std::thread::scope(|scope| {
        scope.spawn(|| {
            // After the first look, which takes a few milliseconds, and long before the wait ends.
            std::thread::sleep(Duration::from_millis(40));
            leader.kill().expect("the box kills its own process");
        });
        mark.end_processes(LIMIT).expect("the run ends")
    });
    assert!(ended.is_empty(), "{ended:?}");
    leader.wait().expect("the process is collected");
}

/// **A run that still finds a program at its limit fails and names it**, so it never reports a clean
/// end and the operator can find the program.
#[test]
fn a_program_that_is_left_at_the_limit_fails_the_run() {
    let work = tempfile::tempdir().expect("a temporary directory");
    let mark = RunMark::draw().expect("a mark");
    let (left, _) = leave(&mark, work.path(), &["setsid"]);
    match mark.end_processes(Duration::ZERO) {
        Err(ContainmentError::ProcessesRemain { remaining }) => assert_eq!(
            remaining,
            format!("\"containment-test-probe\" (PID {})", left[0])
        ),
        other => panic!("no time is left for the second look: {other:?}"),
    }
    mark.end_processes(LIMIT).expect("the run ends");
}

/// **A box that finds the mark on itself ends nothing**: a check that matches the box could match every
/// program of the operator.
#[test]
fn a_box_that_finds_the_mark_on_itself_ends_nothing() {
    let work = tempfile::tempdir().expect("a temporary directory");
    let mark = RunMark::draw().expect("a mark");
    let (left, _) = leave(&mark, work.path(), &["setsid"]);
    let shape = serde_json::to_string(&mark).expect("the mark");
    let (mut inside, said) = launch(&mark, work.path(), &["--end", &shape]);
    inside.wait().expect("the probe ends");
    let said = std::fs::read_to_string(said).expect("the probe's output");
    assert!(
        said.contains("finds the run's mark on the box itself"),
        "{said:?}"
    );
    assert!(exists(left[0]), "it ended {}", left[0]);
    mark.end_processes(LIMIT).expect("the run ends");
}
