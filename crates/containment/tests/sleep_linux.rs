//! A workload can sleep through either kernel sleep call, as glibc and musl programs do.
#![cfg(target_os = "linux")]

use std::io::{self, Write as _};
use std::process::Command;

use containment::{ContainmentConfig, Operation, Scope};
use sha2::{Digest, Sha256};

const MARKER: &str = "SLEEP_RESULT=";

/// The errno of a raw syscall that answered `-1`, or `None` when it slept.
fn refusal(answer: libc::c_long) -> Option<i32> {
    (answer == -1).then(|| io::Error::last_os_error().raw_os_error().unwrap())
}

/// One millisecond, short enough to keep the probe fast and long enough to be a real sleep.
const ONE_MILLISECOND: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 1_000_000,
};

/// The workload side: inside the box, make each sleep call once and report its errno.
#[test]
fn sleep_probe() {
    if std::env::var_os("BOX_SLEEP_PROBE").is_none() {
        return;
    }
    // SAFETY: each call reads one live timespec and writes no remainder, as that pointer is null.
    let report = unsafe {
        serde_json::json!({
            "nanosleep": refusal(libc::syscall(
                libc::SYS_nanosleep,
                &ONE_MILLISECOND,
                std::ptr::null_mut::<libc::timespec>(),
            )),
            "clock_nanosleep": refusal(libc::syscall(
                libc::SYS_clock_nanosleep,
                libc::CLOCK_MONOTONIC,
                0,
                &ONE_MILLISECOND,
                std::ptr::null_mut::<libc::timespec>(),
            )),
        })
    };
    println!("{MARKER}{report}");
    io::stdout().flush().unwrap();
}

/// Run the probe in a real box, and return what it reports.
fn probe() -> serde_json::Value {
    let executable = std::env::current_exe().unwrap();
    let json = ContainmentConfig::new()
        .allow(&executable, Operation::Read, Scope::File)
        .unwrap()
        .allow(&executable, Operation::Exec, Scope::File)
        .unwrap()
        .to_json()
        .unwrap();
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), &json).unwrap();
    let digest = Sha256::digest(json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let output = Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
        .arg("--config")
        .arg(config_file.path())
        .arg("--config-sha256")
        .arg(digest)
        .arg("--target-env-json")
        .arg(serde_json::json!({ "BOX_SLEEP_PROBE": "1" }).to_string())
        .arg("--")
        .arg(&executable)
        .args(["--exact", "sleep_probe", "--nocapture", "--test-threads=1"])
        .output()
        .expect("launch the real containment trampoline");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report = stdout
        .lines()
        .find_map(|line| line.split_once(MARKER).map(|(_, report)| report))
        .unwrap_or_else(|| {
            panic!(
                "the probe reported nothing: status {}\nstdout:\n{stdout}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
        });
    serde_json::from_str(report).expect("the probe reports JSON")
}

/// musl's `nanosleep` and `sleep` issue `nanosleep`, and Rust's `thread::sleep` panics on any
/// error but `EINTR`, so a refusal crashes a musl program on its first wait. glibc's
/// `clock_nanosleep` is the control: it shows the box itself lets a workload sleep.
#[test]
fn a_workload_sleeps_through_nanosleep_as_a_musl_program_does() {
    let report = probe();
    assert_eq!(
        report["clock_nanosleep"],
        serde_json::Value::Null,
        "the glibc sleep call: {report}"
    );
    assert_eq!(
        report["nanosleep"],
        serde_json::Value::Null,
        "the musl sleep call: {report}"
    );
}
