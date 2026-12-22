//! The programs that a sandboxed process leaves behind on macOS, each outside its process group.
//!
//! | Name | How it leaves |
//! | --- | --- |
//! | `setsid` | a fork that starts a session of its own |
//! | `daemon` | a fork, `setsid`, and a second fork, as a daemon starts itself |
//! | `spawn` | `posix_spawn` with `POSIX_SPAWN_SETSID`, as `detached: true` starts a program in Node and Bun |
//! | `hop` | a session of its own that writes an empty line, forks a child, and exits, forever, so no PID lives long |

use std::process::ExitCode;

/// How long a program stays when nothing ends it, so a failed test leaves no program for long.
const STAY_SECONDS: libc::c_uint = 60;

/// macOS's flag of `sys/spawn.h`, which `libc` does not name.
const POSIX_SPAWN_SETSID: libc::c_short = 0x0400;

/// Leave one program for each name in `ways`; each prints `left <name> <pid>` once it is outside the
/// group, and stays.
pub(crate) fn leave(ways: &[String]) -> ExitCode {
    for way in ways {
        match way.as_str() {
            "setsid" => in_a_child(|| {
                new_session();
                stay("setsid");
            }),
            "daemon" => in_a_child(|| {
                new_session();
                in_a_child(|| stay("daemon"));
            }),
            "spawn" => spawn_in_a_session(),
            "hop" => in_a_child(|| {
                new_session();
                println!("left hop {}", std::process::id());
                // SAFETY: a time before which the chain started, read by every link of it.
                let started = unsafe { libc::time(std::ptr::null_mut()) };
                // SAFETY: time takes a null pointer, write reads one byte, and fork has no arguments.
                while unsafe { libc::time(std::ptr::null_mut()) } - started
                    < i64::from(STAY_SECONDS)
                    && unsafe { libc::write(1, c"\n".as_ptr().cast(), 1) } == 1
                    && unsafe { libc::fork() } <= 0
                {}
            }),
            other => {
                eprintln!("probe: no way to leave a program is called {other:?}");
                return ExitCode::from(2);
            }
        }
    }
    ExitCode::SUCCESS
}

/// End the processes that carry the mark `shape` from inside a sandbox that carries it too, and print
/// what came of it.
pub(crate) fn end(shape: &str) {
    let mark: containment::RunMark = serde_json::from_str(shape).expect("a mark");
    println!("{:?}", mark.end_processes(std::time::Duration::ZERO));
}

/// The program that `spawn` starts.
pub(crate) fn stay(way: &str) {
    println!("left {way} {}", std::process::id());
    // SAFETY: sleep takes no pointer.
    unsafe { libc::sleep(STAY_SECONDS) };
}

/// Run `child` in a forked process, which then exits.
fn in_a_child(child: impl FnOnce()) {
    // SAFETY: this process has one thread, so the child may run any code.
    match unsafe { libc::fork() } {
        0 => {
            child();
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(0) }
        }
        -1 => panic!("fork: {}", std::io::Error::last_os_error()),
        _ => {}
    }
}

fn new_session() {
    // SAFETY: setsid takes no argument; a forked child leads no group, so it succeeds.
    assert_ne!(unsafe { libc::setsid() }, -1, "setsid");
}

/// Start this binary's `--stay` in a session of its own, with no environment.
fn spawn_in_a_session() {
    let program = std::ffi::CString::new(
        std::env::current_exe()
            .expect("the probe's path")
            .into_os_string()
            .into_encoded_bytes(),
    )
    .expect("a path with no NUL");
    let arguments = [
        program.as_ptr().cast_mut(),
        c"--stay".as_ptr().cast_mut(),
        std::ptr::null_mut(),
    ];
    let environment = [std::ptr::null_mut::<libc::c_char>()];
    let mut pid = 0;
    // SAFETY: each array ends with a null pointer, every string is NUL terminated and lives through
    // the call, and `attributes` is initialized before use.
    let result = unsafe {
        let mut attributes = std::mem::zeroed();
        assert_eq!(libc::posix_spawnattr_init(&raw mut attributes), 0);
        assert_eq!(
            libc::posix_spawnattr_setflags(&raw mut attributes, POSIX_SPAWN_SETSID),
            0
        );
        libc::posix_spawn(
            &raw mut pid,
            program.as_ptr(),
            std::ptr::null(),
            &raw const attributes,
            arguments.as_ptr(),
            environment.as_ptr(),
        )
    };
    assert_eq!(
        result,
        0,
        "posix_spawn: {}",
        std::io::Error::from_raw_os_error(result)
    );
}
