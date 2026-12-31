//! Test-only workload that reports its cgroup, starts processes until one fails, takes memory,
//! keeps a CPU busy, or tries to reach its user's service manager.

// A test probe's stdout is the probe's own report to its test, not a Box Core message.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(target_os = "linux")]
use std::io::Write as _;

#[cfg(target_os = "linux")]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["cgroup"] => println!("cgroup={}", own_cgroup()),
        ["fork", most] => fork(most.parse().unwrap_or_else(|_| usage())),
        ["memory", mebibytes] => memory(mebibytes.parse().unwrap_or_else(|_| usage())),
        ["freeable-memory", mebibytes] => {
            freeable_memory(mebibytes.parse().unwrap_or_else(|_| usage()))
        }
        ["spin", millis] => spin(millis.parse().unwrap_or_else(|_| usage())),
        ["bus", uid] => bus(uid),
        _ => usage(),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    usage()
}

fn usage() -> ! {
    eprintln!(
        "usage: box-resource-probe cgroup | fork <most> | memory <MiB> | freeable-memory <MiB> | \
         spin <ms> | bus <uid>"
    );
    std::process::exit(2)
}

/// The cgroup v2 path of this process, or empty on a host without one.
#[cfg(target_os = "linux")]
fn own_cgroup() -> String {
    std::fs::read_to_string("/proc/self/cgroup")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or_default()
        .to_string()
}

/// Start up to `most` children that each wait for this process's stdin to close, and report how
/// many started and the error of the first start that failed. The children stay alive until stdin
/// closes, so the test can look at the box while its workload sits at the limit.
#[cfg(target_os = "linux")]
fn fork(most: usize) {
    let mut children = Vec::new();
    let mut failure = 0;
    for _ in 0..most {
        // SAFETY: the child calls only async-signal-safe `read` and `_exit`.
        match unsafe { libc::fork() } {
            -1 => {
                failure = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
                break;
            }
            0 => {
                let mut byte = 0_u8;
                // SAFETY: one read into a local byte, then exit without unwinding.
                unsafe {
                    while libc::read(0, (&raw mut byte).cast(), 1) > 0 {}
                    libc::_exit(0);
                }
            }
            child => children.push(child),
        }
    }
    println!(
        "cgroup={} forked={} errno={failure}",
        own_cgroup(),
        children.len()
    );
    let _ = std::io::stdout().flush();
    let mut rest = String::new();
    let _ = std::io::stdin().read_line(&mut rest);
    for child in children {
        // SAFETY: waits for this process's own child.
        unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
    }
}

/// Take `mebibytes` of memory one mebibyte at a time, touching every page.
#[cfg(target_os = "linux")]
fn memory(mebibytes: usize) {
    println!("cgroup={}", own_cgroup());
    let mut held: Vec<Vec<u8>> = Vec::new();
    for taken in 1..=mebibytes {
        held.push(vec![1_u8; 1 << 20]);
        if taken % 16 == 0 {
            println!("taken={taken}");
            let _ = std::io::stdout().flush();
        }
    }
    println!("TOOK_ALL={}", held.len());
}

/// Take `mebibytes` of memory one mebibyte at a time, and let the kernel take each one back when it
/// needs room.
#[cfg(target_os = "linux")]
fn freeable_memory(mebibytes: usize) {
    const SIZE: usize = 1 << 20;
    for _ in 0..mebibytes {
        // SAFETY: a new private mapping, written inside its bounds and not used again.
        unsafe {
            let pages = libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(pages, libc::MAP_FAILED);
            libc::memset(pages, 1, SIZE);
            assert_eq!(libc::madvise(pages, SIZE, libc::MADV_FREE), 0);
        }
    }
    println!("TOOK_ALL={mebibytes}");
}

/// Keep one CPU busy for `millis` milliseconds of wall time, then report it.
#[cfg(target_os = "linux")]
fn spin(millis: u64) {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(millis);
    let mut turns: u64 = 0;
    while std::time::Instant::now() < until {
        turns = std::hint::black_box(turns.wrapping_add(1));
    }
    println!("spun={millis}");
}

/// Try to connect to the user bus of `uid` at its fixed path, and report the outcome and which
/// variables that name a bus this process was given.
#[cfg(target_os = "linux")]
fn bus(uid: &str) {
    let path = format!("/run/user/{uid}/bus");
    let outcome = match std::os::unix::net::UnixStream::connect(&path) {
        Ok(_) => "connected".to_string(),
        Err(error) => format!("refused:{}", error.raw_os_error().unwrap_or(-1)),
    };
    let named: Vec<&str> = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
    println!(
        "cgroup={} bus={outcome} named={}",
        own_cgroup(),
        if named.is_empty() {
            "none".to_string()
        } else {
            named.join(",")
        }
    );
}
