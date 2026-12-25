//! Ctrl+Z: pause the agent and `box`, and give the terminal to the shell until `fg`.
//!
//! The agent runs in a session of its own that holds no shell, so the kernel drops the stop that it
//! asks for itself.

use std::io;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nix::libc;

/// How often, and how many times, a run that did not stop looks for the signal that continues it.
/// Counted and not timed, because no step passes while the run is stopped.
const STEP: Duration = Duration::from_millis(10);
const STEPS: usize = 20;

/// The signals that end a run, which Box Core handles.
const ENDS: [libc::c_int; 2] = [libc::SIGHUP, libc::SIGTERM];

/// The agent's process groups while they are stopped: the one that leads its session, then the one that
/// gets the keys where that is another one, as in an agent that is a shell.
pub(super) struct Paused(Vec<libc::pid_t>);

impl Paused {
    pub(super) fn stop(master: &std::fs::File) -> Self {
        let terminal = master.as_raw_fd();
        // SAFETY: two reads of the terminal's state.
        let mut groups = unsafe { vec![libc::tcgetsid(terminal), libc::tcgetpgrp(terminal)] };
        groups.retain(|group| *group > 1);
        // each group once, because an agent draws again each time that it continues
        groups.dedup();
        // the leader first, so it does not see its own job stop
        for group in &groups {
            signal(*group, libc::SIGSTOP);
        }
        Self(groups)
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        for group in self.0.iter().rev() {
            signal(*group, libc::SIGCONT);
        }
    }
}

fn signal(group: libc::pid_t, signal: libc::c_int) {
    // SAFETY: a signal to a group of the agent's session, which this process is not in.
    unsafe { libc::kill(-group, signal) };
}

/// How a pause ended.
#[derive(PartialEq)]
pub(super) enum Woken {
    /// The terminal is this run's again.
    Foreground,
    /// The run ends, and its shell keeps the terminal or is gone.
    Ending,
}

/// Stop this process with its whole group, a script that started it included, until `fg`, or until the
/// run has to end.
pub(super) fn wait_for_fg(terminal: libc::c_int) -> io::Result<Woken> {
    let continued = Arc::new(AtomicBool::new(false));
    let ends = Arc::new(AtomicBool::new(false));
    let mut handlers = vec![signal_hook::flag::register(
        libc::SIGCONT,
        continued.clone(),
    )?];
    // an ignored signal does not end the run
    for signal in ENDS.into_iter().filter(|signal| !is_ignored(*signal)) {
        handlers.push(signal_hook::flag::register(signal, ends.clone())?);
    }
    let woken = stop_until_woken(terminal, &continued, &ends);
    for handler in handlers {
        signal_hook::low_level::unregister(handler);
    }
    if woken == Woken::Ending {
        // The last lines go to a terminal of the shell, where `stty tostop` would stop the run again
        // SAFETY: a change of one signal's action.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    }
    Ok(woken)
}

fn stop_until_woken(terminal: libc::c_int, continued: &AtomicBool, ends: &AtomicBool) -> Woken {
    let mut signal = libc::SIGTSTP;
    loop {
        continued.store(false, Ordering::Relaxed);
        // SAFETY: a signal to this process's own group.
        unsafe { libc::kill(0, signal) };
        let stopped = (0..STEPS).any(|_| {
            std::thread::sleep(STEP);
            continued.load(Ordering::Relaxed)
        });
        // SAFETY: reads of the kernel's job state.
        let foreground = || unsafe { libc::tcgetpgrp(terminal) };
        for _ in 0..STEPS {
            if foreground() == unsafe { libc::getpgrp() } {
                return Woken::Foreground;
            }
            // `kill %1` and a closed window send a signal that ends the run beside the one that
            // continues it
            if ends.load(Ordering::Relaxed) {
                return Woken::Ending;
            }
            std::thread::sleep(STEP);
        }
        // With no terminal, or no shell to continue the run, nobody else ends it
        if foreground() == -1 || !stopped {
            // SAFETY: a signal to this process, which got none that ends it.
            unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            return Woken::Ending;
        }
        // `bg`: stop again, as a program that reads the terminal does there
        signal = libc::SIGTTIN;
    }
}

fn is_ignored(signal: libc::c_int) -> bool {
    // SAFETY: zeroed storage is a valid action, and a null new action only reads the current one.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut action);
        action.sa_sigaction == libc::SIG_IGN
    }
}
