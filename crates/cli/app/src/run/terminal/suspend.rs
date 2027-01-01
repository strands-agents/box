//! Ctrl+Z: pause the agent and `box`, and give the terminal to the shell until `fg`.
//!
//! The agent runs in a session of its own that holds no shell, so the kernel drops the stop that it
//! asks for itself.

use std::io;
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use nix::libc;
pub(super) use signal_hook::iterator::Signals;

/// How often a run looks for the signal that woke it, and how many times before it takes that it did not
/// stop. Counted and not timed, because no step passes while the run is stopped.
const STEP: Duration = Duration::from_millis(10);
const STEPS: usize = 20;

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

/// Keep the signals that wake or end a paused run from now on. Box Core ends the run for the two that end
/// it, and for an ignored one it does not.
pub(super) fn listen() -> io::Result<Signals> {
    let ends = [libc::SIGHUP, libc::SIGTERM].into_iter();
    let ends = ends.filter(|signal| !is_ignored(*signal));
    Signals::new(ends.chain([libc::SIGCONT]))
}

/// Stop this process with its whole group, a script that started it included. Return true after `fg`, and
/// false when one of `signals` ends the run instead, while its shell keeps the terminal or is gone.
pub(super) fn wait_for_fg(mut signals: Signals, terminal: libc::c_int) -> io::Result<bool> {
    // SAFETY: reads of the kernel's job state.
    let foreground = || unsafe { libc::tcgetpgrp(terminal) == libc::getpgrp() };
    // The terminal of another session, as after `su -c` on Linux, has no shell for this run
    if !foreground() {
        return Ok(true);
    }
    if signals.pending().any(|signal| signal != libc::SIGCONT) {
        return Ok(false);
    }
    let mut ending = false;
    let mut stop = libc::SIGTSTP;
    loop {
        let mut continued = false;
        // SAFETY: a signal to this process's own group.
        unsafe { libc::kill(0, stop) };
        for step in 0..2 * STEPS {
            std::thread::sleep(STEP);
            for signal in signals.pending() {
                continued |= signal == libc::SIGCONT;
                ending |= signal != libc::SIGCONT;
            }
            if !continued && step < STEPS {
                continue;
            }
            if foreground() {
                return Ok(true);
            }
            // `kill %1` and a closed window send one beside the signal that continues the run
            if ending {
                return Ok(false);
            }
        }
        // With no terminal, or no shell to continue the run, nobody else ends it
        // SAFETY: a read of the kernel's job state, and a signal to this process.
        unsafe {
            if !continued || libc::tcgetpgrp(terminal) == -1 {
                libc::kill(libc::getpid(), libc::SIGTERM);
                return Ok(false);
            }
        }
        // `bg`: stop again, as a program that reads the terminal does there
        stop = libc::SIGTTIN;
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
