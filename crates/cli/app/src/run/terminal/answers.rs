//! What the terminal still answers when `box` gives it back to the shell, which would read it as typed.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::libc;

use super::{Terminal, write_until};

/// How long a terminal may take to answer.
pub(super) const WAIT: Duration = Duration::from_secs(1);
/// The same for a terminal that has answered in this run, so the answer comes, over a slow line too.
pub(super) const SLOW_WAIT: Duration = Duration::from_secs(5);
/// How long the shell waits at most while answers keep coming.
const LONGEST_WAIT: Duration = Duration::from_secs(30);

/// Read the input up to the answer to a question of `box`, which the terminal sends after each answer
/// that it owes the agent, and leave what the user types after that to the shell.
pub(super) fn read_owed(terminal: &mut Terminal) -> io::Result<()> {
    let wait = if terminal.answered { SLOW_WAIT } else { WAIT };
    let last = Instant::now() + LONGEST_WAIT;
    let mut deadline = Instant::now() + wait;
    let (question, answer) = question(terminal.size.ws_row, terminal.size.ws_col)?;
    write_until(&mut terminal.output, question.as_bytes(), deadline)?;
    let mut input = Vec::new();
    let mut bytes = [0; 64];
    loop {
        // how much of the answer is here, so that no read goes past its end
        let here = (0..=answer.len())
            .rev()
            .find(|&length| input.ends_with(&answer.as_bytes()[..length]))
            .unwrap_or(0);
        let left = deadline.saturating_duration_since(Instant::now());
        if here == answer.len() || left.is_zero() {
            terminal.answered |= here == answer.len();
            return Ok(());
        }
        let mut ready = libc::pollfd {
            fd: terminal.input.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one descriptor that is open for the whole call.
        if unsafe { libc::poll(&mut ready, 1, left.as_millis() as i32 + 1) } <= 0 {
            continue;
        }
        let missing = (answer.len() - here).min(bytes.len());
        match nix::unistd::read(ready.fd, &mut bytes[..missing]) {
            Ok(0) => return Ok(()),
            Ok(count) => {
                for &byte in &bytes[..count] {
                    // A key that the user types between two answers is part of neither
                    if byte == 0x1b || !matches!(input.last(), None | Some(b'R')) {
                        input.push(byte);
                    }
                }
                // An answer, and not text that the user types, shows that the next one comes too
                if bytes[..count].contains(&0x1b) {
                    deadline = last.min(Instant::now() + wait);
                }
            }
            Err(Errno::EINTR | Errno::EAGAIN) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// A question that every terminal answers, and its answer: where the cursor is, in four random places,
/// because the agent could ask any fixed question too.
fn question(rows: u16, columns: u16) -> io::Result<(String, String)> {
    let mut random = [[0; 2]; 8];
    File::open("/dev/urandom")?.read_exact(random.as_flattened_mut())?;
    let mut question = String::from("\x1b7");
    let mut answer = String::new();
    for place in random.map(u16::from_ne_bytes).chunks(2) {
        let (row, column) = (place[0] % rows + 1, place[1] % columns + 1);
        question += &format!("\x1b[{row};{column}H\x1b[6n");
        answer += &format!("\x1b[{row};{column}R");
    }
    question += "\x1b8";
    Ok((question, answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The agent can't ask the last question itself**, because it is another one each time.
    #[test]
    fn each_question_is_new() {
        let [first, second] = [(); 2].map(|()| question(24, 80).unwrap());
        assert_ne!(first.1, second.1);
    }
}
