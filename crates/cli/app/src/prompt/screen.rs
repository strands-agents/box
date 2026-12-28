//! The terminal itself: its keys, its size, its raw mode, and the rows that a question holds on it.

use std::io::{self, BufRead, Write};

use nix::libc;
use nix::sys::termios::{self, SetArg, SpecialCharacterIndices, Termios};

use super::frame::Frame;

/// The rows that are on the terminal, so that the next frame rewrites only what changed.
#[derive(Debug, Default)]
pub(super) struct Screen {
    lines: Vec<String>,
    /// The row that the cursor is on.
    row: usize,
    size: (usize, usize),
}

impl Screen {
    /// Show `frame` in place of the last one; after a resize, below it, or on a cleared screen when
    /// the question owns the `whole` one.
    pub(super) fn draw(
        &mut self,
        output: &mut dyn Write,
        frame: &Frame,
        size: (usize, usize),
        color: bool,
        whole: bool,
    ) -> io::Result<()> {
        let mut text = "\x1b[?25l\r".to_string();
        if self.size != size {
            // the terminal has moved the old rows
            if whole {
                text.push_str("\x1b[H\x1b[J");
            } else if !self.lines.is_empty() {
                text.push_str(&down(self.lines.len() - 1 - self.row));
                text.push_str("\r\n");
            }
            *self = Self {
                size,
                ..Self::default()
            };
        }
        text.push_str(&up(self.row));
        let mut lines: Vec<String> = frame
            .lines
            .iter()
            .map(|line| line.painted(size.0, color))
            .collect();
        lines.resize(lines.len().max(self.lines.len()), String::new());
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                // A line feed makes the row when it is not there yet.
                text.push_str(if index < self.lines.len() {
                    "\x1b[B\r"
                } else {
                    "\r\n"
                });
            }
            if self.lines.get(index) != Some(line) {
                text.push_str("\x1b[2K");
                text.push_str(line);
            }
        }
        self.row = lines.len().saturating_sub(1);
        self.lines = lines;
        if let Some((row, column)) = frame.cursor {
            text.push_str(&up(self.row - row));
            text.push_str(&format!("\r\x1b[{column}C\x1b[?25h"));
            self.row = row;
        }
        output.write_all(text.as_bytes())?;
        output.flush()
    }

    /// Erase the rows, and leave the cursor where the first one was.
    pub(super) fn clear(&mut self, output: &mut dyn Write) -> io::Result<()> {
        let screen = std::mem::take(self);
        if !screen.lines.is_empty() {
            write!(output, "\r{}\x1b[J", up(screen.row))?;
        }
        write!(output, "\x1b[?25h")?;
        output.flush()
    }
}

fn up(rows: usize) -> String {
    if rows == 0 {
        String::new()
    } else {
        format!("\x1b[{rows}A")
    }
}

fn down(rows: usize) -> String {
    if rows == 0 {
        String::new()
    } else {
        format!("\x1b[{rows}B")
    }
}

/// The columns and rows of the terminal.
pub(crate) fn size() -> io::Result<(usize, usize)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize to the valid pointer.
    if unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ as _, &mut size) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        usize::from(size.ws_col).max(2),
        usize::from(size.ws_row).max(4),
    ))
}

/// The columns of the terminal, or 80 when no size is available.
pub(crate) fn columns() -> usize {
    size().map_or(80, |(columns, _)| columns)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    Up,
    Down,
    Left,
    Right,
    Tab,
    BackTab,
    PageUp,
    PageDown,
    Enter,
    Backspace,
    Escape,
    /// Ctrl+C, Ctrl+D, or the end of the input.
    Exit,
    Char(char),
    Other,
}

/// The next key; `raw` bounds the wait for the rest of an escape sequence, so Esc alone is one.
pub(super) fn read_key(input: &mut dyn BufRead, mut raw: Option<&mut RawInput>) -> io::Result<Key> {
    Ok(match byte(input)? {
        None | Some(3 | 4) => Key::Exit,
        Some(b'\r' | b'\n') => Key::Enter,
        Some(8 | 127) => Key::Backspace,
        Some(b'\t') => Key::Tab,
        Some(27) => {
            if let Some(raw) = raw.as_deref_mut() {
                raw.timeout(true)?;
            }
            let key = escape(input);
            if let Some(raw) = raw {
                raw.timeout(false)?;
            }
            key?
        }
        Some(0..=31) => Key::Other,
        Some(first) => character(first, input)?,
    })
}

fn byte(input: &mut dyn BufRead) -> io::Result<Option<u8>> {
    let mut buffer = [0];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(buffer[0])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn escape(input: &mut dyn BufRead) -> io::Result<Key> {
    if !matches!(byte(input)?, Some(b'[' | b'O')) {
        return Ok(Key::Escape);
    }
    let mut parameter = Vec::new();
    for _ in 0..16 {
        match byte(input)? {
            Some(b'A') => return Ok(Key::Up),
            Some(b'B') => return Ok(Key::Down),
            Some(b'C') => return Ok(Key::Right),
            Some(b'D') => return Ok(Key::Left),
            Some(b'Z') => return Ok(Key::BackTab),
            Some(b'~') if parameter == b"5" => return Ok(Key::PageUp),
            Some(b'~') if parameter == b"6" => return Ok(Key::PageDown),
            Some(0x40..=0x7e) => return Ok(Key::Other),
            None => return Ok(Key::Escape),
            Some(byte) => parameter.push(byte),
        }
    }
    Ok(Key::Escape)
}

/// The character that starts with the byte `first`, or no key for bytes that are no UTF-8.
fn character(first: u8, input: &mut dyn BufRead) -> io::Result<Key> {
    let length = match first {
        0xc0.. => first.leading_ones() as usize,
        _ => 1,
    };
    let mut bytes = vec![first];
    while bytes.len() < length.min(4) {
        match input.fill_buf()?.first() {
            Some(next @ 0x80..=0xbf) => bytes.push(*next),
            _ => return Ok(Key::Other),
        }
        input.consume(1);
    }
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.chars().next())
        .filter(|character| !character.is_control())
        .map_or(Key::Other, Key::Char))
}

/// Standard input in raw mode, until it is dropped.
pub(super) struct RawInput {
    saved: Termios,
    current: Termios,
}

impl RawInput {
    pub(super) fn new() -> io::Result<Self> {
        let saved = termios::tcgetattr(io::stdin())?;
        let mut current = saved.clone();
        termios::cfmakeraw(&mut current);
        current.input_flags = saved.input_flags;
        current.output_flags = saved.output_flags;
        current.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
        current.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
        termios::tcsetattr(io::stdin(), SetArg::TCSANOW, &current)?;
        Ok(Self { saved, current })
    }

    fn timeout(&mut self, enabled: bool) -> io::Result<()> {
        self.current.control_chars[SpecialCharacterIndices::VMIN as usize] = u8::from(!enabled);
        self.current.control_chars[SpecialCharacterIndices::VTIME as usize] = u8::from(enabled);
        termios::tcsetattr(io::stdin(), SetArg::TCSANOW, &self.current)?;
        Ok(())
    }
}

impl Drop for RawInput {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(io::stdin(), SetArg::TCSANOW, &self.saved);
    }
}
