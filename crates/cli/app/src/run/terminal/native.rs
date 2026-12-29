use alacritty_terminal::vte::{Params, Parser, Perform};

/// The mouse modes an agent can turn on, which the activity view replaces while it is open.
const MOUSE_MODES: [u16; 8] = [9, 1000, 1002, 1003, 1005, 1006, 1015, 1016];

/// The modes that change what the shell would read while the run is paused, or how the agent's lines
/// wrap: cursor keys, line wrap, focus reports, bracketed paste, color scheme and resize reports.
const SHELL_MODES: [u16; 6] = [1, 7, 1004, 2004, 2031, 2048];

/// The agent's output state that `box` needs before it writes its own bytes between the agent's.
#[derive(Default)]
pub(super) struct OutputState {
    sequence: Sequence,
    parameters: Vec<u8>,
    continuation: u8,
    alternate: Option<u16>,
    cursor_hidden: bool,
    synchronized: bool,
    mouse: [bool; MOUSE_MODES.len()],
    /// Whether each mode is on, where the agent set it.
    shell: [Option<bool>; SHELL_MODES.len()],
    /// The agent's last xterm `modifyOtherKeys`, as it wrote it.
    other_keys: Vec<u8>,
    /// The agent's last cursor style, as it wrote it.
    cursor_style: Vec<u8>,
}

#[derive(Default, PartialEq)]
enum Sequence {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    String,
    StringEscape,
}

impl OutputState {
    pub(super) fn process(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.byte(byte);
        }
    }

    /// Whether `box` can write here without splitting an escape sequence or a character.
    pub(super) fn boundary(&self) -> bool {
        self.sequence == Sequence::Ground && self.continuation == 0
    }

    /// Whether the agent is inside a synchronized update, which the host has not drawn yet.
    pub(super) fn synchronized(&self) -> bool {
        self.synchronized
    }

    /// Whether the agent asked for SGR mouse reports, the only form the host sends after the view.
    pub(super) fn sgr_mouse(&self) -> bool {
        self.mouse[..4].iter().any(|on| *on) && self.mouse[5]
    }

    pub(super) fn alternate(&self) -> Option<u16> {
        self.alternate
    }

    /// The bytes that put the agent's cursor visibility and mouse modes back on the host.
    pub(super) fn restore_modes(&self, output: &mut Vec<u8>) {
        for mode in MOUSE_MODES {
            output.extend_from_slice(format!("\x1b[?{mode}l").as_bytes());
        }
        for (mode, on) in MOUSE_MODES.iter().zip(self.mouse) {
            if on {
                output.extend_from_slice(format!("\x1b[?{mode}h").as_bytes());
            }
        }
        output.extend_from_slice(if self.cursor_hidden {
            b"\x1b[?25l"
        } else {
            b"\x1b[?25h"
        });
    }

    /// The bytes that take the agent's screen and modes off the host while the run is paused. The keyboard
    /// protocol keeps a stack for each screen, so the shell gets an entry of its own on both. A soft reset
    /// would clear them in some terminals.
    pub(super) fn leave(&self) -> Vec<u8> {
        let mut output = b"\x18\x1b\\\x1b[?2026l\x1b[>0u".to_vec();
        if let Some(mode) = self.alternate {
            output.extend_from_slice(format!("\x1b[?{mode}l\x1b[>0u").as_bytes());
        }
        output.extend_from_slice(super::SHELL_SCREEN.as_bytes());
        output
    }

    /// The bytes that put back what `leave` took off the host.
    pub(super) fn enter(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(b"\x1b[<u");
        if let Some(mode) = self.alternate {
            output.extend_from_slice(format!("\x1b[?{mode}h\x1b[<u").as_bytes());
        }
        for (mode, on) in SHELL_MODES.iter().zip(self.shell) {
            if let Some(on) = on {
                let action = if on { 'h' } else { 'l' };
                output.extend_from_slice(format!("\x1b[?{mode}{action}").as_bytes());
            }
        }
        output.extend_from_slice(&self.other_keys);
        output.extend_from_slice(&self.cursor_style);
        self.restore_modes(output);
    }

    fn byte(&mut self, byte: u8) {
        self.sequence = match std::mem::take(&mut self.sequence) {
            Sequence::Ground => {
                self.continuation = match byte {
                    0x80..=0xbf => self.continuation.saturating_sub(1),
                    0xc0..=0xdf => 1,
                    0xe0..=0xef => 2,
                    0xf0..=0xf7 => 3,
                    _ => 0,
                };
                if byte == 0x1b {
                    Sequence::Escape
                } else {
                    Sequence::Ground
                }
            }
            Sequence::Escape => match byte {
                b'[' => {
                    self.parameters.clear();
                    Sequence::Csi
                }
                b']' | b'P' | b'X' | b'^' | b'_' => Sequence::String,
                b'c' => {
                    self.reset();
                    Sequence::Ground
                }
                0x1b => Sequence::Escape,
                0x20..=0x2f => Sequence::EscapeIntermediate,
                _ => Sequence::Ground,
            },
            Sequence::EscapeIntermediate => match byte {
                0x20..=0x2f => Sequence::EscapeIntermediate,
                0x1b => Sequence::Escape,
                _ => Sequence::Ground,
            },
            Sequence::Csi => match byte {
                0x40..=0x7e => {
                    self.csi(byte);
                    Sequence::Ground
                }
                0x1b => Sequence::Escape,
                0x18 | 0x1a => Sequence::Ground,
                _ => {
                    if self.parameters.len() < 64 {
                        self.parameters.push(byte);
                    }
                    Sequence::Csi
                }
            },
            Sequence::String => match byte {
                0x07 | 0x18 | 0x1a => Sequence::Ground,
                0x1b => Sequence::StringEscape,
                _ => Sequence::String,
            },
            Sequence::StringEscape => match byte {
                b'\\' => Sequence::Ground,
                0x1b => Sequence::StringEscape,
                _ => Sequence::String,
            },
        };
    }

    fn csi(&mut self, action: u8) {
        let sequence = || [b"\x1b[", self.parameters.as_slice(), &[action]].concat();
        match action {
            b'm' if self.parameters.starts_with(b">4") => self.other_keys = sequence(),
            b'q' if self.parameters.ends_with(b" ") => self.cursor_style = sequence(),
            _ => {}
        }
        let Some(modes) = self.parameters.strip_prefix(b"?") else {
            return;
        };
        if !matches!(action, b'h' | b'l') {
            return;
        }
        let on = action == b'h';
        for mode in modes.split(|&byte| byte == b';') {
            let Some(mode) = std::str::from_utf8(mode)
                .ok()
                .and_then(|mode| mode.parse::<u16>().ok())
            else {
                continue;
            };
            match mode {
                47 | 1047 | 1049 => self.alternate = on.then_some(mode),
                25 => self.cursor_hidden = !on,
                2026 => self.synchronized = on,
                _ => {
                    if let Some(index) = MOUSE_MODES.iter().position(|&known| known == mode) {
                        self.mouse[index] = on;
                    }
                    if let Some(index) = SHELL_MODES.iter().position(|&known| known == mode) {
                        self.shell[index] = Some(on);
                    }
                }
            }
        }
    }

    fn reset(&mut self) {
        self.alternate = None;
        self.cursor_hidden = false;
        self.synchronized = false;
        self.mouse = Default::default();
        self.shell = Default::default();
        self.other_keys.clear();
        self.cursor_style.clear();
    }
}

#[derive(Default)]
pub(super) struct StartupOutput {
    pub(super) bytes: Vec<u8>,
    parser: Parser,
    first: FirstOutput,
    escape: usize,
}

impl StartupOutput {
    pub(super) fn ready(&self) -> bool {
        self.first.ready
    }

    pub(super) fn push(&mut self, bytes: &[u8], output: &mut Vec<u8>) {
        if self.ready() {
            self.bytes.extend_from_slice(bytes);
            return;
        }
        for (index, &byte) in bytes.iter().enumerate() {
            if byte == b'\x1b' {
                self.escape = self.bytes.len();
            }
            self.bytes.push(byte);
            self.parser.advance(&mut self.first, &[byte]);
            if std::mem::take(&mut self.first.forward) {
                output.extend(self.bytes.drain(self.escape..));
            }
            if self.first.ready
                || self.bytes.len() >= 64 * 1024
                || (self.bytes.len() == self.escape + 2 && matches!(byte, b'_' | b'^' | b'X'))
            {
                self.first.ready = true;
                self.bytes.extend_from_slice(&bytes[index + 1..]);
                return;
            }
        }
    }
}

#[derive(Default)]
struct FirstOutput {
    ready: bool,
    forward: bool,
}

impl Perform for FirstOutput {
    fn print(&mut self, character: char) {
        self.ready |= !character.is_whitespace();
    }

    fn execute(&mut self, byte: u8) {
        self.ready |= byte == b'\x07';
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], _: bool, action: char) {
        if matches!(action, 'h' | 'l') {
            const INPUT_MODES: &[u16] = &[
                1, 9, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2031, 2048,
            ];
            let private = intermediates == b"?";
            self.forward = private
                && params
                    .iter()
                    .all(|mode| matches!(mode, [value] if INPUT_MODES.contains(value)));
            let screen_mode = private
                && params
                    .iter()
                    .all(|mode| matches!(mode, [6 | 7 | 25 | 47 | 1047 | 1048 | 1049 | 2026]));
            self.ready |= !self.forward && !screen_mode;
            return;
        }
        // shortcut: queries hand off early; extend if a CLI needs replies before a slow first draw.
        self.ready |= !(intermediates.is_empty()
            && matches!(
                action,
                'm' | 'r'
                    | 'J'
                    | 'K'
                    | 'H'
                    | 'G'
                    | 'f'
                    | 'A'
                    | 'B'
                    | 'C'
                    | 'D'
                    | 'E'
                    | 'F'
                    | 'd'
                    | 'e'
                    | 'a'
                    | 's'
            ))
            && !(action == 'q' && intermediates == b" ");
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], _: bool, byte: u8) {
        self.forward = intermediates.is_empty() && matches!(byte, b'=' | b'>');
        let screen_command = intermediates.is_empty()
            && matches!(byte, b'7' | b'8' | b'D' | b'E' | b'M' | b'H' | b'\\');
        self.ready |=
            !self.forward && !screen_command && !matches!(intermediates, b"(" | b")" | b"*" | b"+");
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _: bool) {
        self.ready |= params.contains(&b"?".as_slice())
            || !matches!(params.first().copied(), Some(b"0" | b"1" | b"2"));
    }

    fn hook(&mut self, _: &Params, _: &[u8], _: bool, _: char) {
        self.ready = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_state_finds_boundaries_outside_sequences_and_characters() {
        let mut state = OutputState::default();
        for (bytes, boundary) in [
            (b"plain".as_slice(), true),
            (b"\x1b", false),
            (b"[31", false),
            (b"m", true),
            (b"\x1b]0;title", false),
            (b"\x1b\\", true),
            (b"\x1b]2;t\x07", true),
            ("é".as_bytes()[..1].as_ref(), false),
            (&"é".as_bytes()[1..], true),
            (b"\x1bP1$r", false),
            (b"\x18", true),
            (b"\x1b(", false),
            (b"B", true),
        ] {
            state.process(bytes);
            assert_eq!(state.boundary(), boundary, "after {bytes:?}");
        }
        state.process(b"\x1b[?2026h");
        assert!(state.synchronized());
        state.process(b"\x1b[?2026l");
        assert!(!state.synchronized());
    }

    #[test]
    fn output_state_restores_the_agents_mouse_modes_and_cursor() {
        let mut state = OutputState::default();
        state.process(b"\x1b[?1006h");
        assert!(!state.sgr_mouse(), "an encoding alone asks for no reports");
        state.process(b"\x1b[?1002;1006h\x1b[?25l\x1b[?1000h\x1b[?1000l");
        assert!(state.sgr_mouse());
        let mut output = Vec::new();
        state.restore_modes(&mut output);
        let text = String::from_utf8(output).unwrap();
        assert!(text.starts_with("\x1b[?9l"));
        assert!(
            text.ends_with("\x1b[?1002h\x1b[?1006h\x1b[?25l"),
            "{text:?}"
        );
        state.process(b"\x1bc");
        assert!(!state.sgr_mouse());
        let mut output = Vec::new();
        state.restore_modes(&mut output);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .ends_with("\x1b[?1016l\x1b[?25h")
        );
    }

    /// **A pause gives the shell a terminal without the agent's modes, and `fg` gives the agent all of them
    /// back**, on each of the two screens, whatever a full-screen program of the shell did meanwhile.
    #[test]
    fn a_pause_takes_the_agents_modes_off_the_terminal_and_puts_them_back() {
        use alacritty_terminal::event::VoidListener;
        use alacritty_terminal::term::{self, Term, test::TermSize};
        use alacritty_terminal::vte::ansi::Processor;

        let config = term::Config {
            kitty_keyboard: true,
            ..Default::default()
        };
        let mut host = Term::new(config, &TermSize::new(80, 24), VoidListener);
        let mut parser: Processor = Processor::new();
        let mut write = |bytes: &[u8]| {
            parser.advance(&mut host, bytes);
            (*host.mode(), host.cursor_style())
        };
        let plain = write(b"\x1b[0 q");
        let mut state = OutputState::default();
        // the modes that this terminal doesn't know come last
        for agent in [
            b"\x1b[>1u\x1b[?1;1000;1004;1006;2004h".as_slice(),
            b"\x1b[?1049h\x1b[>5u\x1b[>7u\x1b[<u\x1b[?7l\x1b[?25l\x1b[5 q\x1b[?2031;2048h\x1b[>4;2m",
        ] {
            state.process(agent);
            let agents = write(agent);
            assert_eq!(write(&state.leave()), plain);
            write(b"\x1b[?1049h\x1b[>31u");
            write(b"\x1b[<u\x1b[?1049l");
            assert_eq!(write(b""), plain);
            let mut enter = Vec::new();
            state.enter(&mut enter);
            assert_eq!(write(&enter), agents, "{:?}", String::from_utf8(enter));
        }
        let mut enter = Vec::new();
        state.enter(&mut enter);
        let enter = String::from_utf8(enter).unwrap();
        assert!(
            enter.contains("\x1b[?2031h\x1b[?2048h\x1b[>4;2m"),
            "{enter:?}"
        );
        let (mode, _) = write(b"\x1b[?1049l");
        assert!(mode.contains(term::TermMode::DISAMBIGUATE_ESC_CODES));
        // a full reset by the agent, or by a program that it ran
        state.process(b"\x1bc");
        write(b"\x1bc");
        let mut enter = Vec::new();
        state.enter(&mut enter);
        assert_eq!(write(&enter), plain, "{:?}", String::from_utf8(enter));
        // a link and a line-drawing charset that the agent left on
        write(b"\x1b]8;;https://example.test\x1b\\\x1b)0\x0e");
        write(&state.leave());
        write(b"q\x08");
        let cell = host.grid_mut().cursor_cell();
        assert_eq!((cell.c, cell.hyperlink()), ('q', None));
    }

    #[test]
    fn output_state_tracks_fragmented_alternate_modes_and_reset() {
        for mode in [47, 1047, 1049] {
            let mut state = OutputState::default();
            let enter = format!("\x1b[?{mode}h");
            for byte in enter.bytes() {
                state.process(&[byte]);
            }
            assert_eq!(state.alternate(), Some(mode));
            state.process(format!("\x1b[?{mode}l").as_bytes());
            assert_eq!(state.alternate(), None);
            state.process(enter.as_bytes());
            state.process(b"\x1bc");
            assert_eq!(state.alternate(), None);
        }
    }

    #[test]
    fn startup_waits_for_text_but_does_not_hold_native_queries_or_unbounded_output() {
        let mut startup = StartupOutput::default();
        let mut output = Vec::new();
        for byte in
            b"\x1b7\x1b[r\x1b8\x1b[?25l\x1b[?1h\x1b[?2004h\x1b=\x1b]2;Claude\x07\r\n\x1b[31m"
        {
            startup.push(&[*byte], &mut output);
            assert!(!startup.ready());
        }
        assert_eq!(output, b"\x1b[?1h\x1b[?2004h\x1b=");
        startup.push(b"Claude", &mut output);
        assert!(startup.ready());
        startup.push(b"\x1b[31m", &mut output);
        startup.push(b"=", &mut output);
        assert_eq!(output, b"\x1b[?1h\x1b[?2004h\x1b=");
        assert_eq!(
            startup.bytes,
            b"\x1b7\x1b[r\x1b8\x1b[?25l\x1b]2;Claude\x07\r\n\x1b[31mClaude\x1b[31m="
        );
        for (bytes, ready) in [
            (b"\x1b]2;Claude\x1b\\".as_slice(), false),
            (b"\x1b[6n", true),
            (b"\x1b[?u", true),
            (b"\x1b]11;?\x07", true),
            (b"\x1b_G", true),
            (b"\x1b[?9999h", true),
            (b"\x1b[>4;2m", true),
            (b"\x1bc", true),
            (b"\x1b#8", true),
            (&vec![b' '; 64 * 1024], true),
        ] {
            let mut startup = StartupOutput::default();
            startup.push(bytes, &mut Vec::new());
            assert_eq!(startup.ready(), ready);
        }
    }
}
