use std::time::{Duration, Instant};

use alacritty_terminal::vte::{Params, Parser, Perform};

use super::answers;

/// The mouse modes an agent can turn on, which the activity view replaces while it is open.
const MOUSE_MODES: [u16; 8] = [9, 1000, 1002, 1003, 1005, 1006, 1015, 1016];

/// The modes that change what the shell would read while the run is paused, or how the agent's lines
/// wrap: cursor keys, line wrap, focus reports, bracketed paste, color scheme and resize reports.
const SHELL_MODES: [u16; 6] = [1, 7, 1004, 2004, 2031, 2048];

/// How much `box` keeps of a sequence, and the longest control sequence that the host gets.
const LONGEST: usize = 256;

/// Makes a terminal drop the sequence it is in.
const CAN: char = '\x18';

/// The agent's output state that `box` needs before it writes its own bytes between the agent's.
#[derive(Default)]
pub(super) struct OutputState {
    sequence: Sequence,
    parameters: Vec<u8>,
    /// The start of a character, which the host gets with its rest.
    character: Vec<u8>,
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
    /// Whether `box` ended the agent's unfinished sequence on the host, which must not get the rest.
    cut: bool,
    /// Whether the agent wrote what a terminal may answer and the host doesn't have it yet.
    asked: bool,
    /// When the host got the last question, or when `box` last could not read the answer.
    owed: Option<Instant>,
    /// Whether the host has answered in this run.
    pub(super) answered: bool,
}

#[derive(Default, PartialEq)]
enum Sequence {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    String,
}

impl OutputState {
    /// Follow the agent's `bytes`, and return what the host gets: whole characters, and only sequences that
    /// every terminal reads as `box` does, because a question that `box` misses is one that it can't stop.
    pub(super) fn process(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut bytes = [std::mem::take(&mut self.character).as_slice(), bytes].concat();
        let mut host = String::with_capacity(bytes.len());
        if let Some(start) = unfinished_character(&bytes) {
            self.character = bytes.split_off(start);
        }
        for character in String::from_utf8_lossy(&bytes).chars() {
            let Some(character) = self.passed(character) else {
                continue;
            };
            self.cut &= character != '\x1b';
            self.follow(character);
            if self.cut {
                self.cut = self.sequence != Sequence::Ground;
            } else {
                host.push(character);
            }
        }
        host.into_bytes()
    }

    /// What the host gets for `character`: CAN for one that would complete a sequence that `box` stops.
    fn passed(&self, character: char) -> Option<char> {
        let command = self.parameters.first() == Some(&b']');
        let stop = match (&self.sequence, character) {
            (_, CAN | '\x1a' | '\x1b') => false,
            // Controls of 8 bits, which some terminals take for the start of a sequence
            (Sequence::Ground | Sequence::String, '\u{80}'..='\u{9f}') => return Some('\u{a0}'),
            (Sequence::Ground, _) | (Sequence::String, '\x07') => false,
            (Sequence::String, '\0'..='\x1f' | '\x7f') if command => return None,
            // xterm's font
            (Sequence::String, '?') if command => self.number().is_none_or(|number| number == 50),
            // Text for the user's function keys
            (Sequence::String, '|') => {
                matches!(self.parameters.as_slice(), [b'P', keys @ ..] if plain(keys))
            }
            (Sequence::String, _) => false,
            // Some terminals drop a control inside a sequence, and others the sequence
            (_, '\0'..='\x1f' | '\x7f') => return None,
            (_, '\u{80}'..) => true,
            (Sequence::Escape, _) => false,
            // Only character sets, line sizes, UTF-8 and controls of 7 bits
            (Sequence::EscapeIntermediate, _) => !matches!(
                (self.parameters.as_slice(), character),
                (
                    [b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' | b'#', ..],
                    _
                ) | ([b'%'], 'G')
                    | ([b' '], 'F')
            ),
            // The title of the window or its icon
            (Sequence::Csi, 't') => self
                .window_operations()
                .is_none_or(|operations| operations.iter().any(|number| matches!(number, 20 | 21))),
            // Controls of 8 bits
            (Sequence::Csi, 'p') => self.parameters.ends_with(b"\""),
            (Sequence::Csi, _) => self.parameters.len() == LONGEST,
        };
        Some(if stop { CAN } else { character })
    }

    /// The number that a sequence starts with, or `None` for one that a terminal can take for another.
    fn number(&self) -> Option<u16> {
        let parameters = self.parameters.strip_prefix(b"]");
        let parameters = parameters.unwrap_or(&self.parameters);
        number(parameters.split(|byte| *byte == b';').next()?)
    }

    /// The operations of a `t` sequence without their arguments, because tmux does each of them.
    fn window_operations(&self) -> Option<Vec<u16>> {
        let numbers = self.parameters.split(|byte| *byte == b';').map(number);
        let mut numbers = numbers.collect::<Option<Vec<_>>>()?.into_iter();
        let mut operations = Vec::new();
        while let Some(operation) = numbers.next() {
            operations.push(operation);
            let arguments = match operation {
                3 | 4 | 8 => 2,
                9 | 10 | 22 | 23 => 1,
                _ => 0,
            };
            numbers.by_ref().take(arguments).for_each(drop);
        }
        Some(operations)
    }

    /// Whether `box` can write here without splitting an escape sequence.
    pub(super) fn boundary(&self) -> bool {
        self.cut || self.sequence == Sequence::Ground
    }

    /// End a sequence that the agent has not finished, so the host reads what follows as new.
    pub(super) fn cut(&mut self, output: &mut Vec<u8>) {
        output.extend_from_slice(b"\x18\x1b\\");
        self.cut = self.sequence != Sequence::Ground;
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
    pub(super) fn leave(&mut self) -> Vec<u8> {
        let mut output = Vec::new();
        self.cut(&mut output);
        output.extend_from_slice(b"\x1b[?2026l\x1b[>0u");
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

    fn follow(&mut self, character: char) {
        // Only ASCII is part of a sequence
        let byte = u8::try_from(character).unwrap_or(0xff);
        // ENQ
        if byte == 0x05 {
            self.ask();
        }
        self.sequence = match std::mem::take(&mut self.sequence) {
            Sequence::Ground if byte == 0x1b => Sequence::Escape,
            Sequence::Ground => Sequence::Ground,
            Sequence::Escape => match byte {
                b'[' => {
                    self.parameters.clear();
                    Sequence::Csi
                }
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    self.parameters = vec![byte];
                    Sequence::String
                }
                b'Z' => {
                    self.ask();
                    Sequence::Ground
                }
                b'c' => {
                    self.reset();
                    Sequence::Ground
                }
                0x1b => Sequence::Escape,
                0x20..=0x2f => {
                    self.parameters = vec![byte];
                    Sequence::EscapeIntermediate
                }
                _ => Sequence::Ground,
            },
            Sequence::EscapeIntermediate => match byte {
                0x20..=0x2f => {
                    self.parameter(byte);
                    Sequence::EscapeIntermediate
                }
                0x1b => Sequence::Escape,
                _ => Sequence::Ground,
            },
            Sequence::Csi => match byte {
                0x40..=0x7e => {
                    if !self.cut {
                        self.csi(byte);
                    }
                    if !self.only_draws(byte) {
                        self.ask();
                    }
                    Sequence::Ground
                }
                0x1b => Sequence::Escape,
                0x18 | 0x1a => Sequence::Ground,
                _ => {
                    self.parameter(byte);
                    Sequence::Csi
                }
            },
            Sequence::String => match byte {
                0x07 if self.parameters.first() != Some(&b']') => Sequence::String,
                0x07 | 0x18 | 0x1a | 0x1b => {
                    if !self.only_sets() {
                        self.ask();
                    }
                    if byte == 0x1b {
                        Sequence::Escape
                    } else {
                        Sequence::Ground
                    }
                }
                _ => {
                    self.parameter(byte);
                    Sequence::String
                }
            },
        };
    }

    fn parameter(&mut self, byte: u8) {
        if !(0x20..0x7f).contains(&byte) {
            // A terminal skips these
        } else if self.parameters.len() < LONGEST {
            self.parameters.push(byte);
        } else if byte == b'?' {
            // The mark of a question, however long the sequence is
            self.parameters[LONGEST - 1] = byte;
        }
    }

    fn ask(&mut self) {
        self.asked |= !self.cut;
    }

    /// Follow how long the host has had for an answer, given whether all output is `written` to it and
    /// `box` is `reading` it.
    pub(super) fn wait_for_answer(&mut self, written: bool, reading: bool) {
        if written && std::mem::take(&mut self.asked) || !reading && self.owes(answers::WAIT) {
            self.owed = Some(Instant::now());
        }
    }

    /// Whether the host got the agent's last question less than `wait` ago.
    pub(super) fn owes(&self, wait: Duration) -> bool {
        self.owed.is_some_and(|at| at.elapsed() < wait)
    }

    /// Whether the host can still answer the agent soon, which the caller then reads.
    pub(super) fn take_owed(&mut self) -> bool {
        let owes = self.owes(answers::WAIT);
        self.owed = None;
        std::mem::take(&mut self.asked) || owes
    }

    /// Whether no terminal answers the control sequence that ends with `action`.
    fn only_draws(&self, action: u8) -> bool {
        match self.parameters.as_slice() {
            // A terminal reports the state of a few modes when they turn on
            [b'?', modes @ ..] => match action {
                b'l' => true,
                b'h' => !modes
                    .split(|byte| *byte == b';')
                    .any(|mode| matches!(mode, b"1004" | b"2031" | b"2048")),
                _ => false,
            },
            // The keyboard protocols
            [b'<' | b'=' | b'>', ..] => matches!(action, b'm' | b'u'),
            // The cursor's style
            [.., b' '] => action == b'q',
            parameters => {
                plain(parameters)
                    && match action {
                        // The reports among the window operations, which also save and restore the title
                        b't' => self
                            .window_operations()
                            .is_some_and(|all| !all.iter().any(|number| (11..20).contains(number))),
                        _ => !matches!(action, b'c' | b'n' | b'x'),
                    }
            }
        }
    }

    /// Whether no terminal answers the string that ends here: an operating system command without a
    /// question mark, or a title, a link or a notification, whose text can have one.
    fn only_sets(&self) -> bool {
        let Some(command) = self.parameters.strip_prefix(b"]") else {
            return false;
        };
        matches!(command, [b'0' | b'1' | b'2' | b'8' | b'9', b';', ..])
            || !command.contains(&b'?')
                // iTerm2's reports, xterm's allowed commands, and kitty's clipboard
                && ![b"1337;Re".as_slice(), b"1337;Cap", b"60", b"61", b"5522"]
                    .iter()
                    .any(|question| command.starts_with(question))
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

/// The number that `digits` hold, or `None` for one that a terminal can take for another.
fn number(digits: &[u8]) -> Option<u16> {
    // Digits up to the limit could go on
    if digits.is_empty() || digits.len() + 1 >= LONGEST {
        return digits.is_empty().then_some(0);
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Whether `parameters` are only numbers.
fn plain(parameters: &[u8]) -> bool {
    parameters.iter().all(|byte| (b'0'..=b';').contains(byte))
}

/// Where the character starts that `bytes` end inside of.
fn unfinished_character(bytes: &[u8]) -> Option<usize> {
    let tail = bytes.len().saturating_sub(3);
    (tail..bytes.len()).find(|&start| {
        std::str::from_utf8(&bytes[start..])
            .is_err_and(|error| error.valid_up_to() == 0 && error.error_len().is_none())
    })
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
    fn output_state_finds_boundaries_outside_sequences() {
        let mut state = OutputState::default();
        for (bytes, boundary) in [
            (b"plain".as_slice(), true),
            (b"\x1b", false),
            (b"[31", false),
            (b"m", true),
            (b"\x1b]0;title", false),
            (b"\x1b\\", true),
            (b"\x1b]0;title", false),
            (b"\x1b[m", true),
            (b"\x1b]2;t\x07", true),
            // The host gets a character only as a whole
            (&"é".as_bytes()[..1], true),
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
    fn output_state_drops_the_rest_of_what_it_cut_and_nothing_else() {
        for (start, rest, kept) in [
            (
                b"\x1b]0;ti".as_slice(),
                b"tle\x07text".as_slice(),
                b"text".as_slice(),
            ),
            (b"\x1b]0;ti", b"tle\x1b[31m", b"\x1b[31m"),
            (b"\x1b[3", b"1mtext", b"text"),
            (b"\xe2", b"\x9c\xb3text", "✳text".as_bytes()),
            (b"\xe2\x9c", b"text", "\u{fffd}text".as_bytes()),
            (b"text", b"\x9c", "\u{fffd}".as_bytes()),
        ] {
            let mut state = OutputState::default();
            state.process(start);
            state.cut(&mut Vec::new());
            assert_eq!(state.process(rest), kept, "{start:?}");
        }
    }

    #[test]
    fn output_state_knows_what_a_terminal_may_answer() {
        let draws = "text é\r\n\x1b[31m\x1b[5;7H\x1b[2J\x1b[?25l\x1b[?2026h\x1b[?1049;2004h\x1b[?1004l\x1b[>1u\
                     \x1b[22;0;0t\x1b[23;0;0t\x1b[8;14;80t\x1b]7;file:///p\x07\x1b]133;A\x07\x1b]52;c;YQ==\x07\
                     \x1b]104\x07\x1b]112\x07\x1b]777;notify;a;b\x07\x1b]1337;SetMark\x07\
                     \x1b[<u\x1b[>4;2m\x1b[0 q\x1b7\x1b(B\x1b]0;a title?\x07\x1b]8;;https://a.test/?\x1b\\";
        let mut state = OutputState::default();
        state.process(draws.as_bytes());
        assert!(!state.asked);
        for question in [
            "\x05",
            "\x1bZ",
            "\x1b[c",
            "\x1b[>c",
            "\x1b[6n",
            "\x1b[014;2t",
            "\x1b[24;14t",
            "\x1b[x",
            "\x1b[?u",
            "\x1b[>q",
            "\x1b[?4m",
            "\x1b[?2026$p",
            "\x1b[?25;2048h",
            "\x1b]11;?\x07",
            "\x1b]1337;ReportCellSize\x07",
            "\x1b]1337;Capabilities\x07",
            &format!("\x1b]4;1;{};?\x07", "x".repeat(70)),
            "\x1bP$qm\x1b\\",
            "\x1b_Gi=1,a=q;\x1b\\",
        ] {
            let mut state = OutputState::default();
            state.process(question.as_bytes());
            assert!(state.asked, "{question:?}");
        }
    }

    /// **No question reaches the host that text of the agent is the answer to**, in no form that a terminal
    /// reads, and the bytes around it do.
    #[test]
    fn output_state_stops_a_question_for_the_agents_own_text() {
        let zeros = "0".repeat(300);
        for (agent, host) in [
            ("a\x1b[21tb", "a\x1b[21\x18b"),
            ("\x1b[20;1t", "\x1b[20;1\x18"),
            ("\x1b[>21t\x1b[2 1t", "\x1b[>21\x18\x1b[2 1\x18"),
            ("\x1b[8;24;80;21t", "\x1b[8;24;80;21\x18"),
            ("\x1b\0[\n0\x7f21t", "\x1b[021\x18"),
            ("\x1b[é21t", "\x1b[\x1821t"),
            ("\x1b[65557t", "\x1b[65557\x18"),
            ("\u{9b}21t", "\u{a0}21t"),
            ("\x1b]\r50;#?\x1b\\", "\x1b]50;#\x18\x1b\\"),
            ("\x1b]65586;?\x07", "\x1b]65586;\x18\x07"),
            ("\x1bP1;1|17/YQ==\x1b\\", "\x1bP1;1\x1817/YQ==\x1b\\"),
            ("\x1bP\x07|17/YQ==\x1b\\", "\x1bP\x07\x1817/YQ==\x1b\\"),
            // The controls of 8 bits, which the terminal would read and write from then on
            ("\x1b%@\x1b G\x1b[62\"p", "\x1b%\x18\x1b \x18\x1b[62\"\x18"),
            (
                &format!("\x1b]{zeros}50;?\x07"),
                &format!("\x1b]{zeros}50;\x18\x07"),
            ),
            (
                &format!("\x1b[{zeros}21t"),
                &format!("\x1b[{}\x18{}21t", &zeros[..LONGEST], &zeros[LONGEST + 1..]),
            ),
        ] {
            let mut state = OutputState::default();
            let mut written = Vec::new();
            for byte in agent.bytes() {
                written.extend(state.process(&[byte]));
            }
            assert_eq!(String::from_utf8(written).unwrap(), host, "{agent:?}");
            assert!(state.boundary());
        }
        assert_eq!(
            OutputState::default().process(b"\x9b21t\xc0\x9b[21t"),
            "\u{fffd}21t\u{fffd}\u{fffd}[21t".as_bytes()
        );
        for agent in [
            "\x1b[22;0;0t\x1b[18t\x1b[8;21;80t\x1b[2;1H\x1b(0\x1b%G\x1b[!p\x1b[0 q",
            "\x1b]2;50;a title?\x07\x1b]50;font\x07\x1b]150;?\x07é",
            "\x1bPtmux;\x07\n|\x1b\\",
        ] {
            assert_eq!(
                OutputState::default().process(agent.as_bytes()),
                agent.as_bytes()
            );
        }
    }

    /// **A terminal finds no question in what the host gets that `box` does not know of**, for any bytes of
    /// the agent. The terminal is Alacritty's parser.
    #[test]
    fn output_state_knows_every_question_that_a_terminal_reads() {
        #[derive(Default)]
        struct Host {
            asked: bool,
            stopped: bool,
        }
        impl Perform for Host {
            fn csi_dispatch(&mut self, params: &Params, marks: &[u8], ignore: bool, action: char) {
                let first = params.iter().next().map_or(0, |number| number[0]);
                if ignore || !marks.is_empty() {
                    return;
                }
                self.asked |= matches!(action, 'c' | 'n');
                self.stopped |= action == 't' && matches!(first, 20 | 21);
            }
            fn osc_dispatch(&mut self, params: &[&[u8]], _: bool) {
                let question = params.iter().skip(1).any(|text| text.starts_with(b"?"));
                self.asked |= question && params[0] == b"11";
                self.stopped |= question && params[0] == b"50";
            }
        }
        let pieces = [
            "\x1b", "\x1b", "[", "[", "]", "]", "2", "21", "50", "11", "0", ";", "?", "?", "t",
            "t", "n", "n", "c", "P", "_", "\\", "\x07", "\0", "\n", "\x7f", "\x18", " ", "%",
            "\u{9b}", "é", ">", ":",
        ];
        let mut random = 1_u64;
        let mut asked = 0;
        for _ in 0..200_000 {
            let mut agent = String::new();
            for _ in 0..8 {
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                agent += pieces[(random >> 33) as usize % pieces.len()];
            }
            let mut state = OutputState::default();
            let mut host = Host::default();
            let mut parser: Parser = Parser::default();
            parser.advance(&mut host, &state.process(agent.as_bytes()));
            assert!(!host.stopped, "{agent:?}");
            assert!(!host.asked || state.asked, "{agent:?}");
            asked += u32::from(host.asked);
        }
        assert!(asked > 100, "{asked}");
    }

    /// **A question gets old while the agent writes on**, also where the host is slower than the agent.
    #[test]
    fn output_state_forgets_a_question_at_the_start_of_a_long_burst() {
        for (reading, owed) in [(true, false), (false, true)] {
            let mut state = OutputState::default();
            state.process(b"\x1b[c");
            state.wait_for_answer(true, true);
            for _ in 0..2 {
                state.owed = state.owed.map(|at| at - answers::WAIT / 2);
                state.wait_for_answer(false, reading);
            }
            assert_eq!(state.take_owed(), owed);
        }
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
