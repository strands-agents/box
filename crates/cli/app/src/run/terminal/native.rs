use alacritty_terminal::vte::{Params, Parser, Perform};

/// The modes an agent can turn on that `box` replaces while the activity view is open: of the mouse, and the
/// left and right margins.
const VIEW_MODES: [u16; 9] = [9, 1000, 1002, 1003, 1005, 1006, 1015, 1016, 69];

/// The modes that change what the shell would read while the run is paused, or how the agent's lines
/// wrap: cursor keys, line wrap, focus reports, bracketed paste, color scheme and resize reports.
const SHELL_MODES: [u16; 6] = [1, 7, 1004, 2004, 2031, 2048];

/// How much `box` keeps of a sequence, and the longest control sequence that the host gets.
const LONGEST: usize = 256;

/// Makes a terminal drop the control sequence it is in.
const CAN: char = '\x18';
const ESC: char = '\x1b';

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
    modes: [bool; VIEW_MODES.len()],
    /// Whether each mode is on, where the agent set it.
    shell: [Option<bool>; SHELL_MODES.len()],
    /// Whether the keys of the keypad send sequences of their own.
    keypad: bool,
    /// The agent's last xterm `modifyOtherKeys`, as it wrote it.
    other_keys: Vec<u8>,
    /// The agent's last cursor style, as it wrote it.
    cursor_style: Vec<u8>,
    /// Whether `box` ended the agent's unfinished sequence on the host, which must not get the rest.
    cut: bool,
}

#[derive(Default, PartialEq)]
enum Sequence {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    String,
    /// After a string, which `box` has ended on the host.
    StringEnd,
}

impl OutputState {
    /// Follow the agent's `bytes`, and return what the host gets: whole characters, and only sequences that
    /// every terminal reads as `box` does, because a question that `box` misses is one that it can't stop.
    pub(super) fn process(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut bytes = [std::mem::take(&mut self.character).as_slice(), bytes].concat();
        let mut host = Vec::with_capacity(bytes.len());
        if let Some(start) = unfinished_character(&bytes) {
            self.character = bytes.split_off(start);
        }
        for mut character in String::from_utf8_lossy(&bytes).chars() {
            let string = self.sequence == Sequence::String && !self.cut;
            let ended = self.sequence == Sequence::StringEnd;
            if !self.cut {
                match self.passed(character) {
                    None => continue,
                    // The rest of a string would show as text
                    Some(CAN) if string && character != CAN => self.cut(&mut host),
                    Some(passed) => character = passed,
                }
            }
            self.cut &= character != ESC;
            self.follow(character);
            match character {
                _ if self.cut => self.cut = self.sequence != Sequence::Ground,
                // Kitty reads a string up to here, past a CAN and any other escape
                CAN | '\x1a' if string => host.extend(b"\x18\x1b\\"),
                ESC if string => {
                    self.sequence = Sequence::StringEnd;
                    host.extend(b"\x1b\\");
                }
                '\\' if ended => {}
                _ => {
                    if ended {
                        host.push(b'\x1b');
                    }
                    host.extend(character.encode_utf8(&mut [0; 4]).bytes());
                }
            }
        }
        host
    }

    /// What the host gets for `character`: CAN for one that would complete a sequence that `box` stops.
    fn passed(&self, character: char) -> Option<char> {
        let command = self.parameters.first() == Some(&b']');
        let stop = match (&self.sequence, character) {
            (_, CAN | '\x1a' | ESC) => false,
            // Controls of 8 bits, which some terminals take for the start of a sequence
            (Sequence::Ground | Sequence::String, '\u{80}'..='\u{9f}') => return Some('\u{a0}'),
            (Sequence::Ground, _) => false,
            (Sequence::String, _) if self.parameters.starts_with(b"P") => {
                return self.device(character);
            }
            (Sequence::String, '\x07') => false,
            (Sequence::String, '\0'..='\x1f' | '\x7f') if command => return None,
            // Kitty's colors and xterm's font
            (Sequence::String, '?') if command => {
                self.number().is_none_or(|number| matches!(number, 21 | 50))
            }
            // An image that the terminal would open outside the box, and whose name WezTerm repeats
            (Sequence::String, ';') if self.parameters.starts_with(b"_G") => {
                let mut keys = self.parameters[2..].split(|byte| matches!(byte, b',' | b';'));
                self.parameters.len() == LONGEST && !self.parameters.contains(&b';')
                    || keys.any(|key| key.starts_with(b"t=") && key != b"t=d")
            }
            (Sequence::String, _) => false,
            // Some terminals drop a control inside a sequence, and others the sequence
            (_, '\0'..='\x1f' | '\x7f') => return None,
            (_, '\u{80}'..) => true,
            (Sequence::Escape | Sequence::StringEnd, _) => false,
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
            (Sequence::Csi, 't') => self.number().is_none_or(|number| matches!(number, 20 | 21)),
            // Controls of 8 bits
            (Sequence::Csi, 'p') => self.parameters.ends_with(b"\""),
            (Sequence::Csi, _) => self.parameters.len() == LONGEST,
        };
        Some(if stop { CAN } else { character })
    }

    /// The same inside a device control string: only images, and questions for a setting or a capability,
    /// whose answer some terminals make of the question.
    fn device(&self, character: char) -> Option<char> {
        let string = &self.parameters[1..];
        let kind = string.iter().position(|byte| *byte >= b'@');
        let fits = match kind.map(|end| string.split_at(end + 1)) {
            None if character.is_ascii_control() => return None,
            None => match character {
                ' '..='?' => true,
                'q' => plain(string) || matches!(string, b"$" | b"+"),
                _ => false,
            },
            Some((b"$q", setting)) => matches!(character, ' '..='~') && setting.len() < 2,
            Some((b"+q", _)) => character.is_ascii_hexdigit() || character == ';',
            Some(_) => true,
        };
        Some(if fits { character } else { CAN })
    }

    /// The number that a sequence starts with, or `None` for one that a terminal can take for another.
    fn number(&self) -> Option<u16> {
        let parameters = self.parameters.strip_prefix(b"]");
        let parameters = parameters.unwrap_or(&self.parameters);
        let digits = parameters.split(|byte| *byte == b';').next()?;
        // Digits up to the limit could go on
        if digits.is_empty() || digits.len() + 1 >= LONGEST {
            return digits.is_empty().then_some(0);
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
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
        self.modes[..4].iter().any(|on| *on) && self.modes[5]
    }

    pub(super) fn alternate(&self) -> Option<u16> {
        self.alternate
    }

    /// The bytes that put the agent's cursor visibility and modes back on the host.
    pub(super) fn restore_modes(&self, output: &mut Vec<u8>) {
        for mode in VIEW_MODES {
            output.extend_from_slice(format!("\x1b[?{mode}l").as_bytes());
        }
        for (mode, on) in VIEW_MODES.iter().zip(self.modes) {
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
        if self.keypad {
            output.extend_from_slice(b"\x1b=");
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
        self.sequence = match std::mem::take(&mut self.sequence) {
            Sequence::Ground if byte == 0x1b => Sequence::Escape,
            Sequence::Ground => Sequence::Ground,
            Sequence::Escape | Sequence::StringEnd => match byte {
                b'[' => {
                    self.parameters.clear();
                    Sequence::Csi
                }
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    self.parameters = vec![byte];
                    Sequence::String
                }
                b'c' => {
                    self.reset();
                    Sequence::Ground
                }
                b'=' | b'>' => {
                    self.keypad = byte == b'=';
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
                0x07 | 0x18 | 0x1a => Sequence::Ground,
                0x1b => Sequence::Escape,
                _ => {
                    self.parameter(byte);
                    Sequence::String
                }
            },
        };
    }

    fn parameter(&mut self, byte: u8) {
        // A terminal skips the others
        if (0x20..0x7f).contains(&byte) && self.parameters.len() < LONGEST {
            self.parameters.push(byte);
        }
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
                    if let Some(index) = VIEW_MODES.iter().position(|&known| known == mode) {
                        self.modes[index] = on;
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
        self.modes = Default::default();
        self.shell = Default::default();
        self.keypad = false;
        self.other_keys.clear();
        self.cursor_style.clear();
    }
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
            (b"\x1bP$q", false),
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

    /// **No question reaches the host that text of the agent is the answer to**, in no form that a terminal
    /// reads, and the bytes around it do.
    #[test]
    fn output_state_stops_a_question_for_the_agents_own_text() {
        let zeros = "0".repeat(300);
        for (agent, host) in [
            ("a\x1b[21tb", "a\x1b[21\x18b"),
            ("\x1b[20;1t", "\x1b[20;1\x18"),
            ("\x1b[>21t\x1b[2 1t", "\x1b[>21\x18\x1b[2 1\x18"),
            ("\x1b\0[\n0\x7f21t", "\x1b[021\x18"),
            ("\x1b[é21t", "\x1b[\x1821t"),
            ("\x1b[65557t", "\x1b[65557\x18"),
            ("\u{9b}21t", "\u{a0}21t"),
            ("\x1b]\r50;#?\x07", "\x1b]50;#\x18\x1b\\"),
            ("\x1b]65586;?\x07", "\x1b]65586;\x18\x1b\\"),
            ("\x1b]21;ls=?\x07", "\x1b]21;ls=\x18\x1b\\"),
            ("\x1bP1;1|17/YQ==", "\x1bP1;1\x18\x1b\\"),
            ("\x1bP\x07|17/YQ==", "\x1bP\x18\x1b\\"),
            // A setting that some terminals repeat, and the modes in which iTerm2 types for the agent
            ("\x1bP$q\r", "\x1bP$q\x18\x1b\\"),
            ("\x1bP$q;ls", "\x1bP$q;l\x18\x1b\\"),
            ("\x1bP+q6c;l", "\x1bP+q6c;\x18\x1b\\"),
            ("\x1bP1000p", "\x1bP1000\x18\x1b\\"),
            // Vim asks where the cursor is after this one, which must not show
            ("\x1bPzz\x1b\\", "\x1bP\x18\x1b\\\x1b\\"),
            // tmux reads what is inside in its own way
            (
                "\x1bPtmux;\x1b\x1b[2\x1b1t",
                "\x1bP\x18\x1b\\\x1b\x1b[2\x1b1t",
            ),
            // An image that is not in the string itself
            ("\x1b_Ga=q,t=s;bHM=", "\x1b_Ga=q,t=s\x18\x1b\\"),
            ("\x1b_Gt=f;bHM=", "\x1b_Gt=f\x18\x1b\\"),
            (
                &format!("\x1b_Gi={zeros},t=s;bHM="),
                &format!("\x1b_Gi={zeros},t=s\x18\x1b\\"),
            ),
            // Kitty reads the string on where others end it
            ("\x1b]21;ls\x1b[m=?", "\x1b]21;ls\x1b\\\x1b[m=?"),
            ("\x1b]21;ls\x18=?", "\x1b]21;ls\x18\x1b\\=?"),
            // The controls of 8 bits, which the terminal would read and write from then on
            ("\x1b%@\x1b G\x1b[62\"p", "\x1b%\x18\x1b \x18\x1b[62\"\x18"),
            (
                &format!("\x1b]{zeros}50;?\x07"),
                &format!("\x1b]{zeros}50;\x18\x1b\\"),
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
            "\x1bP$q q\x1b\\\x1bP$qm\x1b\\\x1bP+q4d73;524742\x1b\\\x1b_Gt=d,f=100;aQ==;t=s\x1b\\",
            "\x1bP0;1;0q\"1;1;6;6#0;2;0;0;0\n#0!6~-\x1b\\\x1b_Gi=1,a=q;\x1b\\",
        ] {
            assert_eq!(
                OutputState::default().process(agent.as_bytes()),
                agent.as_bytes()
            );
        }
    }

    /// **A terminal finds no question for the agent's own text in what the host gets**, for any bytes of the
    /// agent: not Alacritty's parser, and not Kitty, which reads a string up to BEL or ST only.
    #[test]
    fn output_state_leaves_no_question_for_the_agents_own_text() {
        #[derive(Default)]
        struct Alacritty {
            asked: bool,
            stopped: bool,
        }
        impl Perform for Alacritty {
            fn csi_dispatch(&mut self, params: &Params, marks: &[u8], ignore: bool, action: char) {
                let first = params.iter().next().map_or(0, |number| number[0]);
                let plain = !ignore && marks.is_empty();
                self.stopped |= plain && action == 't' && matches!(first, 20 | 21);
            }
            fn osc_dispatch(&mut self, params: &[&[u8]], _: bool) {
                let question = params.iter().skip(1).any(|text| text.starts_with(b"?"));
                self.asked |= question && params[0] == b"11";
                self.stopped |= question && params[0] == b"50";
            }
        }
        fn kitty(host: &str) -> bool {
            let mut rest = host;
            while let Some(start) = rest.find(ESC) {
                rest = &rest[start + 1..];
                if !rest.starts_with([']', 'P', '_']) {
                    continue;
                }
                let ends = [rest.find('\x07'), rest.find("\x1b\\")];
                let Some(end) = ends.into_iter().flatten().min() else {
                    break;
                };
                let text: String = rest[..end]
                    .chars()
                    .filter(|c| matches!(c, ' '..='~'))
                    .collect();
                if text.strip_prefix("P$q").is_some_and(|text| text.len() > 2)
                    || text.starts_with("]21;") && text.split(';').any(|key| key.ends_with("=?"))
                {
                    return true;
                }
                rest = &rest[end..];
            }
            false
        }
        let pieces = [
            "\x1b]21;a",
            "\x1b]50;",
            "\x1b]11;",
            "\x1bP$q",
            "\x1b[21",
            "\x1b[",
            "\x1b",
            "\x1b\\",
            "\x07",
            "=?",
            "?",
            "t",
            "c",
            "1",
            ";",
            "\0",
            "\n",
            "\x7f",
            "\x18",
            " ",
            "%",
            "\u{9b}",
            "é",
            ">",
            "_",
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
            let host = OutputState::default().process(agent.as_bytes());
            let mut alacritty = Alacritty::default();
            let mut parser: Parser = Parser::default();
            parser.advance(&mut alacritty, &host);
            assert!(!alacritty.stopped, "{agent:?}");
            assert!(!kitty(std::str::from_utf8(&host).unwrap()), "{agent:?}");
            asked += u32::from(alacritty.asked);
        }
        assert!(asked > 100, "other questions pass: {asked}");
    }

    #[test]
    fn output_state_restores_the_agents_mouse_modes_and_cursor() {
        let mut state = OutputState::default();
        state.process(b"\x1b[?1006h");
        assert!(!state.sgr_mouse(), "an encoding alone asks for no reports");
        state.process(b"\x1b[?1002;1006;69h\x1b[?25l\x1b[?1000h\x1b[?1000l");
        assert!(state.sgr_mouse());
        let mut output = Vec::new();
        state.restore_modes(&mut output);
        let text = String::from_utf8(output).unwrap();
        assert!(text.starts_with("\x1b[?9l"));
        assert!(
            text.ends_with("\x1b[?1002h\x1b[?1006h\x1b[?69h\x1b[?25l"),
            "{text:?}"
        );
        state.process(b"\x1bc");
        assert!(!state.sgr_mouse());
        let mut output = Vec::new();
        state.restore_modes(&mut output);
        assert!(
            String::from_utf8(output)
                .unwrap()
                .ends_with("\x1b[?69l\x1b[?25h")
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
            b"\x1b=\x1b[?1049h\x1b[>5u\x1b[>7u\x1b[<u\x1b[?7l\x1b[?25l\x1b[5 q\x1b[?2031;2048h\x1b[>4;2m",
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
