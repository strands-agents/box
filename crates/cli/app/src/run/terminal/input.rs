use std::time::{Duration, Instant};

use ratatui::layout::Rect;

use super::super::banner::Heading;
use super::answers;
use super::mouse::Click;
use crate::key_bindings::{Key, KeyBindings};

/// How long the bytes of one key may be apart.
const ESCAPE_WAIT: Duration = Duration::from_millis(50);

pub(super) struct Input {
    /// Whether the activity view is open, so keys and the mouse belong to `box`.
    pub(super) open: bool,
    /// Whether the run has an activity view that has not failed, so Ctrl+] belongs to `box`.
    pub(super) available: bool,
    /// A request to open or close the activity view.
    pub(super) toggle_view: bool,
    /// A request to pause the run and give the terminal to the shell.
    pub(super) suspend: bool,
    pub(super) navigation: usize,
    pub(super) toggle_policy: bool,
    pub(super) reload_policy: bool,
    pub(super) reload_available: bool,
    pending: Vec<u8>,
    paste: bool,
    /// Whether the paste in progress reaches the agent, which it does when the view was closed.
    paste_forwarded: bool,
    /// Whether the terminal is inside a string, the form of some answers, such as its colors.
    answer: bool,
    /// Whether the agent asked for that string, so it gets it also while the view is open.
    asked: bool,
    /// Whether the terminal can still answer a question of the agent.
    pub(super) expects_answer: bool,
    /// Whether the terminal has sent an answer, in a form that no key has.
    pub(super) answered: bool,
    escape_at: Option<Instant>,
    pub(super) controls: Option<(u16, Heading)>,
    pub(super) files: Vec<(Rect, String)>,
    pub(super) pointer: Option<(usize, u16)>,
    mouse_captured: bool,
    /// Whether the agent asked for SGR mouse reports, so a closed view forwards them.
    pub(super) agent_mouse: bool,
    /// The key that opens and closes the view, as `[key-bindings]` sets it.
    pub(super) view_key: Key,
    pub(super) actions: Vec<Action>,
}

pub(super) enum Action {
    CopyPath(String),
    Scroll(Scroll),
}

/// A move through the activity table, toward older rows when positive.
#[derive(Debug, PartialEq)]
pub(super) enum Scroll {
    Rows(isize),
    Pages(isize),
    Newest,
    Oldest,
}

impl Input {
    pub(super) fn new() -> Self {
        Self {
            open: false,
            available: true,
            toggle_view: false,
            suspend: false,
            navigation: 0,
            toggle_policy: false,
            reload_policy: false,
            reload_available: false,
            pending: Vec::new(),
            paste: false,
            paste_forwarded: false,
            answer: false,
            asked: false,
            expects_answer: false,
            answered: false,
            escape_at: None,
            controls: None,
            files: Vec::new(),
            pointer: None,
            mouse_captured: false,
            agent_mouse: false,
            view_key: KeyBindings::default().activity_view,
            actions: Vec::new(),
        }
    }

    pub(super) fn route(&mut self, bytes: &[u8], agent: &mut Vec<u8>) {
        for &byte in bytes {
            // The keys after Ctrl+Z are for the shell, which can't get what `box` has read
            if self.suspend {
                return;
            }
            if self.paste {
                self.pasted(byte, agent);
                continue;
            }
            // Alt with a key sends the same two bytes, and so do Escape and that key, typed fast.
            if matches!(self.pending[..], [0x1b, b']' | b'P' | b'X' | b'^' | b'_']) {
                self.answer = byte >= 0x20;
                self.asked = self.expects_answer;
                if !self.answer {
                    let key = std::mem::take(&mut self.pending);
                    self.key(&key, agent);
                }
            }
            if self.answer {
                let end = matches!((&self.pending[..], byte), (b"", 0x07) | (b"\x1b", b'\\'));
                self.answered |= end;
                if end || (byte != 0x1b && self.pending != b"\x1b") {
                    self.pending.push(byte);
                    if self.asked || !self.open {
                        agent.extend(&self.pending);
                    }
                    self.pending.clear();
                    self.answer = !end;
                    self.escape_at = Some(Instant::now());
                    continue;
                }
                // Any byte but a backslash after an ESC is a key, and the ESC is one if it came long before.
                self.answer = self.pending.is_empty();
                self.flush_escape(agent);
            }
            if self.pending.is_empty() && byte != 0x1b {
                self.key(&[byte], agent);
                continue;
            }
            if self.pending.is_empty() {
                self.escape_at = Some(Instant::now());
            }
            self.pending.push(byte);
            let complete = match self.pending.as_slice() {
                [0x1b] | [0x1b, b'O' | b']' | b'P' | b'X' | b'^' | b'_'] => false,
                [0x1b, b'[', rest @ ..] => !rest.is_empty() && (0x40..=0x7e).contains(&byte),
                _ => true,
            };
            if complete || self.pending.len() == 256 {
                let sequence = std::mem::take(&mut self.pending);
                self.key(&sequence, agent);
                self.escape_at = None;
            }
        }
    }

    /// Whether the next byte starts a key, a paste or an answer of its own.
    pub(super) fn between_units(&self) -> bool {
        !self.paste && !self.answer
    }

    /// Take a string or a sequence that stopped without an end for keys from here on.
    pub(super) fn flush_escape(&mut self, agent: &mut Vec<u8>) {
        let quiet = |limit| self.escape_at.is_some_and(|at| at.elapsed() >= limit);
        // The user can type the start of a string, but a slow terminal can stop inside one it was asked for
        let limit = if self.asked {
            answers::WAIT
        } else {
            ESCAPE_WAIT
        };
        self.answer &= !quiet(limit);
        if !self.paste && !self.answer && !self.pending.is_empty() && quiet(ESCAPE_WAIT) {
            let pending = std::mem::take(&mut self.pending);
            self.escape_at = None;
            self.key(&pending, agent);
        }
    }

    fn key(&mut self, bytes: &[u8], agent: &mut Vec<u8>) {
        self.answered |= matches!(bytes, [0x1b, b'[', b'?' | b'>', ..]);
        if let Some(click) = Click::parse(bytes) {
            if self.open {
                self.click(click);
            } else if self.mouse_captured {
                // The rest of the click that closed the view.
                self.mouse_captured = !click.release;
            } else if self.agent_mouse {
                agent.extend(bytes);
            }
            return;
        }
        if matches!(bytes, b"\x1b[I" | b"\x1b[O") {
            agent.extend(bytes);
            return;
        }
        if bytes == b"\x1b[200~" {
            self.paste = true;
            self.paste_forwarded = !self.open;
            if self.paste_forwarded {
                agent.extend(bytes);
            }
            return;
        }
        let report = keyboard_report(bytes);
        let pressed = report.is_none_or(|(_, _, event)| event == 1);
        let shortcut = |legacy: &[&[u8]], key: u32, mask: u32| {
            legacy.contains(&bytes)
                || report.is_some_and(|(code, modifiers, _)| code == key && modifiers == mask)
        };
        // The view key, Ctrl+] unless `[key-bindings]` sets another, opens or closes the view.
        if self.available
            && self
                .view_key
                .matches(bytes, report.map(|(code, modifiers, _)| (code, modifiers)))
        {
            if pressed {
                self.toggle();
            }
            return;
        }
        if shortcut(&[b"\x1a"], 122, 5) {
            self.suspend |= pressed;
            return;
        }
        if !self.open {
            agent.extend(bytes);
            return;
        }
        if !pressed {
            return;
        }
        if shortcut(&[b"\x1c"], 92, 5) {
            self.toggle_policy = !self.toggle_policy;
        } else if shortcut(&[b"\x1b\x12"], 114, 7) {
            self.reload_policy |= self.reload_available;
        } else if shortcut(&[b"\x1b", b"q"], 27, 1) || shortcut(&[], 113, 1) {
            self.toggle();
        } else if shortcut(&[b"\t"], 9, 1) {
            self.navigation += 1;
        } else if let Some(scroll) = scroll_key(bytes) {
            self.actions.push(Action::Scroll(scroll));
        }
    }

    /// Opens or closes the view for the keys that follow, before the relay draws or removes it.
    fn toggle(&mut self) {
        self.toggle_view = !self.toggle_view;
        self.open = !self.open;
    }

    fn click(&mut self, click: Click) {
        if click.column == 0 || click.row == 0 {
            return;
        }
        let column = click.column as usize - 1;
        self.pointer = u16::try_from(click.row).ok().map(|row| (column, row));
        if let Some(lines) = click.scroll() {
            self.actions
                .push(Action::Scroll(Scroll::Rows(-(lines as isize))));
            return;
        }
        if self.mouse_captured {
            self.mouse_captured = !click.release;
            return;
        }
        self.mouse_captured = click.left_press();
        if !self.mouse_captured {
            return;
        }
        if let Some((row, heading)) = &self.controls
            && click.row == u32::from(*row)
        {
            if heading.activity.contains(&column) {
                self.navigation += 1;
            } else if heading.close.contains(&column) {
                self.toggle();
            } else if heading.policy.contains(&column) {
                self.toggle_policy = !self.toggle_policy;
            } else if self.reload_available && heading.reload.contains(&column) {
                self.reload_policy = true;
            }
        }
        if let Some((_, path)) = self.files.iter().find(|(area, _)| {
            click.row == u32::from(area.y)
                && (u32::from(area.x)..u32::from(area.right())).contains(&(column as u32))
        }) {
            self.actions.push(Action::CopyPath(path.clone()));
        }
    }

    fn pasted(&mut self, byte: u8, agent: &mut Vec<u8>) {
        const END: &[u8] = b"\x1b[201~";
        self.pending.push(byte);
        while !END.starts_with(&self.pending) {
            let byte = self.pending.remove(0);
            if self.paste_forwarded {
                agent.push(byte);
            }
        }
        if self.pending == END {
            if self.paste_forwarded {
                agent.extend(END);
            }
            self.pending.clear();
            self.paste = false;
        }
    }
}

fn scroll_key(bytes: &[u8]) -> Option<Scroll> {
    Some(match bytes {
        b"\x1b[A" | b"\x1bOA" => Scroll::Rows(-1),
        b"\x1b[B" | b"\x1bOB" => Scroll::Rows(1),
        b"\x1b[5~" => Scroll::Pages(-1),
        b"\x1b[6~" => Scroll::Pages(1),
        b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" => Scroll::Newest,
        b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" => Scroll::Oldest,
        _ => return None,
    })
}

fn keyboard_report(bytes: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(bytes).ok()?.strip_prefix("\x1b[")?;
    if let Some(parameters) = text.strip_suffix('u') {
        let mut fields = parameters.split(';');
        let code = fields.next()?.split(':').next()?.parse().ok()?;
        let (modifiers, event) = modifiers(fields.next().unwrap_or("1"))?;
        Some((code, modifiers, event))
    } else if let Some(parameters) = text
        .strip_prefix("27;")
        .and_then(|text| text.strip_suffix('~'))
    {
        let mut fields = parameters.split(';');
        let (modifiers, event) = modifiers(fields.next()?)?;
        Some((fields.next()?.parse().ok()?, modifiers, event))
    } else {
        None
    }
}

fn modifiers(text: &str) -> Option<(u32, u32)> {
    let mut fields = text.split(':');
    Some((
        fields.next()?.parse::<u32>().ok()? & !192,
        fields.next().unwrap_or("1").parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> Input {
        let mut input = Input::new();
        input.open = true;
        input
    }

    fn heading() -> Heading {
        Heading {
            line: String::new(),
            close: 80..92,
            activity: 52..75,
            policy: 0..6,
            reload: 7..22,
            message: 0..0,
            policy_notice: false,
        }
    }

    fn copied(input: &mut Input) -> Option<String> {
        input
            .actions
            .drain(..)
            .filter_map(|action| match action {
                Action::CopyPath(path) => Some(path),
                Action::Scroll(_) => None,
            })
            .next_back()
    }

    #[test]
    fn a_closed_view_forwards_every_byte_but_its_shortcut() {
        let keys = b"\x1b[A\x1b[5~\x1bOP\x1bx\x1bP\x1bP\x03\rhello q\t\x1c\x1b\x12\x1b[<0;3;4M\x1b[<0;3;4m\x1b[M !!\x1b[I\x1b]11;rgb:0/0/0\x07\x1b[112u\x1b[93;1u";
        let mut input = Input::new();
        input.reload_available = true;
        input.agent_mouse = true;
        let mut agent = Vec::new();
        for byte in keys {
            input.route(&[*byte], &mut agent);
        }
        assert_eq!(agent, keys);
        assert!(!input.toggle_view && !input.toggle_policy && !input.reload_policy);
        assert!(input.actions.is_empty());
    }

    /// **Only a press of Ctrl+Z pauses the run**, in each form a terminal sends it, and the agent gets
    /// neither the key nor what came with it.
    #[test]
    fn a_press_of_ctrl_z_pauses_the_run_and_a_paste_does_not() {
        for (bytes, pauses) in [
            (b"\x1a".as_slice(), true),
            (b"\x1b[122;5u", true),
            (b"\x1b[27;5;122~", true),
            (b"\x1b[122;5:3u", false),
            (b"\x1b[200~a\x1ab\x1b[201~", false),
        ] {
            for mut input in [Input::new(), open()] {
                let mut agent = Vec::new();
                input.route(&[bytes, b"ls\r"].concat(), &mut agent);
                assert_eq!(input.suspend, pauses, "{bytes:?}");
                assert!(!pauses || agent.is_empty(), "{agent:?}");
            }
        }
    }

    #[test]
    fn the_view_shortcut_toggles_on_press_and_ignores_releases() {
        for key in [
            b"\x1d".as_slice(),
            b"\x1b[93;5u",
            b"\x1b[93;5:1u",
            b"\x1b[27;5;93~",
        ] {
            for opened in [false, true] {
                let mut input = Input::new();
                input.open = opened;
                let mut agent = Vec::new();
                input.route(key, &mut agent);
                assert!(std::mem::take(&mut input.toggle_view), "{key:?}");
                assert_eq!(input.open, !opened, "{key:?}");
                for ignored in [b"\x1b[93;5:2u".as_slice(), b"\x1b[93;5:3u"] {
                    input.route(ignored, &mut agent);
                    assert!(!input.toggle_view, "{ignored:?}");
                    assert_eq!(input.open, !opened, "{ignored:?}");
                }
                assert!(agent.is_empty(), "{key:?}: {agent:?}");
            }
        }
    }

    #[test]
    fn a_closed_view_drops_mouse_reports_the_agent_did_not_ask_for() {
        let mut input = Input::new();
        let mut agent = Vec::new();
        input.route(b"\x1b[<35;4;5Ma\x1b[<0;4;5M\x1b[<0;4;5m", &mut agent);
        assert_eq!(agent, b"a");
    }

    #[test]
    fn keys_after_the_view_shortcut_belong_to_the_view_before_it_draws() {
        let mut input = Input::new();
        let mut agent = Vec::new();
        input.route(b"\x1d\x1cq\x1dtyped", &mut agent);
        assert!(input.toggle_policy, "Ctrl+\\ after Ctrl+] turns policy off");
        assert!(
            input.toggle_view && input.open,
            "q closes and Ctrl+] opens again"
        );
        assert_eq!(agent, b"", "every key went to the view");
        input.route(b"\x1d", &mut agent);
        input.route(b"typed", &mut agent);
        assert_eq!(agent, b"typed");
    }

    #[test]
    fn a_failed_view_forwards_its_shortcut_to_the_agent() {
        let mut input = Input::new();
        input.available = false;
        let mut agent = Vec::new();
        let keys = b"\x1d\x1b[93;5u\x1b[93;5:3u\x1b[27;5;93~";
        input.route(keys, &mut agent);
        assert_eq!(agent, keys);
        assert!(!input.toggle_view);
    }

    #[test]
    fn an_open_view_keeps_every_key_and_applies_its_own() {
        let mut input = open();
        let mut agent = Vec::new();
        input.route(b"hello\x03\r\x1b[C", &mut agent);
        assert!(agent.is_empty());
        input.route(b"\x1c", &mut agent);
        assert!(std::mem::take(&mut input.toggle_policy));
        input.route(b"\x1b[92;5u\x1b[92;5:3u", &mut agent);
        assert!(std::mem::take(&mut input.toggle_policy));
        input.route(b"\x1b\x12", &mut agent);
        assert!(!input.reload_policy, "no update is ready");
        input.reload_available = true;
        input.route(b"\x1b[114;7u", &mut agent);
        assert!(std::mem::take(&mut input.reload_policy));
        input.route(b"\t\x1b[9u", &mut agent);
        assert_eq!(input.navigation, 2);
        input.route(b"\x1b[A\x1b[B\x1b[5~\x1b[6~\x1b[H\x1b[F", &mut agent);
        let scrolls: Vec<_> = input
            .actions
            .drain(..)
            .map(|action| match action {
                Action::Scroll(scroll) => scroll,
                Action::CopyPath(_) => unreachable!(),
            })
            .collect();
        assert_eq!(
            scrolls,
            [
                Scroll::Rows(-1),
                Scroll::Rows(1),
                Scroll::Pages(-1),
                Scroll::Pages(1),
                Scroll::Newest,
                Scroll::Oldest
            ]
        );
        for close in [b"q".as_slice(), b"\x1b[113u", b"\x1b[27u"] {
            input.route(close, &mut agent);
            assert!(std::mem::take(&mut input.toggle_view), "{close:?}");
            assert!(!input.open, "{close:?}");
            input.open = true;
        }
        input.route(b"\x1b", &mut agent);
        assert!(
            !input.toggle_view,
            "a lone escape waits for the sequence window"
        );
        input.escape_at = Some(Instant::now() - Duration::from_millis(100));
        input.flush_escape(&mut agent);
        assert!(input.toggle_view);
        assert!(agent.is_empty());
    }

    /// Let `wait` pass since the last byte.
    fn wait(input: &mut Input, wait: Duration, agent: &mut Vec<u8>) {
        input.escape_at = input.escape_at.map(|at| at - wait);
        input.flush_escape(agent);
    }

    /// **What the terminal answers is never a key**: a string of each kind, however long and slow it is, and
    /// with a key of `box` in it.
    #[test]
    fn an_answer_of_the_terminal_goes_to_the_agent_and_not_to_the_view() {
        for kind in [b"\x1b]", b"\x1bP", b"\x1bX", b"\x1b^", b"\x1b_"] {
            for end in [b"\x07".as_slice(), b"\x1b\\"] {
                let answer = [kind, "1$rq✳\x1d".as_bytes(), &[b'q'; 300], end].concat();
                let mut input = open();
                input.expects_answer = true;
                let mut agent = Vec::new();
                input.route(&answer[..3], &mut agent);
                for byte in &answer[3..] {
                    wait(&mut input, Duration::from_millis(500), &mut agent);
                    assert!(!input.between_units());
                    input.route(&[*byte], &mut agent);
                }
                assert_eq!(agent, answer);
                assert!(input.answered && !input.toggle_view, "{kind:?} {end:?}");
                input.route(b"q", &mut agent);
                assert!(input.toggle_view, "a key after the answer");
            }
        }
    }

    /// **Escape and a capital P typed fast don't take the user's next keys**: the agent asked for no string, or
    /// the string stopped.
    #[test]
    fn keys_that_look_like_an_answer_do_not_take_the_next_ones() {
        for (expected, pause) in [(false, ESCAPE_WAIT), (true, answers::WAIT)] {
            for keys in [b"\x1bPj".as_slice(), b"\x1bPj\x1b"] {
                let mut input = open();
                input.expects_answer = expected;
                let mut agent = Vec::new();
                input.route(keys, &mut agent);
                assert_eq!(agent.is_empty(), !expected);
                agent.clear();
                assert!(!input.toggle_view);
                wait(&mut input, pause, &mut agent);
                assert_eq!(
                    input.toggle_view,
                    keys.ends_with(b"\x1b"),
                    "Escape closes the view"
                );
                input.route(b"\x1d", &mut agent);
                assert_ne!(input.toggle_view, keys.ends_with(b"\x1b"));
                assert!(agent.is_empty());
            }
        }
    }

    #[test]
    fn clicks_in_the_view_copy_paths_and_use_its_controls() {
        let mut input = open();
        input.reload_available = true;
        input.controls = Some((20, heading()));
        input.files = vec![
            (Rect::new(2, 15, 12, 1), "/profile/policy.dw".into()),
            (Rect::new(2, 18, 16, 1), "/profile/profile.toml".into()),
        ];
        let mut agent = Vec::new();
        for (column, row, path) in [
            (3, 15, "/profile/policy.dw"),
            (14, 15, "/profile/policy.dw"),
            (3, 18, "/profile/profile.toml"),
        ] {
            for byte in format!("\x1b[<0;{column};{row}M").bytes() {
                input.route(&[byte], &mut agent);
            }
            assert_eq!(copied(&mut input).as_deref(), Some(path));
            input.route(
                format!("\x1b[<32;{column};{row}M\x1b[<0;{column};{row}m").as_bytes(),
                &mut agent,
            );
            assert!(copied(&mut input).is_none());
        }
        for bytes in [
            b"\x1b[<2;3;15M\x1b[<2;3;15m".as_slice(),
            b"\x1b[<0;2;15M\x1b[<0;2;15m",
            b"\x1b[<0;15;15M\x1b[<0;15;15m",
        ] {
            input.route(bytes, &mut agent);
            assert!(copied(&mut input).is_none(), "{bytes:?}");
        }
        type Check = fn(&mut Input) -> bool;
        let checks: [(u32, Check); 4] = [
            (60, |input| std::mem::take(&mut input.navigation) == 1),
            (3, |input| std::mem::take(&mut input.toggle_policy)),
            (10, |input| std::mem::take(&mut input.reload_policy)),
            (85, |input| std::mem::take(&mut input.toggle_view)),
        ];
        for (column, check) in checks {
            input.route(
                format!("\x1b[<0;{column};20M\x1b[<0;{column};20m").as_bytes(),
                &mut agent,
            );
            assert!(check(&mut input), "column {column}");
            input.open = true;
        }
        input.route(b"\x1b[<64;5;5M\x1b[<65;5;5M", &mut agent);
        assert!(matches!(
            input.actions.as_slice(),
            [
                Action::Scroll(Scroll::Rows(-3)),
                Action::Scroll(Scroll::Rows(3))
            ]
        ));
        assert!(agent.is_empty());
    }

    #[test]
    fn the_rest_of_the_click_that_closes_the_view_stays_with_box() {
        let mut input = open();
        input.controls = Some((20, heading()));
        let mut agent = Vec::new();
        input.route(b"\x1b[<0;85;20M", &mut agent);
        assert!(std::mem::take(&mut input.toggle_view));
        input.open = false;
        input.agent_mouse = true;
        input.route(b"\x1b[<32;86;20M\x1b[<0;86;20m\x1b[<0;1;1M", &mut agent);
        assert_eq!(agent, b"\x1b[<0;1;1M");
    }

    #[test]
    fn a_paste_reaches_the_agent_only_when_the_view_was_closed() {
        let pasted = b"\x1b[200~text\x1d\x1c\x1b[93;5u\x1b[<0;60;20Mq\x1b[201~";
        let mut input = Input::new();
        let mut agent = Vec::new();
        for byte in pasted {
            input.route(&[*byte], &mut agent);
            assert_eq!(input.between_units(), !input.paste);
        }
        assert_eq!(agent, pasted);
        assert!(!input.toggle_view);
        let mut input = open();
        input.controls = Some((20, heading()));
        let mut agent = Vec::new();
        for byte in pasted {
            input.route(&[*byte], &mut agent);
        }
        assert!(agent.is_empty());
        assert!(!input.toggle_view && !input.toggle_policy && input.navigation == 0);
    }

    #[test]
    fn incomplete_sequences_release_control_c_after_the_sequence_window() {
        for prefix in [
            b"\x1b".as_slice(),
            b"\x1b[",
            b"\x1b]title",
            b"\x1b[1;",
            b"\x1b[<0;",
        ] {
            let mut input = Input::new();
            let mut agent = Vec::new();
            input.route(prefix, &mut agent);
            input.escape_at = Some(Instant::now() - Duration::from_millis(100));
            input.flush_escape(&mut agent);
            assert_eq!(agent, prefix);
            input.route(b"\x03", &mut agent);
            assert_eq!(agent, [prefix, b"\x03"].concat());
        }
    }

    #[test]
    fn pasted_escape_sequences_cannot_swallow_the_end_marker() {
        for text in [b"text\x1b".as_slice(), b"\x1b]", b"\x1b[", b"\x1b[201"] {
            let mut input = Input::new();
            let mut agent = Vec::new();
            let pasted = [b"\x1b[200~", text, b"\x1b[201~"].concat();
            for byte in &pasted {
                input.route(&[*byte], &mut agent);
            }
            assert_eq!(agent, pasted);
            input.route(b"\x1d", &mut Vec::new());
            assert!(input.toggle_view);
        }
    }
}
