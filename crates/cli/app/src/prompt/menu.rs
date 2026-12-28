//! A question, its list, and what each key changes while the operator answers it.

use super::guide::Way;
use super::screen::Key;
use super::text::{Paragraph, Tone};

/// What is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question {
    pub(super) title: String,
    pub(super) details: Vec<Paragraph>,
}

impl Question {
    /// The first line of `text` is the title, and each further line is a paragraph.
    pub(crate) fn new(text: &str) -> Self {
        let (title, rest) = text.split_once('\n').unwrap_or((text, ""));
        Self {
            title: title.to_string(),
            details: rest
                .trim_matches('\n')
                .lines()
                .map(|line| {
                    let indent = line.len() - line.trim_start().len();
                    let lead = format!("  {}", &line[..indent]);
                    Paragraph::new((Tone::Plain, &lead), (Tone::Plain, &line[indent..]))
                })
                .collect(),
        }
    }

    pub(crate) fn with(mut self, details: impl IntoIterator<Item = Paragraph>) -> Self {
        self.details.extend(details);
        self
    }
}

/// One entry of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(super) label: String,
    pub(super) about: String,
    /// The words in lower case that pick it in place of its label; its number does too.
    words: &'static [&'static str],
}

impl Entry {
    pub(crate) fn new(label: &str) -> Self {
        Self {
            label: label.to_string(),
            about: String::new(),
            words: &[],
        }
    }

    pub(crate) fn about(mut self, about: &str) -> Self {
        self.about = about.to_string();
        self
    }

    pub(crate) fn words(mut self, words: &'static [&'static str]) -> Self {
        self.words = words;
        self
    }
}

/// What Enter takes from a list before a key moves the choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// This entry, which the list calls the default.
    Default(usize),
    /// This default, which an answer that names no entry takes too, so only a clear answer leaves it.
    Safe(usize),
    /// The first entry.
    First,
    /// The first entry of a menu, and nothing where the operator types a line.
    Unset,
}

impl Start {
    /// What an empty line takes.
    pub(super) fn index(self) -> Option<usize> {
        match self {
            Self::Default(index) | Self::Safe(index) => Some(index),
            Self::First => Some(0),
            Self::Unset => None,
        }
    }
}

/// What a question takes as its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum List {
    /// One of the entries.
    Pick {
        entries: Vec<Entry>,
        start: Start,
        numbered: bool,
    },
    /// A new name, or one of the entries.
    Name { existing: Vec<Entry> },
    /// A text; each suggestion that holds what is typed shows below it.
    Text {
        suggestions: Vec<String>,
        default: Option<String>,
    },
}

/// A question with its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ask {
    pub(super) question: Question,
    pub(super) list: List,
}

/// An answer: what is typed, or the label of the entry that it picks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Answer {
    pub(super) entry: Option<usize>,
    pub(super) text: String,
}

impl Answer {
    pub(super) fn text(text: &str) -> Self {
        Self {
            entry: None,
            text: text.to_string(),
        }
    }

    pub(super) fn entry(entries: &[Entry], index: usize) -> Self {
        Self {
            entry: Some(index),
            text: entries[index].label.clone(),
        }
    }
}

/// What a key does to a question.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Press {
    Stay,
    Answer(Answer),
    Go(Way),
    /// Go back, or stop at the first question.
    Leave,
    Exit,
}

/// A question while the operator answers it.
pub(super) struct Prompt<'a> {
    pub(super) list: &'a List,
    saved: Option<Answer>,
    /// The text above the list.
    pub(super) body: Vec<Paragraph>,
    /// How an entry looks while it is not chosen.
    pub(super) rest: Tone,
    /// The chosen entry, or suggestion among those that show; past the entries of a `Name`, the
    /// typed text.
    pub(super) at: usize,
    pub(super) typed: String,
    /// The first suggestion on the screen.
    pub(super) first: usize,
    /// The first row of the body on the screen, and how many show.
    pub(super) scroll: usize,
    pub(super) room: usize,
    /// Shows in place of the keys until the next key.
    pub(super) note: String,
    /// The operator knows that no suggestion holds the typed text, so Enter takes it.
    unlisted: bool,
}

impl<'a> Prompt<'a> {
    pub(super) fn new(
        list: &'a List,
        saved: Option<Answer>,
        mut body: Vec<Paragraph>,
        rest: Tone,
    ) -> Self {
        if let List::Text {
            suggestions,
            default: Some(default),
        } = list
            && !suggestions.contains(default)
        {
            let default = Paragraph::text(&format!("Default: {default}"));
            body.extend([Paragraph::blank(), default]);
        }
        let mut prompt = Self {
            list,
            saved,
            body,
            rest,
            at: 0,
            typed: String::new(),
            first: 0,
            scroll: 0,
            room: 0,
            note: String::new(),
            unlisted: false,
        };
        prompt.restart();
        prompt
    }

    /// Choose the saved answer, else what the list starts with.
    fn restart(&mut self) {
        self.unlisted = false;
        let typed = self.saved.as_ref().filter(|saved| saved.entry.is_none());
        self.typed = typed.map_or_else(String::new, |saved| saved.text.clone());
        self.at = match (self.list, self.saved.as_ref().and_then(|saved| saved.entry)) {
            (_, Some(index)) => index,
            (List::Pick { start, .. }, _) => start.index().unwrap_or(0),
            (List::Name { existing }, _) => existing.len(),
            (List::Text { .. }, _) => self.best(),
        };
        self.first = self.at;
    }

    /// Ask again, and say why.
    pub(super) fn refuse(&mut self, reason: &str) {
        self.restart();
        if let List::Name { existing } = self.list {
            // only a typed name is refused
            self.at = existing.len();
        }
        self.note = reason.to_string();
    }

    pub(super) fn note(&mut self, note: &str) {
        self.note = note.to_string();
    }

    pub(super) fn press(&mut self, key: Key) -> Press {
        self.note.clear();
        match key {
            Key::Exit => return Press::Exit,
            Key::Escape => return Press::Leave,
            Key::Enter => return self.enter(),
            Key::Tab if self.suggests() => return self.enter(),
            Key::Left => return Press::Go(Way::Previous),
            Key::Right => return Press::Go(Way::Next),
            Key::BackTab => return Press::Go(Way::PreviousSection),
            Key::Tab => return Press::Go(Way::NextSection),
            Key::Up => self.step(false),
            Key::Down => self.step(true),
            Key::PageUp => self.scroll = self.scroll.saturating_sub(self.page()),
            Key::PageDown => self.scroll += self.page(),
            Key::Backspace => {
                self.typed.pop();
                self.edited();
            }
            Key::Char(character) => {
                self.typed.push(character);
                self.edited();
            }
            Key::Other => {}
        }
        Press::Stay
    }

    fn enter(&mut self) -> Press {
        let text = self.typed.trim();
        let answer = match self.list {
            List::Pick { entries, start, .. } if self.typing() => picked(entries, *start, text),
            List::Pick { entries, .. } => Answer::entry(entries, self.at),
            List::Name { existing } if self.at < existing.len() => Answer::entry(existing, self.at),
            List::Text { .. } if self.suggests() => match self.shown().get(self.at) {
                Some(suggestion) => Answer::text(suggestion),
                None if self.unlisted => Answer::text(text),
                None => {
                    self.note = format!("{text} isn't on the list. Press Enter again to use it.");
                    self.unlisted = true;
                    return Press::Stay;
                }
            },
            List::Name { .. } | List::Text { .. } => Answer::text(text),
        };
        Press::Answer(answer)
    }

    fn step(&mut self, down: bool) {
        let count = match self.list {
            List::Pick { entries, .. } => entries.len(),
            List::Name { existing } => existing.len() + 1,
            List::Text { .. } => self.shown().len(),
        };
        if count > 0 {
            self.at = (self.at + if down { 1 } else { count - 1 }) % count;
        }
        if let List::Pick { .. } = self.list {
            self.typed.clear();
        }
    }

    /// Choose what fits the changed text.
    fn edited(&mut self) {
        self.unlisted = false;
        match self.list {
            List::Pick { .. } => {}
            List::Name { existing } => self.at = existing.len(),
            List::Text { .. } => {
                self.at = self.best();
                self.first = self.at;
            }
        }
    }

    fn page(&self) -> usize {
        self.room.saturating_sub(1).max(1)
    }

    fn suggests(&self) -> bool {
        matches!(self.list, List::Text { suggestions, .. } if !suggestions.is_empty())
    }

    /// Whether Enter takes the typed text.
    pub(super) fn typing(&self) -> bool {
        match self.list {
            List::Pick { .. } => !self.typed.is_empty(),
            List::Name { existing } => self.at == existing.len(),
            List::Text { .. } => true,
        }
    }

    /// The suggestions that hold the typed text.
    pub(super) fn shown(&self) -> Vec<&'a str> {
        let List::Text { suggestions, .. } = self.list else {
            return Vec::new();
        };
        let typed = self.typed.trim().to_lowercase();
        suggestions
            .iter()
            .map(String::as_str)
            .filter(|suggestion| suggestion.to_lowercase().contains(&typed))
            .collect()
    }

    /// The suggestion that is the typed text, or the default when none is typed, else the first.
    fn best(&self) -> usize {
        let wanted = match self.list {
            List::Text { default, .. } if self.typed.is_empty() => default.as_deref(),
            _ => Some(self.typed.as_str()),
        };
        self.shown()
            .iter()
            .position(|suggestion| Some(*suggestion) == wanted)
            .unwrap_or(0)
    }
}

/// The typed `text`, with the entry that it picks; an empty text picks what `start` takes.
pub(super) fn picked(entries: &[Entry], start: Start, text: &str) -> Answer {
    // `02` is no clear answer to a question that deletes
    let clear = |number: &usize| !matches!(start, Start::Safe(_)) || number.to_string() == text;
    let number = text.parse().ok().filter(clear);
    let taken = start.index().filter(|_| text.is_empty());
    let word = text.to_lowercase();
    taken
        .or(number.and_then(|number| number.checked_sub(1)))
        .filter(|index| *index < entries.len())
        .or_else(|| {
            entries.iter().position(|entry| match entry.words {
                [] => entry.label == text,
                words => words.contains(&word.as_str()),
            })
        })
        .map_or_else(|| Answer::text(text), |index| Answer::entry(entries, index))
}
