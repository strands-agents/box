//! The questions of the CLI. A caller says what it asks; [`Terminal`] shows it and returns a typed
//! answer.
//!
//! | File | What it holds |
//! | --- | --- |
//! | `menu.rs` | A question and its list, and what each key changes. |
//! | `frame.rs` | The rows that show it. |
//! | `guide.rs` | The answers of a guided setup, and the way back to them. |
//! | `screen.rs` | The terminal: keys, size, raw mode, and the rows that it shows. |
//! | `text.rs` | Lines with tones, and paragraphs that wrap. |

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use crate::error::Error;
use crate::files::io_error;

mod frame;
mod guide;
mod menu;
mod screen;
mod text;

pub(crate) use guide::{Guide, Stage};
pub(crate) use menu::{Entry, Question, Start};
pub(crate) use screen::size;
pub(crate) use text::{Paragraph, Tone, plain, wrap};

use menu::{Answer, Ask, List, Press, Prompt};
use screen::{RawInput, Screen};
use text::{Line, MEASURE};

/// A name that the operator gives.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Name {
    /// The entry of the list with this index.
    Existing(usize),
    New(String),
}

/// How the operator answers.
enum Keys {
    /// With a line of text, on a terminal that draws no menu.
    Lines,
    Raw,
    /// From a test, on a terminal of this size.
    #[cfg(test)]
    Scripted((usize, usize)),
}

/// Where a question is on the screen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Below what is there, or in the guided setup when one runs.
    Here,
    /// On a page of its own.
    Page,
}

/// The terminal that the CLI asks on.
pub struct Terminal<'a> {
    input: &'a mut dyn BufRead,
    output: &'a mut dyn Write,
    keys: Keys,
    color: bool,
    /// Esc at the first question goes back to a menu, not to the shell.
    back: bool,
    guide: Option<Guide>,
    screen: Screen,
}

impl<'a> Terminal<'a> {
    /// A line-based prompt for the supplied input and output.
    pub fn new(input: &'a mut dyn BufRead, output: &'a mut dyn Write) -> Self {
        Self {
            input,
            output,
            keys: Keys::Lines,
            color: false,
            back: false,
            guide: None,
            screen: Screen::default(),
        }
    }

    /// Prompts on standard input and standard error, with keys on a capable terminal.
    pub fn stdio(input: &'a mut io::StdinLock<'_>, output: &'a mut io::Stderr) -> Self {
        let capable = input.is_terminal()
            && output.is_terminal()
            && std::env::var_os("TERM").is_some_and(|term| term != "dumb" && !term.is_empty());
        Self {
            keys: if capable { Keys::Raw } else { Keys::Lines },
            color: capable && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()),
            ..Self::new(input, output)
        }
    }

    /// A prompt with keys on a screen of `size`, for a test.
    #[cfg(test)]
    pub(crate) fn scripted(
        input: &'a mut dyn BufRead,
        output: &'a mut dyn Write,
        size: (usize, usize),
    ) -> Self {
        Self {
            keys: Keys::Scripted(size),
            ..Self::new(input, output)
        }
    }

    /// This prompt has a parent menu.
    pub fn with_back(mut self) -> Self {
        self.back = true;
        self
    }

    /// Pick one of `choices`, the first unless a key moves the choice.
    pub(crate) fn pick(&mut self, question: &str, choices: &[&str]) -> Result<usize, Error> {
        let entries = choices.iter().map(|choice| Entry::new(choice)).collect();
        self.choose(Question::new(question), entries, Start::First)
    }

    /// Pick one of `entries`.
    pub(crate) fn choose(
        &mut self,
        question: Question,
        entries: Vec<Entry>,
        start: Start,
    ) -> Result<usize, Error> {
        self.entry(question, entries, start, Place::Here)
    }

    /// Pick a command or a profile on a page of its own, with a tip about `help`.
    pub fn menu(&mut self, title: &str, help: &str, choices: &[&str]) -> Result<usize, Error> {
        let tip = format!("Tip: Run {help} for all commands and options.");
        self.page(Question::new(title).with([Paragraph::muted(&tip)]), choices)
    }

    /// Show `report` on a page of its own until the operator picks one of `choices`.
    pub fn report(&mut self, report: &str, choices: &[&str]) -> Result<usize, Error> {
        self.page(Question::new(report), choices)
    }

    /// Pick one of `choices` on a page of its own.
    pub(crate) fn page(&mut self, page: Question, choices: &[&str]) -> Result<usize, Error> {
        let entries = choices.iter().map(|choice| Entry::new(choice)).collect();
        self.entry(page, entries, Start::First, Place::Page)
    }

    fn entry(
        &mut self,
        question: Question,
        entries: Vec<Entry>,
        start: Start,
        place: Place,
    ) -> Result<usize, Error> {
        let reason = format!("Type a number from 1 to {}.", entries.len());
        let list = List::Pick {
            entries,
            start,
            numbered: place == Place::Here,
        };
        let unclear = match start {
            Start::Safe(index) => Some(index),
            _ => None,
        };
        self.ask(Ask { question, list }, place, &|answer| {
            answer.entry.or(unclear).ok_or_else(|| reason.clone())
        })
    }

    /// Ask for a new name that `check` takes, or for one of the `existing` ones.
    pub(crate) fn name(
        &mut self,
        question: Question,
        existing: Vec<Entry>,
        check: &dyn Fn(&str) -> Result<(), String>,
    ) -> Result<Name, Error> {
        let list = List::Name { existing };
        self.ask(Ask { question, list }, Place::Here, &|answer| {
            if let Some(index) = answer.entry {
                return Ok(Name::Existing(index));
            }
            check(&answer.text).map(|()| Name::New(answer.text.clone()))
        })
    }

    /// Ask for a text that `check` takes, or for none, which is the `default` when there is one.
    pub(crate) fn text(
        &mut self,
        question: Question,
        suggestions: Vec<String>,
        default: Option<&str>,
        check: &dyn Fn(&str) -> Result<(), String>,
    ) -> Result<String, Error> {
        let list = List::Text {
            suggestions,
            default: default.map(str::to_string),
        };
        self.ask(
            Ask { question, list },
            Place::Here,
            &|answer| match default {
                Some(default) if answer.text.is_empty() => Ok(default.to_string()),
                _ => check(&answer.text).map(|()| answer.text.clone()),
            },
        )
    }

    /// Ask for a destructive action, which only a clear yes allows.
    pub fn confirm(&mut self, question: &str) -> Result<(), Error> {
        if let Keys::Lines = self.keys {
            let question = plain(question);
            return crate::run::confirm(&question, true, &mut self.input, &mut self.output);
        }
        let entries = vec![
            Entry::new("Keep")
                .about("Cancel without changes.")
                .words(&["n", "no"]),
            Entry::new("Remove")
                .about("Delete the items listed above.")
                .words(&["y", "yes"]),
        ];
        match self.choose(Question::new(question), entries, Start::Safe(0)) {
            Ok(1) => Ok(()),
            Ok(_) | Err(Error::StarterAborted { .. }) => Err(Error::Kept),
            Err(error) => Err(error),
        }
    }

    /// Whether a guided setup can draw its screen here.
    pub(crate) fn draws(&self) -> bool {
        !matches!(self.keys, Keys::Lines)
    }

    /// Ask the questions of `setup` in one view, and run it again after each move to another one.
    pub(crate) fn guided<T>(
        &mut self,
        guide: Guide,
        mut setup: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.guide = Some(guide);
        let result = loop {
            match setup(self) {
                Err(Error::StarterAborted { .. })
                    if self.guide.as_mut().is_some_and(Guide::rewind) => {}
                result => break result,
            }
        };
        self.guide = None;
        self.screen.clear(self.output).map_err(write_error)?;
        result
    }

    /// The questions that follow are of `stage`, for the profile `name`.
    pub(crate) fn stage(&mut self, stage: Stage, name: &str, edits: bool) {
        if let Some(guide) = &mut self.guide {
            guide.stage(stage, name, edits);
        }
    }

    /// The guided setup that runs, if one does.
    pub(crate) fn guide(&mut self) -> Option<&mut Guide> {
        self.guide.as_mut()
    }

    /// Ask until `check` takes the answer.
    fn ask<T>(
        &mut self,
        ask: Ask,
        place: Place,
        check: &dyn Fn(&Answer) -> Result<T, String>,
    ) -> Result<T, Error> {
        if let Keys::Lines = self.keys {
            return self.ask_line(&ask, place, check);
        }
        let saved = self.guide.as_mut().and_then(|guide| guide.saved(&ask));
        let replays = self.guide.as_ref().is_some_and(Guide::replays);
        let replayed = saved
            .as_ref()
            .filter(|_| replays)
            .and_then(|answer| Some((answer.clone(), check(answer).ok()?)));
        let (answer, value) = match replayed {
            Some(replayed) => replayed,
            None => {
                let result = self.ask_keys(&ask, saved, place, check);
                if self.guide.is_none() {
                    self.screen.clear(self.output).map_err(write_error)?;
                }
                result?
            }
        };
        match &mut self.guide {
            Some(guide) => guide.accept(ask, answer),
            None => self.echo(&answer.text)?,
        }
        Ok(value)
    }

    fn ask_keys<T>(
        &mut self,
        ask: &Ask,
        saved: Option<Answer>,
        place: Place,
        check: &dyn Fn(&Answer) -> Result<T, String>,
    ) -> Result<(Answer, T), Error> {
        let mut raw = match self.keys {
            Keys::Raw => Some(
                RawInput::new()
                    .map_err(|source| io_error("configure", Path::new("stdin"), source))?,
            ),
            _ => None,
        };
        let mut body = self.body(&ask.question);
        if self.guide.is_none() && place == Place::Here {
            // printed once, so that it stays above the answer
            let columns = self.size()?.0;
            body.push(Paragraph::blank());
            self.print(&text::lines(&body, columns.min(MEASURE)), columns)?;
            body.clear();
        }
        let rest = self.guide.as_ref().map_or(Tone::Muted, Guide::rest);
        let mut prompt = Prompt::new(&ask.list, saved, body, rest);
        let aborted = || Error::StarterAborted {
            question: ask.question.title.clone(),
        };
        loop {
            let size = self.size()?;
            let back = self.back || self.guide.as_ref().is_some_and(Guide::goes_back);
            let frame = prompt.frame(self.guide.as_ref(), size, back);
            self.screen
                .draw(self.output, &frame, size, self.color, place == Place::Page)
                .map_err(write_error)?;
            let key = screen::read_key(self.input, raw.as_mut()).map_err(read_error)?;
            match (prompt.press(key), &mut self.guide) {
                (Press::Stay, _) | (Press::Go(_), None) => {}
                (Press::Exit, _) => return Err(Error::Interrupted),
                (Press::Leave, guide) => {
                    if let Some(guide) = guide {
                        guide.leave();
                    }
                    return Err(aborted());
                }
                (Press::Go(way), Some(guide)) => match guide.go(way) {
                    Ok(()) => return Err(aborted()),
                    Err(note) => prompt.note(note),
                },
                (Press::Answer(answer), _) => match check(&answer) {
                    Ok(value) => return Ok((answer, value)),
                    Err(reason) => prompt.refuse(&reason),
                },
            }
        }
    }

    /// The text above the list.
    fn body(&self, question: &Question) -> Vec<Paragraph> {
        let title = (Tone::Bold, question.title.as_str());
        let mut body = if self.guide.is_some() {
            vec![Paragraph::new((Tone::Plain, "  "), title)]
        } else {
            let title = Paragraph::new((Tone::Chosen, "  box: "), title);
            vec![Paragraph::blank(), title]
        };
        if !question.details.is_empty() {
            body.push(Paragraph::blank());
            body.extend(question.details.iter().cloned());
        }
        body
    }

    fn print(&mut self, lines: &[Line], columns: usize) -> Result<(), Error> {
        for line in lines {
            writeln!(self.output, "{}", line.painted(columns, self.color)).map_err(write_error)?;
        }
        Ok(())
    }

    /// Leave the answer on the screen, below its question.
    fn echo(&mut self, text: &str) -> Result<(), Error> {
        let line = Line::new(Tone::Accent, format!("  › {text}"));
        let columns = self.size()?.0;
        self.print(&[line, Line::default()], columns)
    }

    fn size(&self) -> Result<(usize, usize), Error> {
        match self.keys {
            #[cfg(test)]
            Keys::Scripted(size) => Ok(size),
            _ => size().map_err(|source| io_error("read size", Path::new("stderr"), source)),
        }
    }

    /// Print the question and read lines until `check` takes one.
    fn ask_line<T>(
        &mut self,
        ask: &Ask,
        place: Place,
        check: &dyn Fn(&Answer) -> Result<T, String>,
    ) -> Result<T, Error> {
        let name = if place == Place::Page { "box: " } else { "" };
        let title = format!("{name}{}", ask.question.title);
        let mut lines = vec![Line::new(Tone::Plain, title)];
        if !ask.question.details.is_empty() {
            lines.push(Line::default());
            lines.extend(text::lines(&ask.question.details, usize::MAX));
            lines.push(Line::default());
        }
        let default = match &ask.list {
            List::Pick { entries, start, .. } => {
                for (number, entry) in (1..).zip(entries) {
                    let about = if entry.about.is_empty() { "" } else { ": " };
                    let text = format!("  {number}. {}{about}{}", entry.label, entry.about);
                    lines.push(Line::new(Tone::Plain, text));
                }
                start.index().map(|index| (index + 1).to_string())
            }
            List::Name { existing } => {
                for entry in existing {
                    lines.push(Line::new(Tone::Plain, format!("  ✓ {}", entry.label)));
                    lines.push(Line::new(Tone::Plain, format!("    {}", entry.about)));
                }
                None
            }
            List::Text { default, .. } => default.clone(),
        };
        self.print(&lines, usize::MAX)?;
        let back = if self.back {
            "Type back to return. "
        } else {
            ""
        };
        let default = default.map_or_else(String::new, |default| format!("[{default}] "));
        let field = Line::new(Tone::Plain, format!("{back}> {default}"));
        loop {
            write!(self.output, "{}", field.painted(usize::MAX, false)).map_err(write_error)?;
            self.output.flush().map_err(write_error)?;
            let Some(line) = self.read_line()? else {
                return Err(Error::StarterAborted {
                    question: ask.question.title.clone(),
                });
            };
            let answer = match &ask.list {
                List::Pick { entries, start, .. } => match start.index() {
                    Some(index) if line.is_empty() => Answer::entry(entries, index),
                    _ => menu::picked(entries, &line),
                },
                List::Name { existing } => Answer {
                    entry: existing.iter().position(|entry| entry.label == line),
                    text: line,
                },
                List::Text { .. } => Answer::text(&line),
            };
            match check(&answer) {
                Ok(value) => return Ok(value),
                Err(reason) => {
                    let line = Line::new(Tone::Plain, reason);
                    self.print(&[line], usize::MAX)?;
                }
            }
        }
    }

    /// One line from the operator, or `None` for Esc, and for `back` where that goes somewhere.
    fn read_line(&mut self) -> Result<Option<String>, Error> {
        let mut line = String::new();
        let read = self.input.read_line(&mut line).map_err(read_error)?;
        if read == 0 || line.contains(['\x03', '\x04']) {
            return Err(Error::Interrupted);
        }
        let line = line.trim();
        Ok((line != "\x1b" && !(self.back && line == "back")).then(|| line.to_string()))
    }
}

fn read_error(source: io::Error) -> Error {
    io_error("read", Path::new("stdin"), source)
}

fn write_error(source: io::Error) -> Error {
    io_error("write", Path::new("stderr"), source)
}

#[cfg(test)]
mod tests;
