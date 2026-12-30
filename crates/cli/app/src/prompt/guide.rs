//! The guided setup around its questions: the head of the screen, and the answers so far.

use std::path::PathBuf;

use super::menu::{Answer, Ask};
use super::text::{Line, Tone, width};

/// The sections of a guided setup, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Agent,
    Setup,
    Policy,
    Review,
}

const SECTIONS: [&str; 4] = ["Agent", "Setup", "Policy", "Review"];

/// A move from the question on the screen to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Way {
    Previous,
    Next,
    PreviousSection,
    NextSection,
}

/// A guided setup: a plain function asks its questions in order, and after a move it runs again and
/// takes the answers before the wanted question from here.
#[derive(Debug)]
pub(crate) struct Guide {
    stage: Stage,
    /// The profile's name, once it has one.
    name: String,
    edits: bool,
    asks_agent: bool,
    /// The folder that the profile runs in once it is saved.
    workspace: Option<PathBuf>,
    answers: Vec<(Ask, Answer)>,
    /// The question that this pass is at.
    at: usize,
    /// This pass asks from this question on.
    from: usize,
    /// The first question of each section that a pass reached.
    sections: [Option<usize>; 4],
    /// The question that the operator went to, for the next pass.
    wanted: Option<usize>,
}

impl Guide {
    pub(crate) fn new(asks_agent: bool, workspace: Option<PathBuf>) -> Self {
        Self {
            stage: Stage::Agent,
            name: String::new(),
            edits: false,
            asks_agent,
            workspace,
            answers: Vec::new(),
            at: 0,
            from: 0,
            sections: [None; 4],
            wanted: None,
        }
    }

    /// The questions that follow are of `stage`, for the profile `name`.
    pub(crate) fn stage(&mut self, stage: Stage, name: &str, edits: bool) {
        self.stage = stage;
        self.name = name.to_string();
        self.edits = edits;
        self.sections[stage as usize] = Some(self.at);
    }

    /// Start the next pass where the operator went; false when they went nowhere.
    pub(crate) fn rewind(&mut self) -> bool {
        let Some(wanted) = self.wanted.take() else {
            return false;
        };
        self.from = wanted;
        self.at = 0;
        true
    }

    /// Ask each question of the setup again with its answer chosen, and then for a new review.
    pub(crate) fn review_setup(&mut self) {
        // the last answer is the one of the review that asks for this
        self.answers.truncate(self.at - 1);
        self.wanted = self.sections[Stage::Setup as usize];
    }

    /// Drop the answers after this question: they are for another profile.
    pub(crate) fn forget_setup(&mut self) {
        self.answers.truncate(self.at);
        self.sections[Stage::Setup as usize..].fill(None);
    }

    /// Whether this pass takes the saved answer of its question without asking.
    pub(super) fn replays(&self) -> bool {
        self.at < self.from
    }

    /// The answer that `ask` had, after dropping the answers to the questions that this pass skipped.
    pub(super) fn saved(&mut self, ask: &Ask) -> Option<Answer> {
        let later = self.answers[self.at..]
            .iter()
            .position(|(known, _)| known == ask)?;
        self.answers.drain(self.at..self.at + later);
        Some(self.answers[self.at].1.clone())
    }

    /// Keep the answer to `ask` and go to the next question.
    pub(super) fn accept(&mut self, ask: Ask, answer: Answer) {
        let (same_question, same_answer) = match self.answers.get(self.at) {
            Some((known, saved)) => (*known == ask, *saved == answer),
            None => (false, false),
        };
        if !(same_question && same_answer) {
            // A new answer can change what later sections ask.
            self.sections[self.stage as usize + 1..].fill(None);
            self.answers.splice(
                self.at..self.at + usize::from(same_question),
                [(ask, answer)],
            );
        }
        self.at += 1;
    }

    /// Go one `way`, or say why not.
    pub(super) fn go(&mut self, way: Way) -> Result<(), &'static str> {
        let stage = self.stage as usize;
        let first = "Already at the first question.";
        let unanswered = if self.stage == Stage::Review {
            "Choose an action, then Enter."
        } else {
            "Enter confirms this answer first."
        };
        let (wanted, stuck) = match way {
            Way::Previous => (self.at.checked_sub(1), first),
            Way::Next => (
                (self.at < self.answers.len()).then_some(self.at + 1),
                unanswered,
            ),
            Way::PreviousSection => (
                self.sections[..stage]
                    .iter()
                    .rev()
                    .flatten()
                    .copied()
                    .find(|index| *index < self.at),
                first,
            ),
            Way::NextSection => (
                self.sections[stage + 1..]
                    .iter()
                    .flatten()
                    .copied()
                    .find(|index| *index > self.at),
                unanswered,
            ),
        };
        self.wanted = Some(wanted.ok_or(stuck)?);
        Ok(())
    }

    /// Go to the question before this one, or nowhere from the first one, which ends the setup.
    pub(super) fn leave(&mut self) {
        self.wanted = self.at.checked_sub(1);
    }

    /// Whether Esc has a question to go back to.
    pub(super) fn goes_back(&self) -> bool {
        self.at > 0
    }

    /// How an entry of this question looks while it is not chosen.
    pub(super) fn rest(&self) -> Tone {
        if self.stage == Stage::Agent {
            Tone::Muted
        } else {
            Tone::Plain
        }
    }

    /// The rows above a question, with a blank row on top when `tall`, and around the sections when
    /// `gaps`.
    pub(super) fn head(&self, columns: usize, tall: bool, gaps: bool) -> Vec<Line> {
        let title = match &self.workspace {
            _ if self.edits => format!("Edit profile / {}", self.name),
            None => "Create a new profile".to_string(),
            Some(_) if self.name.is_empty() => "Create a profile to run".to_string(),
            Some(_) => format!("Create profile / {}", self.name),
        };
        let mut lines = vec![Line::default(); usize::from(tall)];
        lines.push(Line::new(Tone::Bold, format!("  {title}")));
        if let Some(workspace) = &self.workspace
            && self.stage != Stage::Review
        {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let shown =
                match home.and_then(|home| Some(workspace.strip_prefix(home).ok()?.display())) {
                    Some(rest) => format!("~/{rest}"),
                    None => workspace.display().to_string(),
                };
            let text = format!("  Set up this profile, then run it in {shown}.");
            lines.push(Line::new(Tone::Plain, text));
        }
        let gap = vec![Line::default(); usize::from(gaps)];
        lines.extend(gap.clone());
        lines.push(self.sections_line(columns));
        lines.extend(gap);
        lines
    }

    fn sections_line(&self, columns: usize) -> Line {
        let active = (
            Tone::Chosen,
            format!("[ {} ]", SECTIONS[self.stage as usize]),
        );
        let mut line = Line::new(Tone::Plain, "  ");
        for (index, label) in SECTIONS.iter().enumerate() {
            if index == 0 && !self.asks_agent {
                continue;
            }
            if line.0.len() > 1 {
                line.0.push((Tone::Muted, " │ ".to_string()));
            }
            line.0.push(if index == self.stage as usize {
                active.clone()
            } else {
                (Tone::Muted, format!("  {label}  "))
            });
        }
        if line.0.iter().map(|(_, text)| width(text)).sum::<usize>() < columns {
            line
        } else {
            Line(vec![(Tone::Plain, "  ".to_string()), active])
        }
    }
}
