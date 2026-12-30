//! Text for the terminal: lines whose pieces each have a tone, and paragraphs that wrap into them.

use ratatui::text::Span;
use unicode_segmentation::UnicodeSegmentation;

/// The widest line of a text to read.
pub(super) const MEASURE: usize = 96;

/// How a piece of text looks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Tone {
    #[default]
    Plain,
    Bold,
    Muted,
    Accent,
    Chosen,
    Found,
    Warning,
}

impl Tone {
    /// The parameters of the escape sequence that turns the tone on.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Bold => "1",
            Self::Muted => "90",
            Self::Accent => crate::Report::ACCENT,
            Self::Chosen => "1;38;2;74;222;128",
            Self::Found => "32",
            Self::Warning => "33",
        }
    }
}

/// One row of the screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Line(pub(super) Vec<(Tone, String)>);

impl Line {
    pub(super) fn new(tone: Tone, text: impl Into<String>) -> Self {
        Self(vec![(tone, text.into())])
    }

    /// The row as the terminal takes it: cut before the last of `columns`, and with a space for each
    /// control character, because its text can come from a pack or from the host.
    pub(super) fn painted(&self, columns: usize, color: bool) -> String {
        let mut painted = String::new();
        let mut used = 0;
        for (tone, text) in &self.0 {
            let text = plain(text);
            let text = fit(&text, columns.saturating_sub(used));
            used += width(text);
            if color && *tone != Tone::Plain && !text.is_empty() {
                painted.push_str(&format!("\x1b[{}m{text}\x1b[0m", tone.code()));
            } else {
                painted.push_str(text);
            }
        }
        painted
    }
}

/// A text that wraps in the column beside its lead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Paragraph {
    lead: (Tone, String),
    text: (Tone, String),
}

impl Paragraph {
    pub(super) fn new(lead: (Tone, &str), text: (Tone, &str)) -> Self {
        Self {
            lead: (lead.0, lead.1.to_string()),
            text: (text.0, text.1.to_string()),
        }
    }

    pub(crate) fn text(text: &str) -> Self {
        Self::new((Tone::Plain, "  "), (Tone::Plain, text))
    }

    pub(crate) fn blank() -> Self {
        Self::text("")
    }

    pub(crate) fn muted(text: &str) -> Self {
        Self::new((Tone::Plain, "  "), (Tone::Muted, text))
    }

    pub(crate) fn heading(text: &str) -> Self {
        Self::new((Tone::Plain, "  "), (Tone::Chosen, text))
    }

    pub(crate) fn warning(text: &str) -> Self {
        Self::new((Tone::Warning, "  ! "), (Tone::Plain, text))
    }

    pub(crate) fn bullet(text: &str) -> Self {
        Self::new((Tone::Plain, "  • "), (Tone::Plain, text))
    }

    /// `command` after what it is for.
    pub(crate) fn command(purpose: &str, command: &str) -> Self {
        Self::new(
            (Tone::Plain, &format!("  {purpose} ")),
            (Tone::Accent, command),
        )
    }

    /// `value` beside `label`, in a list whose widest label has `column` characters.
    pub(crate) fn row(label: &str, column: usize, value: &str) -> Self {
        let lead = format!("  {label:<column$}  ");
        Self::new((Tone::Muted, &lead), (Tone::Plain, value))
    }

    /// The rows for a terminal of `columns`, of which a lead takes at most half.
    pub(super) fn lines(&self, columns: usize) -> Vec<Line> {
        let ((lead_tone, lead), (tone, text)) = (&self.lead, &self.text);
        if text.is_empty() && lead.trim().is_empty() {
            return vec![Line::default()];
        }
        let column = width(lead).min(columns / 2);
        let leads = if width(lead) == column {
            vec![lead.clone()]
        } else {
            wrap_line(lead, 2, column.saturating_sub(1))
        };
        let texts = wrap_line(text, 0, columns - column);
        (0..leads.len().max(texts.len()))
            .map(|row| {
                let lead = leads.get(row).map_or("", String::as_str);
                let gap = " ".repeat(column.saturating_sub(width(lead)));
                let text = texts.get(row).cloned().unwrap_or_default();
                Line(vec![(*lead_tone, format!("{lead}{gap}")), (*tone, text)])
            })
            .collect()
    }
}

/// The rows of `paragraphs` on a terminal of `columns`.
pub(super) fn lines(paragraphs: &[Paragraph], columns: usize) -> Vec<Line> {
    paragraphs
        .iter()
        .flat_map(|paragraph| paragraph.lines(columns))
        .collect()
}

/// `text` with a space for each control character, so that it stays in its row.
pub(crate) fn plain(text: &str) -> String {
    text.replace(char::is_control, " ")
}

/// The columns that `text` takes.
pub(super) fn width(text: &str) -> usize {
    Span::raw(text).width()
}

/// The start of `text` that takes less than `columns`.
fn fit(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let end = text
        .grapheme_indices(true)
        .find(|(_, grapheme)| {
            used += width(grapheme);
            used >= columns
        })
        .map_or(text.len(), |(index, _)| index);
    &text[..end]
}

/// The end of `text` that takes at most `columns`.
pub(super) fn tail(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let start = text
        .grapheme_indices(true)
        .rev()
        .take_while(|(_, grapheme)| {
            used += width(grapheme);
            used <= columns
        })
        .last()
        .map_or(text.len(), |(index, _)| index);
    &text[start..]
}

/// `text` in lines of less than `columns`, each after `indent` spaces, broken at a space where one fits.
pub(crate) fn wrap_line(text: &str, indent: usize, columns: usize) -> Vec<String> {
    let text = plain(text);
    let mut rest = text.as_str();
    let mut lines = Vec::new();
    while !rest.is_empty() {
        let fitting = fit(rest, columns.saturating_sub(indent).max(3));
        if fitting.is_empty() {
            break;
        }
        let end = if fitting.len() == rest.len() {
            rest.len()
        } else {
            fitting
                .rfind(' ')
                .filter(|end| *end > 0)
                .unwrap_or(fitting.len())
        };
        lines.push(format!("{}{}", " ".repeat(indent), &rest[..end]));
        rest = rest[end..].trim_start();
    }
    lines
}
