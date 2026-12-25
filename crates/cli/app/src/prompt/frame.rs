//! The rows that show a question on a terminal of any size.

use std::ops::Range;

use super::guide::Guide;
use super::menu::{Entry, List, Prompt, Start};
use super::text::{self, Line, MEASURE, Paragraph, Tone, tail, width};

/// The most suggestions that show at once.
const SUGGESTIONS: usize = 4;

/// The rows of a terminal that has some to spare for blank ones.
const TALL: usize = 12;

/// The rows that a short terminal keeps for the list and the keys.
const LIST: usize = 5;

/// The rows of a question, and where the next character goes.
#[derive(Debug, Default)]
pub(super) struct Frame {
    pub(super) lines: Vec<Line>,
    pub(super) cursor: Option<(usize, usize)>,
}

/// What a short terminal leaves out, each with those before it.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Without {
    Nothing,
    /// The blank rows of the head.
    HeadGaps,
    /// The blank row after each entry.
    EntryGaps,
    /// The text about each entry that is not chosen, and the free last row of the terminal.
    Abouts,
}

/// The rows of a list.
#[derive(Default)]
struct Rows {
    lines: Vec<Line>,
    /// The row of the typed text, when the next character goes there.
    field: Option<usize>,
    /// The first suggestion that shows.
    first: usize,
    /// Some entries are out of view.
    cut: bool,
}

/// How the rows of a terminal are shared.
struct Layout {
    head: Vec<Line>,
    /// How many rows of the body show.
    room: usize,
    /// The blank rows between the body and the list.
    gap: usize,
    rows: Rows,
}

impl Prompt<'_> {
    /// The rows for a terminal of `size`.
    pub(super) fn frame(
        &mut self,
        guide: Option<&Guide>,
        size: (usize, usize),
        back: bool,
    ) -> Frame {
        let (columns, height) = size;
        let body = text::lines(&self.body, columns.min(MEASURE));
        let note = Paragraph::text(&self.note).lines(columns);
        let layout = self.layout(guide, size, body.len(), note.len());
        let room = layout.room;
        let scrolls = body.len() > room;
        self.scroll = self.scroll.min(body.len() - room);
        self.room = room;
        self.first = layout.rows.first;
        let mut lines = layout.head;
        lines.extend(body.into_iter().skip(self.scroll).take(room));
        lines.extend(vec![Line::default(); layout.gap]);
        let field = layout.rows.field.map(|row| lines.len() + row);
        lines.extend(layout.rows.lines);
        if self.note.is_empty() {
            lines.push(self.keys(guide.is_some(), back, scrolls, columns));
        } else {
            lines.extend(note);
        }
        // A terminal that is too short for every row shows the last ones.
        let above = lines.len().saturating_sub(height);
        lines.drain(..above);
        Frame {
            lines,
            cursor: field
                .and_then(|row| row.checked_sub(above))
                .map(|row| (row, 4 + width(self.field(columns)))),
        }
    }

    /// The layout that shows the most of the text with each entry whole, and of two such the one with
    /// more blank rows; the one without the abouts only where it alone shows everything.
    fn layout(
        &self,
        guide: Option<&Guide>,
        size: (usize, usize),
        body: usize,
        note: usize,
    ) -> Layout {
        let share = |without| self.share(guide, size, body, note, without);
        let bare = share(Without::Abouts);
        let best = [Without::Nothing, Without::HeadGaps, Without::EntryGaps]
            .map(share)
            .into_iter()
            .filter(|layout| !layout.rows.cut)
            .reduce(|roomier, next| {
                if next.room > roomier.room {
                    next
                } else {
                    roomier
                }
            });
        match best {
            Some(best) if best.room == body || bare.rows.cut || bare.room < body => best,
            _ => bare,
        }
    }

    /// Share the rows of the terminal between the head, `body` rows of text, the list, and `note`
    /// rows.
    fn share(
        &self,
        guide: Option<&Guide>,
        (columns, height): (usize, usize),
        body: usize,
        note: usize,
        without: Without,
    ) -> Layout {
        let tall = height >= TALL;
        let gaps = tall && without < Without::HeadGaps;
        let head = guide.map_or_else(Vec::new, |guide| guide.head(columns, tall, gaps));
        // The guide's head needs the rows more than the list needs its distance.
        let gap = usize::from(body > 0 && if guide.is_some() { gaps } else { tall });
        let fixed = head.len() + gap + note;
        let free = usize::from(without < Without::Abouts);
        let list = self.rows(columns, usize::MAX, without).lines.len();
        // Above a long list, the head and the text take two thirds of the terminal, less the two
        // blank rows that the head gave up for the list.
        let top = (height * 2 / 3).min(height.saturating_sub(LIST));
        let given = if tall && !gaps { 2 } else { 0 };
        let least = top.saturating_sub(head.len() + given).max(1);
        let room = height.saturating_sub(1 + fixed + list).max(least).min(body);
        let left = height.saturating_sub(free + fixed + room);
        Layout {
            head,
            room,
            gap,
            rows: self.rows(columns, left, without),
        }
    }

    /// The rows of the list, in `height` rows where they fit.
    fn rows(&self, columns: usize, height: usize, without: Without) -> Rows {
        let marker = if self.typing() { ">" } else { " " };
        let field = Line::new(Tone::Plain, format!("  {marker} {}", self.field(columns)));
        match self.list {
            List::Text { suggestions, .. } => {
                let mut rows = self.suggestions(suggestions.len(), height.saturating_sub(2));
                rows.lines.insert(0, field);
                rows.lines.push(Line::default());
                rows.field = Some(0);
                rows
            }
            List::Pick { entries, .. } if self.typed.is_empty() => {
                self.entries(entries, columns, height, without)
            }
            List::Pick { entries, .. } | List::Name { existing: entries } => {
                let height = height.saturating_sub(2);
                let mut rows = self.entries(entries, columns, height, without);
                rows.field = self.typing().then_some(rows.lines.len());
                rows.lines.extend([field, Line::default()]);
                rows
            }
        }
    }

    /// The end of the typed text that fits its row.
    fn field(&self, columns: usize) -> &str {
        tail(&self.typed, columns.saturating_sub(5))
    }

    fn suggestions(&self, count: usize, height: usize) -> Rows {
        let wanted = count.min(SUGGESTIONS);
        let room = height.max(1).min(wanted);
        let shown = self.shown();
        let range = window(&vec![1; shown.len()], self.first, self.at, room);
        let first = range.start;
        let mut lines: Vec<Line> = range
            .map(|index| {
                let (tone, marker) = if index == self.at {
                    (Tone::Chosen, "›")
                } else {
                    (Tone::Plain, " ")
                };
                let default = match self.list {
                    List::Text { default, .. } if default.as_deref() == Some(shown[index]) => {
                        " (default)"
                    }
                    _ => "",
                };
                Line::new(tone, format!("    {marker} {}{default}", shown[index]))
            })
            .collect();
        if lines.is_empty() && wanted > 0 {
            lines.push(Line::new(Tone::Plain, "      No match"));
        }
        // The rows stay in place while the list narrows.
        lines.resize(room, Line::default());
        Rows {
            lines,
            first,
            cut: room < wanted,
            ..Rows::default()
        }
    }

    fn entries(&self, entries: &[Entry], columns: usize, height: usize, without: Without) -> Rows {
        let mut blocks: Vec<Vec<Line>> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| self.entry(index, entry, columns, without))
            .collect();
        let cut = blocks.iter().map(Vec::len).sum::<usize>() > height;
        // A row below a list that is cut counts its entries.
        let counted = cut && height > 1;
        let room = height.saturating_sub(usize::from(counted)).max(1);
        for block in &mut blocks {
            if block.len() > room {
                block.truncate(room);
                if room > 1 {
                    block[room - 1] = Line::new(Tone::Plain, "      …");
                }
            }
        }
        let heights: Vec<usize> = blocks.iter().map(Vec::len).collect();
        let at = if self.at < entries.len() { self.at } else { 0 };
        let range = window(&heights, 0, at, room);
        let mut lines: Vec<Line> = blocks.drain(range.clone()).flatten().collect();
        if counted {
            let text = format!("  {}-{} of {}", range.start + 1, range.end, entries.len());
            lines.push(Line::new(Tone::Muted, text));
        }
        Rows {
            lines,
            cut,
            ..Rows::default()
        }
    }

    fn entry(&self, index: usize, entry: &Entry, columns: usize, without: Without) -> Vec<Line> {
        let chosen = self.at == index && !self.typing();
        let label = if let List::Pick {
            start, numbered, ..
        } = self.list
        {
            let (tone, lead) = if chosen {
                (Tone::Chosen, "  > ")
            } else {
                (self.rest, "    ")
            };
            let mut label = entry.label.clone();
            if *numbered {
                label.insert_str(0, &format!("[{}] ", index + 1));
            }
            if matches!(start, Start::Default(default) | Start::Safe(default) if *default == index)
            {
                label.push_str(" (default)");
            }
            Paragraph::new((tone, lead), (tone, &label))
        } else {
            let lead = if chosen {
                (Tone::Chosen, "  > ✓ ")
            } else {
                (Tone::Found, "    ✓ ")
            };
            Paragraph::new(lead, (Tone::Chosen, &entry.label))
        };
        let mut lines = label.lines(columns);
        if !entry.about.is_empty() && (without < Without::Abouts || chosen) {
            let about = Paragraph::new((Tone::Plain, "      "), (self.rest, &entry.about));
            lines.extend(about.lines(columns));
        }
        if without < Without::EntryGaps {
            lines.push(Line::default());
        }
        lines
    }

    /// The keys that work now, without what they do where the terminal is narrow.
    fn keys(&self, guided: bool, back: bool, scrolls: bool, columns: usize) -> Line {
        let mut keys = match self.list {
            List::Name { existing } if !existing.is_empty() => vec![
                ("↑↓", "edit existing"),
                ("Type", "a new name"),
                ("Enter", ""),
            ],
            List::Text { suggestions, .. } if !suggestions.is_empty() => vec![
                ("Type", "to filter"),
                ("↑↓", "choose"),
                ("Tab/Enter", "pick"),
            ],
            list => {
                let mut keys = Vec::new();
                if let List::Pick { .. } = list {
                    keys.push(("↑↓", "choose"));
                }
                if guided {
                    keys.extend([("←→", "questions"), ("Tab", "sections"), ("Enter", "")]);
                } else {
                    keys.push(("Enter", "confirm"));
                }
                keys
            }
        };
        keys.extend([
            ("Esc", if back { "back" } else { "exit" }),
            ("Ctrl+C", "exit"),
        ]);
        if scrolls {
            keys.push(("PgUp/Dn", "scroll"));
        }
        let row = |bare: usize, gap: &str| {
            let shown = keys.iter().enumerate().map(|(index, (key, does))| {
                if does.is_empty() || index < bare {
                    key.to_string()
                } else {
                    format!("{key} {does}")
                }
            });
            format!("  {}", shown.collect::<Vec<_>>().join(gap))
        };
        // Each try is shorter: one more key without its words, and last a single space between keys.
        let tries = (0..=keys.len()).map(|bare| (bare, "  "));
        let mut text = String::new();
        for (bare, gap) in tries.chain([(keys.len(), " ")]) {
            text = row(bare, gap);
            if width(&text) < columns {
                break;
            }
        }
        Line::new(Tone::Muted, text)
    }
}

/// The items to show of a list whose item `index` takes `heights[index]` of the `room`: from `first`
/// on, moved as little as shows the item `at` whole.
fn window(heights: &[usize], first: usize, at: usize, room: usize) -> Range<usize> {
    if heights.is_empty() {
        return 0..0;
    }
    let fits = |range: Range<usize>| heights[range].iter().sum::<usize>() <= room;
    let mut start = first.min(at);
    while start < at && !fits(start..at + 1) {
        start += 1;
    }
    let mut end = at + 1;
    while end < heights.len() && fits(start..end + 1) {
        end += 1;
    }
    while start > 0 && fits(start - 1..end) {
        start -= 1;
    }
    start..end
}
