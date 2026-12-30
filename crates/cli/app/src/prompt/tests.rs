use std::cell::RefCell;

use super::screen::{Key, read_key};
use super::*;

/// What `ask` returns for `keys` on a scripted terminal, and what it wrote.
fn typed<T>(keys: &[u8], ask: impl FnOnce(&mut Terminal<'_>) -> T) -> (T, String) {
    let (mut input, mut output) = (keys, Vec::new());
    let result = ask(&mut Terminal::scripted(&mut input, &mut output, (80, 24)));
    (result, String::from_utf8(output).unwrap())
}

/// The screen after `output`.
fn shown(output: &str) -> vt100::Parser {
    let mut parser = vt100::Parser::new(24, 80, 0);
    let lines = output.replace("\r\n", "\n").replace('\n', "\r\n");
    parser.process(lines.as_bytes());
    parser
}

fn entries(labels: &[&str]) -> Vec<Entry> {
    labels.iter().map(|label| Entry::new(label)).collect()
}

#[test]
fn a_pick_takes_the_chosen_entry_or_the_one_that_is_typed() {
    for (keys, start, expected) in [
        ("\r", Start::First, 0),
        ("\n", Start::Unset, 0),
        ("\r", Start::Default(1), 1),
        ("\x1b[B\r", Start::Default(1), 2),
        ("\x1b[A\r", Start::First, 2),
        ("\x1b[B\x1b[B\x1b[B\r", Start::First, 0),
        ("\x1bOA\r", Start::First, 2),
        ("\x1b[1;5B\r", Start::First, 1),
        ("\x1b[C\x1b[D\t\x1b[Z\x01\r", Start::First, 0),
        ("3\r", Start::First, 2),
        ("12\x7f\r", Start::Default(2), 0),
        ("02\r", Start::First, 1),
        ("\x1b[B \r", Start::Default(0), 0),
        ("3\x1b[B\r", Start::First, 1),
        ("third\r", Start::First, 2),
        ("YES\r", Start::First, 1),
        ("4\r\r", Start::Default(1), 1),
        ("0\rx\r2\r", Start::First, 1),
        ("\x1b[A9\r\r", Start::Default(1), 1),
        (" \r", Start::Default(1), 1),
    ] {
        let labels = vec![
            Entry::new("first"),
            Entry::new("second").words(&["y", "yes"]),
            Entry::new("third"),
        ];
        let ask =
            |terminal: &mut Terminal<'_>| terminal.choose(Question::new("Which?"), labels, start);
        assert_eq!(
            typed(keys.as_bytes(), ask).0.unwrap(),
            expected,
            "{keys:?} {start:?}"
        );
    }
}

#[test]
fn a_name_is_new_unless_the_arrows_choose_an_existing_one() {
    for (keys, expected) in [
        ("\x1b[A\r", Name::Existing(1)),
        ("\x1b[A\x1b[A\r", Name::Existing(0)),
        ("\x1b[B\r", Name::Existing(0)),
        ("new\x1b[A\x1b[B\r", Name::New("new".into())),
        ("2\r", Name::New("2".into())),
        ("work\r", Name::New("work".into())),
        ("\x1b[Aother\r", Name::New("other".into())),
        ("東京\x7f\r", Name::New("東".into())),
        // some terminals send Ctrl+H for Backspace
        ("ab\x08\r", Name::New("a".into())),
        ("bad\rgood\r", Name::New("good".into())),
    ] {
        let check = |name: &str| {
            if name == "bad" {
                Err("No.".into())
            } else {
                Ok(())
            }
        };
        let existing = entries(&["personal", "work"]);
        let ask =
            |terminal: &mut Terminal<'_>| terminal.name(Question::new("Name?"), existing, &check);
        assert_eq!(typed(keys.as_bytes(), ask).0.unwrap(), expected, "{keys:?}");
    }
}

#[test]
fn a_refused_name_asks_for_another_one_and_does_not_choose_the_saved_answer() {
    let existing = entries(&["personal", "work"]);
    let saved = Answer::entry(&existing, 0);
    let list = List::Name { existing };
    let mut prompt = Prompt::new(&list, Some(saved), Vec::new(), Tone::Plain);
    prompt.press(Key::Up);
    assert_eq!(prompt.press(Key::Enter), Press::Answer(Answer::text("")));
    prompt.refuse("No name.");
    assert_eq!(prompt.note, "No name.");
    assert_eq!(prompt.press(Key::Enter), Press::Answer(Answer::text("")));
    assert_eq!(prompt.note, "", "the next key takes the reason away");
}

#[test]
fn a_text_is_typed_or_is_one_of_the_suggestions_that_hold_it() {
    let regions = ["us-east-1", "us-west-2", "eu-west-1", "eu-west-3"];
    for (keys, suggestions, default, expected) in [
        ("us-east-2\x7f1\r", &[][..], None, "us-east-1"),
        (" padded \r", &[], None, "padded"),
        ("\r", &[], Some("kept"), "kept"),
        ("\rno\ryes\r", &[], None, "yes"),
        // Bytes that are no UTF-8, and a control character, are no text.
        ("a\u{85}b\r", &[], None, "ab"),
        ("\r", &regions, Some("us-west-2"), "us-west-2"),
        ("\r", &regions, None, "us-east-1"),
        ("EU\r", &regions, Some("us-west-2"), "eu-west-1"),
        ("eu\t", &regions, Some("us-west-2"), "eu-west-1"),
        ("eu\x1b[B\r", &regions, None, "eu-west-3"),
        ("west-\x1b[A\r", &regions, None, "eu-west-3"),
        ("eu-wx\x7f\r", &regions, None, "eu-west-1"),
        // The first Enter only says that the text is not on the list.
        ("us-west-9\r\x7f2\r", &regions, None, "us-west-2"),
        ("us-west-9\r\r", &regions, None, "us-west-9"),
        ("us-west-9\r\x1b[B\r", &regions, None, "us-west-9"),
        ("us-west-9\rx\x7f\r\x7f\r", &regions, None, "us-west-2"),
    ] {
        let check = |text: &str| match text {
            "" | "no" => Err("Not that.".to_string()),
            _ => Ok(()),
        };
        let suggestions = suggestions.iter().map(|text| text.to_string()).collect();
        let ask = |terminal: &mut Terminal<'_>| {
            terminal.text(Question::new("Region?"), suggestions, default, &check)
        };
        assert_eq!(typed(keys.as_bytes(), ask).0.unwrap(), expected, "{keys:?}");
    }
}

#[test]
fn bytes_that_are_no_text_are_no_key_and_take_none_with_them() {
    let mut input = b"\xc3\rA\xffB\xe6\x9d\xb1\xf0\x9f\x7f\xc2\x85".as_slice();
    let mut keys = Vec::new();
    while let Ok(key) = read_key(&mut input, None)
        && key != Key::Exit
    {
        keys.push(key);
    }
    let expected = [
        Key::Other,
        Key::Enter,
        Key::Char('A'),
        Key::Other,
        Key::Char('B'),
        Key::Char('東'),
        Key::Other,
        Key::Backspace,
        Key::Other,
    ];
    assert_eq!(keys, expected);
}

#[test]
fn escape_leaves_a_question_and_an_interrupt_or_the_end_of_the_input_stops() {
    for (keys, leaves) in [
        (b"\x1b".as_slice(), true),
        (b"\x1b[", true),
        (b"\x1b1\r", true),
        (b"x\x1b", true),
        (b"\x03\r", false),
        (b"\x04\r", false),
        (b"", false),
    ] {
        let ask = |terminal: &mut Terminal<'_>| {
            terminal.name(Question::new("Name?"), entries(&["work"]), &|_| Ok(()))
        };
        let (result, output) = typed(keys, ask);
        match result {
            Err(Error::StarterAborted { question }) => assert!(leaves && question == "Name?"),
            Err(Error::Interrupted) => assert!(!leaves, "{keys:?}"),
            result => panic!("{keys:?}: {result:?}"),
        }
        let screen = shown(&output);
        assert_eq!(screen.screen().contents().trim(), "box: Name?");
        assert!(!screen.screen().hide_cursor(), "{keys:?}");
    }
}

#[test]
fn removal_takes_one_answer_and_only_a_yes_removes() {
    // What a menu and a line prompt do with the same bytes.
    for (keys, by_menu, by_line) in [
        ("\r", false, false),
        ("\x1b", false, false),
        ("n\r", false, false),
        ("maybe\r2\r", false, false),
        ("what?\ny\n", false, false),
        ("3\ry\r", false, false),
        ("Remove\r", false, false),
        ("02\r", false, false),
        ("+2\r", false, false),
        ("\x1b[B \r", false, false),
        ("\x1b[B\r", true, false),
        ("2\n", true, false),
        ("Yes\n", true, true),
        ("y\n", true, true),
    ] {
        let (result, output) = typed(keys.as_bytes(), |terminal| terminal.confirm("Remove it?"));
        let (mut input, mut lines) = (keys.as_bytes(), Vec::new());
        let line = Terminal::new(&mut input, &mut lines).confirm("Remove it?");
        for (result, removes) in [(result, by_menu), (line, by_line)] {
            match result {
                Ok(()) => assert!(removes, "{keys:?}"),
                Err(Error::Kept) => assert!(!removes, "{keys:?}"),
                Err(error) => panic!("{keys:?}: {error}"),
            }
        }
        assert!(output.contains("      Cancel without changes."), "{output}");
    }
}

/// The answers of a guided setup with an agent, a region, a policy and a review, for `keys`. Each
/// pass adds what it asked on the terminal, not from an earlier answer.
fn setup(keys: &str) -> (Result<[usize; 3], Error>, Vec<Vec<&'static str>>) {
    let passes = RefCell::new(Vec::new());
    let (mut input, mut output) = (keys.as_bytes(), Vec::new());
    let mut terminal = Terminal::scripted(&mut input, &mut output, (80, 24));
    let result = terminal.guided(Guide::new(true, None), |terminal| {
        passes.borrow_mut().push(Vec::new());
        let mut ask = |stage, question: &'static str, labels: &[&str]| {
            terminal.stage(stage, "demo", false);
            let left = terminal.input.fill_buf().unwrap().len();
            let answer = terminal.pick(question, labels);
            if terminal.input.fill_buf().unwrap().len() < left {
                passes.borrow_mut().last_mut().unwrap().push(question);
            }
            answer
        };
        let agent = ask(Stage::Agent, "agent", &["one", "two"])?;
        let region = ask(Stage::Setup, "region", &["east", "west"])?;
        // The policies depend on the agent.
        let policies = [["open", "shut"], ["mine", "yours"]][agent];
        let policy = ask(Stage::Policy, "policy", &policies)?;
        if ask(Stage::Review, "review", &["save", "change"])? == 0 {
            return Ok([agent, region, policy]);
        }
        terminal.guide().unwrap().review_setup();
        let question = "review".to_string();
        Err(Error::StarterAborted { question })
    });
    assert!(
        terminal.guide().is_none(),
        "the next question is no part of it"
    );
    drop(terminal);
    (result, passes.into_inner())
}

#[test]
fn a_move_asks_the_wanted_question_again_and_takes_the_answers_before_it() {
    // Back with Left and Shift+Tab: the next pass asks from there, with the answer chosen.
    let (answers, passes) = setup("2\r2\r\x1b[D\r\r\r");
    assert_eq!(answers.unwrap(), [1, 1, 0]);
    assert_eq!(
        passes,
        [
            vec!["agent", "region", "policy"],
            vec!["region", "policy", "review"]
        ]
    );
    let (answers, passes) = setup("2\r2\r\x1b[Z\x1b[Z\r\t\x1b[C2\r\r");
    assert_eq!(answers.unwrap(), [1, 1, 1]);
    assert_eq!(passes.len(), 4);
    assert_eq!(
        passes[3],
        ["policy", "review"],
        "Tab goes to the last section reached"
    );
    // A move that has nowhere to go says so, and is no answer.
    let (answers, passes) = setup("\x1b[D\x1b[C\t\x1b[Z2\r\r\r\r");
    assert_eq!(answers.unwrap(), [1, 0, 0]);
    assert_eq!(passes.len(), 1);
    // Esc goes back too, and stops at the first question. An interrupt stops at each one.
    let (answers, passes) = setup("\r\x1bx\x1b");
    assert!(matches!(answers, Err(Error::StarterAborted { .. })));
    assert_eq!(passes, [vec!["agent", "region"], vec!["agent"]]);
    assert!(matches!(setup("\r\r\x03").0, Err(Error::Interrupted)));
}

#[test]
fn a_changed_answer_asks_for_what_comes_after_it() {
    // The agent changes from one to two, so the policy is a new question.
    let (answers, passes) = setup("\r2\r2\x7f\x1b[D\x1b[D2\r\t\r\r\r");
    assert_eq!(answers.unwrap(), [1, 1, 0]);
    assert_eq!(passes[2], ["agent", "region", "policy", "review"]);
}

#[test]
fn a_question_that_is_no_longer_asked_leaves_the_later_answers() {
    let (mut input, mut output) = ("\r\r2\r\x1b[Z2\r\r\r".as_bytes(), Vec::new());
    let mut terminal = Terminal::scripted(&mut input, &mut output, (80, 24));
    let answers = terminal.guided(Guide::new(true, None), |terminal| {
        terminal.stage(Stage::Setup, "demo", false);
        let first = terminal.pick("first", &["with more", "alone"])?;
        if first == 0 {
            terminal.pick("more", &["one", "two"])?;
        }
        let last = terminal.pick("last", &["one", "two"])?;
        terminal.stage(Stage::Policy, "demo", false);
        Ok([first, last, terminal.pick("policy", &["open", "shut"])?])
    });
    assert_eq!(answers.unwrap(), [1, 1, 0]);
}

#[test]
fn a_change_from_the_review_asks_the_setup_again_and_then_a_new_review() {
    let (answers, passes) = setup("2\r2\r2\r2\r\r\r\r");
    assert_eq!(answers.unwrap(), [1, 1, 1]);
    assert_eq!(passes[1], ["region", "policy", "review"]);
}

/// Numbers and texts that look random and are the same in each run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) as usize % limit
    }

    fn text(&mut self, most: usize) -> String {
        const WORDS: [&str; 6] = [
            "word",
            "東京",
            "e\u{301}🤖",
            "\x1b[2J",
            "x",
            "a-word-of-28-letters-and-dashes",
        ];
        let count = self.below(most);
        let words: Vec<&str> = (0..count).map(|_| WORDS[self.below(WORDS.len())]).collect();
        words.join(" ")
    }

    fn entries(&mut self, count: usize) -> Vec<Entry> {
        (0..count)
            .map(|_| Entry::new(&self.text(12)).about(&self.text(30)))
            .collect()
    }

    fn list(&mut self) -> List {
        let count = self.below(20);
        match self.below(3) {
            0 => List::Pick {
                entries: self.entries(count + 1),
                start: Start::First,
                numbered: self.below(2) == 0,
            },
            1 => List::Name {
                existing: self.entries(count),
            },
            _ => List::Text {
                suggestions: (0..count).map(|_| self.text(4)).collect(),
                default: Some(self.text(4)),
            },
        }
    }
}

#[test]
fn a_frame_fits_each_terminal_and_shows_what_enter_takes() {
    let mut dice = Dice(7);
    for _ in 0..150 {
        let list = dice.list();
        let body = (0..dice.below(30))
            .map(|index| match index % 3 {
                0 => Paragraph::warning(&dice.text(40)),
                1 => Paragraph::row(&dice.text(6), 12, &dice.text(40)),
                _ => Paragraph::text(&dice.text(40)),
            })
            .collect();
        let mut prompt = Prompt::new(&list, None, body, Tone::Plain);
        let guide = Guide::new(dice.below(2) == 0, Some("/work/東京".into()));
        let guide = (dice.below(4) > 0).then_some(&guide);
        for _ in 0..8 {
            let size = (2 + dice.below(150), 4 + dice.below(50));
            let frame = prompt.frame(guide, size, false);
            let rows: Vec<String> = frame
                .lines
                .iter()
                .map(|line| line.painted(size.0, false))
                .collect();
            let case = format!("{size:?}: {rows:#?}");
            assert!(rows.len() <= size.1, "{case}");
            assert!(
                rows.iter()
                    .all(|row| text::width(row) < size.0 && !row.contains('\x1b')),
                "{case}"
            );
            if guide.is_some() && size.0 > 30 && size.1 >= 12 {
                let head = rows
                    .iter()
                    .any(|row| row.contains("Create a profile to run"));
                assert!(head, "a long list leaves the head in view: {case}");
            }
            let marked = rows.iter().filter(|row| row.starts_with("  > ")).count();
            assert!(
                marked == 1 || size.0 < 12,
                "one row is what Enter takes: {case}"
            );
            if let Some((row, column)) = frame.cursor
                && size.0 >= 12
            {
                assert!(rows[row].starts_with("  > "), "{case}");
                assert_eq!(column, text::width(&rows[row]), "after the text: {case}");
            }
            let keys = [
                Key::Up,
                Key::Down,
                Key::Down,
                Key::PageDown,
                Key::PageUp,
                Key::Char('東'),
                Key::Char('1'),
                Key::Backspace,
            ];
            prompt.press(keys[dice.below(keys.len())]);
        }
    }
}

/// The policy question below `warnings` warnings, in a guided setup on a terminal of this size.
fn policy_question(warnings: usize, size: (usize, usize)) -> Vec<String> {
    let entry = |label, about| Entry::new(label).about(about);
    let list = List::Pick {
        entries: vec![
            entry("Open", "Any command."),
            entry("Scoped", "What the packs allow."),
            entry("Locked", "Read only."),
        ],
        start: Start::First,
        numbered: true,
    };
    let warning =
        |index| format!("Warning {index} takes a second row on a terminal of 60 columns.");
    let mut body = vec![Paragraph::text("Which policy?"), Paragraph::blank()];
    body.extend((0..warnings).map(|index| Paragraph::warning(&warning(index))));
    let guide = Guide::new(false, None);
    let frame = Prompt::new(&list, None, body, Tone::Plain).frame(Some(&guide), size, false);
    let rows = frame.lines.iter();
    rows.map(|line| line.painted(size.0, false)).collect()
}

#[test]
fn a_short_terminal_hides_no_entry_and_gives_up_blank_rows_before_descriptions() {
    let shows = |rows: &[String], text: &str| rows.iter().any(|row| row.contains(text));
    let blanks = |rows: &[String]| rows.iter().filter(|row| row.is_empty()).count();
    let abouts = ["Any command.", "What the packs allow.", "Read only."];
    for columns in [60, 80, 120] {
        for height in 10..=40 {
            for warnings in [0, 4, 9, 30] {
                let rows = policy_question(warnings, (columns, height));
                let case = format!("{columns}x{height}, {warnings} warnings: {rows:#?}");
                for label in ["[1] Open", "[2] Scoped", "[3] Locked"] {
                    assert!(shows(&rows, label), "{case}");
                }
                assert!(!shows(&rows, " of 3"), "{case}");
                assert!(rows.len() <= height, "{case}");
                let title = rows.iter().position(|row| row == "  Create a new profile");
                assert_eq!(title, Some(usize::from(height >= 12)), "{case}");
            }
        }
    }
    let [tall, compact, short] = [40, 16, 11].map(|height| policy_question(0, (80, height)));
    assert!(blanks(&tall) > blanks(&compact), "{compact:#?}");
    for about in abouts {
        assert!(
            shows(&tall, about) && shows(&compact, about),
            "{compact:#?}"
        );
    }
    assert!(
        shows(&short, abouts[0]) && !shows(&short, abouts[2]),
        "{short:#?}"
    );
    // The warnings scroll in any case, so the descriptions stay.
    let scrolls = policy_question(30, (80, 24));
    assert!(shows(&scrolls, "PgUp/Dn"), "{scrolls:#?}");
    assert!(
        abouts.iter().all(|about| shows(&scrolls, about)),
        "{scrolls:#?}"
    );
    // On a narrow terminal each key still shows, and what Esc does goes last.
    for (warnings, columns, keys) in [
        (
            0,
            60,
            "  ↑↓  ←→  Tab sections  Enter  Esc exit  Ctrl+C exit",
        ),
        (30, 40, "  ↑↓ ←→ Tab Enter Esc Ctrl+C PgUp/Dn"),
    ] {
        let rows = policy_question(warnings, (columns, 24));
        assert_eq!(rows.last().unwrap(), keys);
    }
    // The descriptions make room for the last warnings.
    let warned = policy_question(8, (100, 20));
    assert!(
        shows(&warned, "Warning 7") && !shows(&warned, abouts[2]),
        "{warned:#?}"
    );
}

#[test]
fn a_long_list_counts_its_entries_and_leaves_rows_for_the_text() {
    let labels: Vec<String> = (1..=30).map(|index| format!("entry {index}")).collect();
    let list = List::Pick {
        entries: labels.iter().map(|label| Entry::new(label)).collect(),
        start: Start::Default(29),
        numbered: false,
    };
    let body = (0..20).map(|index| Paragraph::text(&format!("row {index}")));
    let mut prompt = Prompt::new(&list, None, body.collect(), Tone::Plain);
    let frame = prompt.frame(None, (80, 16), false);
    let rows: Vec<String> = frame
        .lines
        .iter()
        .map(|line| line.painted(80, false))
        .collect();
    let list = [
        "    entry 26",
        "    entry 27",
        "    entry 28",
        "    entry 29",
        "  > entry 30 (default)",
        "  26-30 of 30",
    ];
    assert_eq!(rows[rows.len() - 7..rows.len() - 1], list);
    let text = rows.iter().filter(|row| row.starts_with("  row ")).count();
    assert_eq!(text, 8, "{rows:#?}");
}

#[test]
fn the_suggestions_stay_in_place_under_the_typed_text() {
    let regions = ["us-east-1", "us-west-2", "eu-west-1"].map(str::to_string);
    let list = List::Text {
        suggestions: regions.to_vec(),
        default: Some("us-west-2".to_string()),
    };
    let mut prompt = Prompt::new(&list, None, Vec::new(), Tone::Plain);
    let mut rows = |typed: &str| -> Vec<String> {
        for character in typed.chars() {
            prompt.press(Key::Char(character));
        }
        let lines = prompt.frame(None, (80, 24), false).lines;
        lines[..5]
            .iter()
            .map(|line| line.painted(80, false))
            .collect()
    };
    let all = [
        "  > ",
        "      us-east-1",
        "    › us-west-2 (default)",
        "      eu-west-1",
        "",
    ];
    assert_eq!(rows(""), all);
    assert_eq!(rows("eu"), ["  > eu", "    › eu-west-1", "", "", ""]);
    assert_eq!(rows("x"), ["  > eux", "      No match", "", "", ""]);
}

#[test]
fn the_suggestions_scroll_only_when_the_chosen_one_leaves_the_view() {
    let suggestions = (1..=6).map(|index| format!("region {index}")).collect();
    let list = List::Text {
        suggestions,
        default: None,
    };
    let mut prompt = Prompt::new(&list, None, Vec::new(), Tone::Plain);
    let mut view = |key| {
        prompt.press(key);
        let lines = prompt.frame(None, (80, 24), false).lines;
        let row = |line: &Line| line.painted(80, false).trim().to_string();
        (row(&lines[1]), row(&lines[4]))
    };
    let at = |first: &str, last: &str| (first.to_string(), last.to_string());
    for _ in 0..3 {
        view(Key::Down);
    }
    assert_eq!(view(Key::Down), at("region 2", "› region 5"));
    assert_eq!(view(Key::Up), at("region 2", "region 5"));
}

#[test]
fn each_row_of_a_long_text_can_be_read_and_the_list_stays() {
    let entries = entries(&["Back", "Exit"]);
    let list = List::Pick {
        entries,
        start: Start::First,
        numbered: false,
    };
    for size in [(40, 8), (80, 24), (120, 50)] {
        let body = (0..100)
            .map(|index| Paragraph::text(&format!("row {index:03}")))
            .collect();
        let mut prompt = Prompt::new(&list, None, body, Tone::Plain);
        let mut seen = std::collections::BTreeSet::new();
        let mut read = |prompt: &mut Prompt<'_>, key| {
            for _ in 0..100 {
                let frame = prompt.frame(None, size, false);
                let rows: Vec<String> = frame
                    .lines
                    .iter()
                    .map(|line| line.painted(80, false))
                    .collect();
                let back = rows.iter().position(|row| row == "  > Back").unwrap();
                // the text needs the blank row between the two
                assert_eq!(rows[back + 1], "    Exit", "{rows:?}");
                assert!(size.1 < 12 || rows[back - 1].is_empty(), "{rows:?}");
                seen.extend(rows.into_iter().filter(|row| row.contains("row ")));
                prompt.press(key);
            }
            seen.len()
        };
        prompt.frame(None, size, false);
        prompt.press(Key::PageDown);
        assert_eq!(prompt.scroll, prompt.room - 1, "one row stays in view");
        prompt.press(Key::PageUp);
        assert_eq!(read(&mut prompt, Key::PageDown), 100, "{size:?}");
        read(&mut prompt, Key::PageUp);
        assert_eq!(prompt.scroll, 0);
    }
}

#[test]
fn a_label_and_its_value_wrap_in_their_own_columns() {
    let value =
        "@box/claude, @box/bedrock, a long value with 東京 and e\u{301}, @box/node, @box/npm";
    for (columns, label, column) in [
        (24, "Packs", 12),
        (24, "claude.instructions", 12),
        (80, "Packs", 14),
        (120, "claude.instructions", 23),
    ] {
        let (mut labels, mut values) = (String::new(), String::new());
        for line in Paragraph::row(label, 10, value).lines(columns) {
            let row = line.painted(columns, false);
            assert_eq!(row, line.painted(usize::MAX, false), "nothing is cut");
            labels.push_str(row[..column].trim());
            values.push_str(&row[column..]);
        }
        let joined = |text: &str| text.split_whitespace().collect::<String>();
        assert_eq!((labels.as_str(), joined(&values)), (label, joined(value)));
    }
}

#[test]
fn a_new_frame_rewrites_only_what_changed_and_starts_below_after_a_resize() {
    let frame = |rows: &[&str]| frame::Frame {
        lines: rows
            .iter()
            .map(|row| Line::new(Tone::Plain, *row))
            .collect(),
        cursor: None,
    };
    let mut screen = Screen::default();
    let mut draw = |rows: &[&str], size| {
        let mut output = Vec::new();
        screen
            .draw(&mut output, &frame(rows), size, false, false)
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        let hidden = text.starts_with("\x1b[?25l") && !text.contains("\x1b[?25h");
        assert!(hidden, "no cursor runs over the rows: {text:?}");
        text
    };
    let first = draw(&["title", "old", "last"], (80, 24));
    let second = draw(&["title", "new"], (80, 24));
    assert!(!second.contains("title"), "{second:?}");
    let mut parser = shown(&format!("shell\r\n{first}{second}"));
    assert_eq!(parser.screen().contents(), "shell\ntitle\nnew");
    assert_eq!(
        parser.screen().cursor_position(),
        (3, 0),
        "no row is given back"
    );
    parser.process(draw(&["title", "new"], (60, 24)).as_bytes());
    assert_eq!(
        parser.screen().contents(),
        "shell\ntitle\nnew\n\ntitle\nnew"
    );
}

#[test]
fn text_from_a_pack_or_the_host_controls_no_terminal() {
    let evil = "a\x1b]0;title\x07b\x1b[2J\u{9b}2Jc";
    let entry = || vec![Entry::new(evil).about(evil), Entry::new("other")];
    let question = || Question::new(evil).with([Paragraph::warning(evil)]);
    for draws in [false, true] {
        let (mut input, mut output) = (b"\n\n\nname\n\n".as_slice(), Vec::new());
        let mut terminal = if draws {
            Terminal::scripted(&mut input, &mut output, (80, 40))
        } else {
            Terminal::new(&mut input, &mut output)
        };
        let ok = &|_: &str| Ok(());
        let suggestions = vec![evil.to_string()];
        terminal
            .choose(question(), entry(), Start::Default(0))
            .unwrap();
        terminal
            .text(question(), Vec::new(), Some(evil), ok)
            .unwrap();
        terminal
            .text(question(), suggestions, Some(evil), ok)
            .unwrap();
        terminal.name(question(), entry(), ok).unwrap();
        terminal.confirm(evil).unwrap_err();
        let output = String::from_utf8(output).unwrap();
        assert!(
            !output.contains("\x1b]") && !output.contains("\x1b[2J"),
            "{output:?}"
        );
        assert!(!output.contains(['\x07', '\u{9b}']), "{output:?}");
        assert!(draws || !output.contains('\x1b'), "{output:?}");
    }
}

#[test]
fn what_is_not_chosen_is_gray_but_not_in_a_setup_after_the_agent() {
    let shown = |color, stage: Option<Stage>| {
        let (mut input, mut output) = (b"\r".as_slice(), Vec::new());
        let mut terminal = Terminal::scripted(&mut input, &mut output, (80, 24));
        terminal.color = color;
        let question = Question::new("Which?").with([
            Paragraph::warning("Careful."),
            Paragraph::command("Then:", "box run"),
        ]);
        let entries = entries(&["one", "two"]);
        match stage {
            None => terminal.page(question, &["one", "two"]),
            Some(stage) => terminal.guided(Guide::new(true, None), |terminal| {
                terminal.stage(stage, "demo", false);
                terminal.choose(question.clone(), entries.clone(), Start::First)
            }),
        }
        .unwrap();
        String::from_utf8(output).unwrap()
    };
    let page = shown(true, None);
    assert!(page.contains("\x1b[90mtwo\x1b[0m"), "{page:?}");
    assert!(page.starts_with("\x1b[?25l\r\x1b[H\x1b[J"), "{page:?}");
    assert!(page.contains("\x1b[33m  ! \x1b[0mCareful."), "{page:?}");
    let command = "  Then: \x1b[38;2;74;222;128mbox run\x1b[0m";
    assert!(page.contains(command), "{page:?}");
    assert!(shown(true, Some(Stage::Agent)).contains("\x1b[90m[2] two\x1b[0m"));
    let setup = shown(true, Some(Stage::Setup));
    assert!(setup.contains("\x1b[2K    [2] two"), "{setup:?}");
    assert!(
        setup.contains("\x1b[1;38;2;74;222;128m[1] one\x1b[0m"),
        "{setup:?}"
    );
    let plain = shown(false, Some(Stage::Setup));
    assert!(plain.contains("\x1b[2K  > [1] one"), "{plain:?}");
}

#[test]
fn a_terminal_that_fails_stops_the_question() {
    struct Failing;
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("no terminal"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut input = b"\r".as_slice();
    let error = Terminal::scripted(&mut input, &mut Failing, (80, 24))
        .page(Question::new("Which?"), &["one"])
        .unwrap_err();
    assert!(error.to_string().contains("no terminal"), "{error}");
    assert_eq!(input, b"\r", "no key answers a question that does not show");
}

#[test]
fn a_question_of_several_lines_stays_above_its_answer() {
    let question = "A box could write these files:\n  a.toml\n\nRun anyway?";
    let (answer, output) = typed(b"\x1b[B\r", |terminal| {
        terminal.pick(question, &["Stop", "Run"])
    });
    assert_eq!(answer.unwrap(), 1);
    assert_eq!(
        shown(&output).screen().contents().trim_end(),
        "\n  box: A box could write these files:\n\n    a.toml\n\n  Run anyway?\n\n  › Run"
    );
    assert!(output.ends_with("  › Run\n\n"), "{output:?}");
    let printed = output.matches("Run anyway?").count();
    assert_eq!(printed, 1, "the menu below it does not repeat it");
    let (mut input, mut output) = (b"3\n2\n".as_slice(), Vec::new());
    let answer = Terminal::new(&mut input, &mut output).pick(question, &["Stop", "Run"]);
    assert_eq!(answer.unwrap(), 1);
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "A box could write these files:\n\n    a.toml\n\n  Run anyway?\n\n  1. Stop\n  2. Run\n\
         > [1] Type a number from 1 to 2.\n> [1] "
    );
}

#[test]
fn a_terminal_without_keys_reads_the_same_answers_from_lines() {
    let line = |keys: &str, back: bool| {
        let (mut input, mut output) = (keys.as_bytes(), Vec::new());
        let mut terminal = Terminal::new(&mut input, &mut output);
        terminal.back = back;
        terminal.name(Question::new("Name?"), entries(&["work"]), &|_| Ok(()))
    };
    assert_eq!(line(" work \n", false).unwrap(), Name::Existing(0));
    assert_eq!(line("back\n", false).unwrap(), Name::New("back".into()));
    for (keys, back) in [("back\n", true), ("\x1b\n", false)] {
        assert!(
            matches!(line(keys, back), Err(Error::StarterAborted { .. })),
            "{keys:?}"
        );
    }
    for keys in ["", "\x03\n", "\x04\n"] {
        assert!(
            matches!(line(keys, false), Err(Error::Interrupted)),
            "{keys:?}"
        );
    }
}
