//! JSON with comments and trailing commas, read as VS Code's `jsonc-parser` reads it.

/// `text` as plain JSON, with each comment and each comma before a closing `}` or `]` blanked
/// outside strings so that an error keeps its line and column, or why `jsonc-parser` would refuse it.
pub(crate) fn to_json(text: &str) -> Result<String, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut json = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    // last comma outside a string, while only white space and comments follow it
    let mut comma: Option<usize> = None;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                json.push(c);
                loop {
                    let next = chars.next().ok_or("a string has no closing quote")?;
                    json.push(next);
                    if next == '\\' {
                        json.push(chars.next().ok_or("a string has no closing quote")?);
                    } else if next == '"' {
                        break;
                    }
                }
                comma = None;
            }
            '/' if chars.peek() == Some(&'/') => {
                json.push(' ');
                // ends at LF or CR, as in jsonc-parser
                while let Some(next) = chars.next_if(|next| !matches!(next, '\n' | '\r')) {
                    blank(&mut json, next);
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                json.push_str("  ");
                let mut star = false;
                loop {
                    let next = chars.next().ok_or("a comment has no closing */")?;
                    blank(&mut json, next);
                    if star && next == '/' {
                        break;
                    }
                    star = next == '*';
                }
            }
            ',' => {
                comma = trails(&json).then_some(json.len());
                json.push(c);
            }
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    json.replace_range(at..=at, " ");
                }
                json.push(c);
            }
            ' ' | '\t' | '\n' | '\r' => json.push(c),
            _ => {
                comma = None;
                json.push(c);
            }
        }
    }
    Ok(json)
}

/// Push the white space that stands in for `c` of a comment: a line end as it is, else a space
/// for each of its bytes.
fn blank(json: &mut String, c: char) {
    if matches!(c, '\n' | '\r') {
        json.push(c);
    } else {
        json.extend(std::iter::repeat_n(' ', c.len_utf8()));
    }
}

/// Whether a comma after `json` may trail: it follows a value, not `[`, `{`, `,`, or `:`.
fn trails(json: &str) -> bool {
    json.trim_end_matches([' ', '\t', '\n', '\r'])
        .chars()
        .next_back()
        .is_some_and(|last| !matches!(last, '[' | '{' | ',' | ':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<serde_json::Value, String> {
        to_json(text)
            .and_then(|json| serde_json::from_str(&json).map_err(|error| error.to_string()))
    }

    #[test]
    fn comments_and_trailing_commas_go_and_strings_stay() {
        let text = "\u{feff}{\n  // a comment with \"quotes\" and /* a block */\n  \"url\": \"https://a.example/x//y\", /* a\n block */\n  \"note\": \"/* not a comment */ // nor this\",\n  \"escaped\": \"a\\\"//b\\\\\",\n  \"list\": [1, 2, /* last */ ],\r\n  \"tail\": {\"a\": 1,} // end\r}";
        assert_eq!(
            parsed(text),
            Ok(serde_json::json!({
                "url": "https://a.example/x//y",
                "note": "/* not a comment */ // nor this",
                "escaped": "a\"//b\\",
                "list": [1, 2],
                "tail": {"a": 1}
            }))
        );
    }

    #[test]
    fn what_jsonc_parser_refuses_stays_refused() {
        for text in [
            "{\"a\": 1} /* no end",
            "{\"a\": \"no end}",
            "[,]",
            "{,}",
            "[1,,]",
            "{\"a\":,}",
            "{\"a\": 1 / 2}",
            "{\"a\": 1/**/2}",
            "{\"a\": tr/* */ue}",
        ] {
            assert!(parsed(text).is_err(), "{text}");
        }
    }

    /// **An error in the file names its own line and column**, past comments of any length.
    #[test]
    fn an_error_names_the_line_and_column_of_the_file() {
        for text in [
            "{\n  /* one\n  two */\n  \"a\": nope\n}",
            "{\n  // é and a comment\n  \"a\": /* é */ nope\n}",
        ] {
            let error = serde_json::from_str::<serde_json::Value>(&to_json(text).expect("JSONC"))
                .expect_err("not JSON");
            let line = text.lines().nth(error.line() - 1).expect("the line");
            let start = line.find("nope").expect("the error is on its line") + 1;
            assert!(
                (start..start + 4).contains(&error.column()),
                "{text:?}: {error}"
            );
        }
    }

    #[test]
    fn a_comment_marker_in_a_key_or_after_an_escape_is_text() {
        assert_eq!(
            parsed("{\"//k\": \"\\\\\", \"/*k*/\": \"\\\"/*\"}"),
            Ok(serde_json::json!({"//k": "\\", "/*k*/": "\"/*"}))
        );
    }
}
