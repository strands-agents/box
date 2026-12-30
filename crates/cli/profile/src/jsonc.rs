//! JSON with comments and trailing commas, as many agents read their settings.

/// `text` as plain JSON, with each comment and trailing comma as spaces, so that an error keeps its
/// line and column. What VS Code's `jsonc-parser` refuses stays no JSON.
pub(crate) fn to_json(text: &str) -> String {
    let mut rest = text;
    let mut json = String::with_capacity(rest.len());
    // the last comma, while only white space and comments follow it
    let mut comma = None;
    let mut before = '{';
    while let Some(first) = rest.chars().next() {
        let comment = match rest.get(..2) {
            Some("//") => Some(rest.find(['\n', '\r']).unwrap_or(rest.len())),
            Some("/*") => match rest[2..].find("*/") {
                Some(end) => Some(end + 4),
                // no JSON, so nothing after it counts
                None => return json + rest,
            },
            _ => None,
        };
        let length = comment.unwrap_or_else(|| match first {
            '"' => string_length(rest),
            _ => first.len_utf8(),
        });
        let part = &rest[..length];
        rest = &rest[length..];
        if comment.is_some() || first.is_ascii_whitespace() {
            json.extend(part.bytes().map(|byte| match byte {
                b'\n' | b'\r' => char::from(byte),
                _ => ' ',
            }));
            continue;
        }
        match first {
            ',' if !matches!(before, '{' | '[' | ':' | ',') => comma = Some(json.len()),
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    json.replace_range(at..=at, " ");
                }
            }
            _ => comma = None,
        }
        before = first;
        json.push_str(part);
    }
    json
}

/// The length of the string that `text` starts with, its quotes included.
fn string_length(text: &str) -> usize {
    let mut escaped = true;
    let end = text.bytes().position(|byte| {
        let ends = byte == b'"' && !escaped;
        escaped = byte == b'\\' && !escaped;
        ends
    });
    end.map_or(text.len(), |end| end + 1)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn parsed(text: &str) -> serde_json::Result<Value> {
        serde_json::from_str(&super::to_json(text))
    }

    #[test]
    fn comments_and_trailing_commas_go_and_strings_stay() {
        let text = "{\n  // \"quotes\" and /* a block */\n  \"url\": \"https://a.example/x//y\", /* a\n \
                    block */\n  \"//k\": \"/* text */ // text\",\n  \"escaped\": \"a\\\"//b\\\\\",\n  \
                    \"list\": [1, 2, /* last */ ],\r\n  \"tail\": {\"a\": 1,} // end\r}";
        assert_eq!(
            parsed(text).expect("JSON"),
            json!({
                "url": "https://a.example/x//y",
                "//k": "/* text */ // text",
                "escaped": "a\"//b\\",
                "list": [1, 2],
                "tail": {"a": 1}
            })
        );
    }

    #[test]
    fn what_jsonc_parser_refuses_stays_refused() {
        for text in [
            "{\"a\": 1} /* no end",
            "{\"a\": \"no end}",
            "[,]",
            "[1,,]",
            "{\"a\":,}",
            "{\"a\": 1 / 2}",
            "{\"a\": 1/**/2}",
        ] {
            assert!(parsed(text).is_err(), "{text}");
        }
    }

    #[test]
    fn an_error_names_the_line_and_column_of_the_file() {
        let error =
            parsed("{\n  /* one\n  two */\n  \"a\": /* é */ nope\n}").expect_err("not JSON");
        assert_eq!((error.line(), error.column()), (4, 18));
    }
}
