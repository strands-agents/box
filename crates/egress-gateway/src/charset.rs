//! The charset a `Content-Type` names, and whether it is UTF-8.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | Clients and servers differ in where in a `Content-Type` they find a charset, so a name is taken from every place one could find it | [`named_in`] takes what follows the next `=` after every `charset` in the value: a value in quotes up to the quote that closes it, and any other up to the next `;`, or up to a `,` that a second media type follows |
//! | A JSON message is read as UTF-8, so a request that names any other charset for one is not the message that was read | [`is_utf8`] matches `utf-8` and `utf8` alone, as a whole name in any letter case, so a value with anything added to one of them is another charset |

/// Each charset that `content_type`, the value of one `Content-Type` header, names, without
/// quotes or spaces around it, and none where `charset` has no value after it.
pub(crate) fn named_in(content_type: &str) -> impl Iterator<Item = &str> {
    // Every `charset` in the value is read, whatever stands before it, not only one that is a
    // whole parameter name: that can only find one more name to check.
    content_type.char_indices().filter_map(move |(at, _)| {
        let rest = after_the_word(&content_type[at..])?;
        let (before, value) = rest.split_once('=')?;
        if before.contains(';') {
            return None;
        }
        let value = value.trim_ascii_start();
        match value.chars().next().filter(|first| QUOTES.contains(first)) {
            Some(quote) => quoted_name(value, quote),
            None => unquoted_name(value),
        }
    })
}

/// The name a value that does not start with a quote gives: what stands before the next `;`.
fn unquoted_name(value: &str) -> Option<&str> {
    let value = value.split(';').next().unwrap_or(value);
    let name = unquoted(before_a_second_media_type(value));
    (!name.is_empty()).then_some(name)
}

/// The name a value that starts with `quote` gives: what stands between that quote and the one
/// that closes it, whatever it holds, with each `\` and the character after it kept as written.
// A value whose quote is never closed, or with anything but a `;` or a second media type after
// the closing quote, is not one name that every client reads alike. It is kept whole, with its
// opening quote, so it is never taken for no name or for a listed one.
fn quoted_name(value: &str, quote: char) -> Option<&str> {
    let inside = &value[quote.len_utf8()..];
    let Some(end) = closing_quote(inside, quote) else {
        return Some(value.trim_ascii_end());
    };
    let (name, after) = (&inside[..end], &inside[end + quote.len_utf8()..]);
    let after = after.split(';').next().unwrap_or(after);
    let whole = &value[..value.len() - (inside.len() - end - quote.len_utf8() - after.len())];
    let after = after.trim_ascii();
    let name = if after.is_empty() {
        unquoted(name)
    } else {
        match after.strip_prefix(',') {
            Some(more) if !unquoted(name).is_empty() && more.contains('/') => unquoted(name),
            Some(_) => unquoted(whole),
            None => whole.trim_ascii(),
        }
    };
    (!name.is_empty()).then_some(name)
}

/// Where in `inside`, the text after an opening `quote`, the quote that closes it stands. In a
/// value in double quotes a `\` takes the character after it with it, as in a quoted string of
/// RFC 9110.
fn closing_quote(inside: &str, quote: char) -> Option<usize> {
    let mut characters = inside.char_indices();
    while let Some((at, character)) = characters.next() {
        if character == quote {
            return Some(at);
        }
        if character == '\\' && quote == '"' {
            characters.next();
        }
    }
    None
}

/// `value` up to its first `,` where a second media type follows that `,`, and whole otherwise.
// A `,` ends the name only where a second media type follows it, as in two `Content-Type`
// values a server or a proxy joined into one; a `charset` of the second is read on its own. Any
// other value with a `,` is kept whole, and so is not a name read.
fn before_a_second_media_type(value: &str) -> &str {
    match value.split_once(',') {
        Some((name, more)) if !unquoted(name).is_empty() && more.contains('/') => name,
        _ => value,
    }
}

/// `text` without the ASCII whitespace and the quotes around it.
fn unquoted(text: &str) -> &str {
    text.trim_ascii().trim_matches(QUOTES).trim_ascii()
}

/// The quotes around a charset name: the `"` of a quoted value, and the `'` that some servers
/// write and clients drop.
const QUOTES: [char; 2] = ['"', '\''];

/// What follows `charset` at the start of `text`, in any letter case, and with the long s
/// (U+017F) that some clients read as an `s`.
fn after_the_word(text: &str) -> Option<&str> {
    let rest = after_letters(text, "char")?;
    let rest = after_letters(rest, "s").or_else(|| rest.strip_prefix('\u{17f}'))?;
    after_letters(rest, "et")
}

/// What follows `letters` at the start of `text`, in any letter case.
fn after_letters<'a>(text: &'a str, letters: &str) -> Option<&'a str> {
    let start = text.get(..letters.len())?;
    start
        .eq_ignore_ascii_case(letters)
        .then(|| &text[letters.len()..])
}

/// Whether `charset` is a name of UTF-8, `utf-8` or `utf8`, in any letter case, without the
/// ASCII whitespace around it.
#[cfg(any(test, feature = "tls-intercept"))]
pub(crate) fn is_utf8(charset: &str) -> bool {
    let name = charset.trim_ascii();
    name.eq_ignore_ascii_case("utf-8") || name.eq_ignore_ascii_case("utf8")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each charset a `Content-Type` value names is found, wherever it stands and however it is
    /// spelled.
    #[test]
    fn each_charset_parameter_is_named() {
        for (content_type, names) in [
            ("application/json", &[][..]),
            ("application/json; charset=utf-8", &["utf-8"]),
            ("application/json;charset=UTF-16", &["UTF-16"]),
            ("text/plain; CHARSET = \"utf-16le\" ", &["utf-16le"]),
            ("text/plain; charset=\" utf-32 \"", &["utf-32"]),
            ("text/plain; format=flowed; charset=utf-7", &["utf-7"]),
            (
                "text/plain; charset=utf-8; charset=utf-16",
                &["utf-8", "utf-16"],
            ),
            ("text/plain; charset*=utf-16''x", &["utf-16''x"]),
            ("text/plain; charset *=utf-16''x", &["utf-16''x"]),
            (
                "text/plain; charset*=iso-8859-1'en'utf-16",
                &["iso-8859-1'en'utf-16"],
            ),
            // A name with a quote or another character around it, as some clients accept.
            ("text/plain; \"charset\"=utf-16", &["utf-16"]),
            ("text/plain; 'charset'=utf-16", &["utf-16"]),
            ("text/plain;\u{fffd}charset=utf-16", &["utf-16"]),
            ("text/plain; charset\u{fffd}=utf-16", &["utf-16"]),
            ("text/plain; charset=utf-8\u{fffd}", &["utf-8\u{fffd}"]),
            ("text/plain; charset*0=utf-16", &["utf-16"]),
            ("text/plain; CHARSET*0*=utf-; charset*1=16", &["utf-", "16"]),
            (
                "multipart/mixed; boundary=\"a;charset=utf-16\"",
                &["utf-16"],
            ),
            ("text/plain; charset=", &[]),
            ("text/plain; charset=\"\"", &[]),
            ("text/plain; charset", &[]),
            // A value with no media type.
            ("charset=utf-16", &["utf-16"]),
            ("text/plain; xcharset=utf-16", &["utf-16"]),
            ("text/plain; charset2=utf-16", &["utf-16"]),
            ("text/plain; char=utf-16", &[]),
            ("text/plain; boundary=charset", &[]),
            ("text/plain; boundary=charset; x=utf-16", &[]),
            // A `charset` that is not the start of a parameter.
            ("text/plain; x=charset=utf-16", &["utf-16"]),
            ("text/plain; x=1 charset=utf-16", &["utf-16"]),
            ("text/plain; x=1,charset=utf-16", &["utf-16"]),
            ("a=b charset=utf-16", &["utf-16"]),
            ("text/plain; x=1 CharSet=utf-16", &["utf-16"]),
            // A long s in place of the `s`, in either letter case of the rest.
            ("text/plain; char\u{17f}et=utf-16", &["utf-16"]),
            ("text/plain; CHAR\u{17f}ET=utf-16", &["utf-16"]),
            ("text/plain; char\u{17f}\u{17f}et=utf-16", &[]),
            ("text/plain; \u{e9}charset\u{e9}=utf-16", &["utf-16"]),
            ("char", &[]),
            // Only ASCII whitespace around a name is dropped.
            ("text/plain; charset=\t utf-16 \r\n", &["utf-16"]),
            ("text/plain; charset=utf-8\u{a0}", &["utf-8\u{a0}"]),
            ("application/octet-stream; charset=binary", &["binary"]),
            ("text/plain; chars", &[]),
            // Two values joined into one with a `,`.
            (
                "text/plain; charset=utf-8, text/plain; charset=utf-16",
                &["utf-8", "utf-16"],
            ),
            (
                "application/json; charset=utf-8, application/json; charset=utf-8",
                &["utf-8", "utf-8"],
            ),
            ("text/plain; charset=utf-16, text/plain", &["utf-16"]),
            // A `,` with no second media type after it, or no name before it, stays in the name.
            ("text/plain; charset=utf-16,utf-8", &["utf-16,utf-8"]),
            ("text/plain; charset=utf-8,utf-16", &["utf-8,utf-16"]),
            ("text/plain; charset=utf-8, utf-16", &["utf-8, utf-16"]),
            ("text/plain; charset=\"utf-16, x\"", &["utf-16, x"]),
            ("text/plain; charset=utf-8,", &["utf-8,"]),
            ("text/plain; charset=,utf-16", &[",utf-16"]),
            ("text/plain; charset=, text/plain", &[", text/plain"]),
            ("text/plain; charset=\"\", text/plain", &[", text/plain"]),
            ("text/plain; charset=,", &[","]),
            ("text/plain; charset=utf-8, text/plain", &["utf-8"]),
            // A name in single quotes.
            ("text/plain; charset='utf-8'", &["utf-8"]),
            ("text/plain; charset='UTF-16'", &["UTF-16"]),
            ("text/plain; charset= ' utf-16 ' ", &["utf-16"]),
            ("text/plain; charset=\"'utf-16'\"", &["utf-16"]),
            (
                "text/plain; charset=charset=utf-16",
                &["charset=utf-16", "utf-16"],
            ),
            // A quoted value is read to its closing quote, whatever stands inside it.
            ("application/json; charset=\";utf-7\"", &[";utf-7"]),
            ("application/json; charset=\"utf-8;x\"", &["utf-8;x"]),
            ("application/json; charset=\"utf-8; q=1\"", &["utf-8; q=1"]),
            ("application/json; charset = \";\" ; x=1", &[";"]),
            ("application/json; charset=';utf-7'", &[";utf-7"]),
            ("application/json; charset='utf-8;x'; y=2", &["utf-8;x"]),
            (
                "application/json; charset=\"utf-8;charset=utf-7\"",
                &["utf-8;charset=utf-7", "utf-7"],
            ),
            ("application/json; charset=\"utf-8\"; x=1", &["utf-8"]),
            ("application/json; charset=\"utf-8\" ; x=1", &["utf-8"]),
            (
                "application/json; charset=\"utf-8\"; charset=\"utf-7\"",
                &["utf-8", "utf-7"],
            ),
            // A `,` inside the quotes is part of the name, and one after them is read as it is
            // after a name with no quotes.
            (
                "application/json; charset=\"utf-8, text/plain\"",
                &["utf-8, text/plain"],
            ),
            (
                "application/json; charset=\"utf-8\", text/plain; charset=\"utf-7\"",
                &["utf-8", "utf-7"],
            ),
            ("application/json; charset=\"utf-8\",x", &["utf-8\",x"]),
            // A `\` in double quotes takes the next character with it, and both stay in the name.
            ("application/json; charset=\"utf-7\\\"\"", &["utf-7\\"]),
            ("application/json; charset=\"utf\\-8\"", &["utf\\-8"]),
            ("application/json; charset=\"\\\";utf-7\"", &["\\\";utf-7"]),
            ("application/json; charset=\"utf-8\\\\\"", &["utf-8\\\\"]),
            ("application/json; charset='utf-8\\'; x='", &["utf-8\\"]),
            // Anything but a `;` or a second media type after the closing quote stays in the name,
            // with both quotes.
            ("application/json; charset=\"utf-8\"x", &["\"utf-8\"x"]),
            (
                "application/json; charset=\"utf-8\"utf-7",
                &["\"utf-8\"utf-7"],
            ),
            (
                "application/json; charset=\"utf-8\" \"utf-7\"",
                &["\"utf-8\" \"utf-7\""],
            ),
            ("application/json; charset=''x", &["''x"]),
            // A quote that is never closed is a name, with the quote, and never no name.
            ("application/json; charset=\"", &["\""]),
            ("application/json; charset=\"utf-8", &["\"utf-8"]),
            ("application/json; charset=\"utf-8; x=1", &["\"utf-8; x=1"]),
            ("application/json; charset=\"utf-8\\\"", &["\"utf-8\\\""]),
            ("application/json; charset='", &["'"]),
            ("application/json; charset='utf-8", &["'utf-8"]),
            ("application/json; charset=''", &[]),
            // Spaces and quotes around a name are dropped wherever they stand, and the text kept
            // after a closing quote ends at the next `;`, without the spaces before it.
            (
                "application/json; charset=\"utf-8\"x ; y=1",
                &["\"utf-8\"x"],
            ),
            (
                "application/json; charset=\"utf-8\" , text/plain",
                &["utf-8"],
            ),
            (
                "application/json; charset=\" \", text/plain",
                &["\", text/plain"],
            ),
            (
                "application/json; charset=\"'utf-16'\", text/plain",
                &["utf-16"],
            ),
            ("application/json; charset=\"utf-8 ", &["\"utf-8"]),
            ("text/plain; charset=\" 'utf-16' \"", &["utf-16"]),
            ("text/plain; charset=\"' utf-16 '\"", &["utf-16"]),
            // The first `,` ends the name when a `/` stands anywhere after it.
            ("text/plain; charset=utf-8,utf-7, text/plain", &["utf-8"]),
            // A quote that is not the first character of the value does not open one.
            ("application/json; charset=utf-8\";utf-7\"", &["utf-8"]),
            ("application/json; charset=x\"utf-7\"", &["x\"utf-7"]),
        ] {
            assert_eq!(
                named_in(content_type).collect::<Vec<_>>(),
                names,
                "{content_type:?}"
            );
        }
    }

    /// UTF-8 has two names here, and a name with anything added to one of them is another
    /// charset.
    #[test]
    fn only_the_two_names_of_utf8_are_utf8() {
        for name in ["utf-8", "UTF-8", "Utf-8", "utf8", "UTF8", " utf-8\t"] {
            assert!(is_utf8(name), "{name:?}");
        }
        for name in [
            "",
            "utf-7",
            "utf-16",
            "utf-8,utf-7",
            "utf-8 utf-7",
            "utf-8''x",
            "x-utf-8",
            "utf_8",
            "utf-80",
            "unicode-1-1-utf-8",
            "us-ascii",
            "iso-8859-1",
            "\u{feff}utf-8",
        ] {
            assert!(!is_utf8(name), "{name:?}");
        }
    }
}
