//! The charset a `Content-Type` names, whether a scan of plain bytes reads a body written in it, and whether it is UTF-8.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | A scan compares a body's bytes with a value's UTF-8 bytes, so it reads a body only in a charset that writes each ASCII character as its one ASCII byte, with nothing between two of them | [`reads_as_ascii`] reads the labels the WHATWG Encoding Standard gives each such encoding, and a few more that servers send, and every other name is one the scan does not read |
//! | Clients differ in where in a `Content-Type` they find a charset, so a name is taken from every place a client could find one | [`named_in`] takes what follows the next `=` after every `charset` in the value, up to the next `;`, or up to a `,` that a second media type follows, without quotes, and [`reads_as_ascii`] matches a whole name, so a value with anything added to a listed name is not read |
//! | A whole body that starts with a UTF-16 or UTF-32 byte-order mark is in one of those charsets whatever its `Content-Type` says; the callers check a whole response and not a partial one | [`starts_with_wide_mark`] |
//! | A JSON message is read as UTF-8, so a request that names any other charset for one is not the message that was read | [`is_utf8`] matches `utf-8` and `utf8` alone, as a whole name in any letter case |

/// The labels of each encoding in the WHATWG Encoding Standard ("Names and labels",
/// <https://encoding.spec.whatwg.org/#names-and-labels>, as read on 2026-12-30) that writes each
/// ASCII character as its one ASCII byte, under the standard's name for the encoding.
// The standard's other encodings are left out: UTF-16LE and UTF-16BE write two bytes for each
// character, ISO-2022-JP switches what ASCII bytes mean partway through a body, and `replacement`
// stands for encodings that do the same (ISO-2022-KR, ISO-2022-CN, HZ). The East Asian encodings
// kept (GBK, gb18030, Big5, EUC-JP, Shift_JIS, EUC-KR) write an ASCII character as its own byte
// in every state; a second byte of theirs can be in the ASCII range, which changes no byte of an
// ASCII character.
const STANDARD_LABELS: [(&str, &[&str]); 36] = [
    (
        "UTF-8",
        &[
            "unicode-1-1-utf-8",
            "unicode11utf8",
            "unicode20utf8",
            "utf-8",
            "utf8",
            "x-unicode20utf8",
        ],
    ),
    ("IBM866", &["866", "cp866", "csibm866", "ibm866"]),
    (
        "ISO-8859-2",
        &[
            "csisolatin2",
            "iso-8859-2",
            "iso-ir-101",
            "iso8859-2",
            "iso88592",
            "iso_8859-2",
            "iso_8859-2:1987",
            "l2",
            "latin2",
        ],
    ),
    (
        "ISO-8859-3",
        &[
            "csisolatin3",
            "iso-8859-3",
            "iso-ir-109",
            "iso8859-3",
            "iso88593",
            "iso_8859-3",
            "iso_8859-3:1988",
            "l3",
            "latin3",
        ],
    ),
    (
        "ISO-8859-4",
        &[
            "csisolatin4",
            "iso-8859-4",
            "iso-ir-110",
            "iso8859-4",
            "iso88594",
            "iso_8859-4",
            "iso_8859-4:1988",
            "l4",
            "latin4",
        ],
    ),
    (
        "ISO-8859-5",
        &[
            "csisolatincyrillic",
            "cyrillic",
            "iso-8859-5",
            "iso-ir-144",
            "iso8859-5",
            "iso88595",
            "iso_8859-5",
            "iso_8859-5:1988",
        ],
    ),
    (
        "ISO-8859-6",
        &[
            "arabic",
            "asmo-708",
            "csiso88596e",
            "csiso88596i",
            "csisolatinarabic",
            "ecma-114",
            "iso-8859-6",
            "iso-8859-6-e",
            "iso-8859-6-i",
            "iso-ir-127",
            "iso8859-6",
            "iso88596",
            "iso_8859-6",
            "iso_8859-6:1987",
        ],
    ),
    (
        "ISO-8859-7",
        &[
            "csisolatingreek",
            "ecma-118",
            "elot_928",
            "greek",
            "greek8",
            "iso-8859-7",
            "iso-ir-126",
            "iso8859-7",
            "iso88597",
            "iso_8859-7",
            "iso_8859-7:1987",
            "sun_eu_greek",
        ],
    ),
    (
        "ISO-8859-8",
        &[
            "csiso88598e",
            "csisolatinhebrew",
            "hebrew",
            "iso-8859-8",
            "iso-8859-8-e",
            "iso-ir-138",
            "iso8859-8",
            "iso88598",
            "iso_8859-8",
            "iso_8859-8:1988",
            "visual",
        ],
    ),
    ("ISO-8859-8-I", &["csiso88598i", "iso-8859-8-i", "logical"]),
    (
        "ISO-8859-10",
        &[
            "csisolatin6",
            "iso-8859-10",
            "iso-ir-157",
            "iso8859-10",
            "iso885910",
            "l6",
            "latin6",
        ],
    ),
    ("ISO-8859-13", &["iso-8859-13", "iso8859-13", "iso885913"]),
    ("ISO-8859-14", &["iso-8859-14", "iso8859-14", "iso885914"]),
    (
        "ISO-8859-15",
        &[
            "csisolatin9",
            "iso-8859-15",
            "iso8859-15",
            "iso885915",
            "iso_8859-15",
            "l9",
        ],
    ),
    ("ISO-8859-16", &["iso-8859-16"]),
    ("KOI8-R", &["cskoi8r", "koi", "koi8", "koi8-r", "koi8_r"]),
    ("KOI8-U", &["koi8-ru", "koi8-u"]),
    (
        "macintosh",
        &["csmacintosh", "mac", "macintosh", "x-mac-roman"],
    ),
    (
        "windows-874",
        &[
            "dos-874",
            "iso-8859-11",
            "iso8859-11",
            "iso885911",
            "tis-620",
            "windows-874",
        ],
    ),
    ("windows-1250", &["cp1250", "windows-1250", "x-cp1250"]),
    ("windows-1251", &["cp1251", "windows-1251", "x-cp1251"]),
    (
        "windows-1252",
        &[
            "ansi_x3.4-1968",
            "ascii",
            "cp1252",
            "cp819",
            "csisolatin1",
            "ibm819",
            "iso-8859-1",
            "iso-ir-100",
            "iso8859-1",
            "iso88591",
            "iso_8859-1",
            "iso_8859-1:1987",
            "l1",
            "latin1",
            "us-ascii",
            "windows-1252",
            "x-cp1252",
        ],
    ),
    ("windows-1253", &["cp1253", "windows-1253", "x-cp1253"]),
    (
        "windows-1254",
        &[
            "cp1254",
            "csisolatin5",
            "iso-8859-9",
            "iso-ir-148",
            "iso8859-9",
            "iso88599",
            "iso_8859-9",
            "iso_8859-9:1989",
            "l5",
            "latin5",
            "windows-1254",
            "x-cp1254",
        ],
    ),
    ("windows-1255", &["cp1255", "windows-1255", "x-cp1255"]),
    ("windows-1256", &["cp1256", "windows-1256", "x-cp1256"]),
    ("windows-1257", &["cp1257", "windows-1257", "x-cp1257"]),
    ("windows-1258", &["cp1258", "windows-1258", "x-cp1258"]),
    ("x-mac-cyrillic", &["x-mac-cyrillic", "x-mac-ukrainian"]),
    (
        "GBK",
        &[
            "chinese",
            "csgb2312",
            "csiso58gb231280",
            "gb2312",
            "gb_2312",
            "gb_2312-80",
            "gbk",
            "iso-ir-58",
            "x-gbk",
        ],
    ),
    ("gb18030", &["gb18030"]),
    (
        "Big5",
        &["big5", "big5-hkscs", "cn-big5", "csbig5", "x-x-big5"],
    ),
    ("EUC-JP", &["cseucpkdfmtjapanese", "euc-jp", "x-euc-jp"]),
    (
        "Shift_JIS",
        &[
            "csshiftjis",
            "ms932",
            "ms_kanji",
            "shift-jis",
            "shift_jis",
            "sjis",
            "windows-31j",
            "x-sjis",
        ],
    ),
    (
        "EUC-KR",
        &[
            "cseuckr",
            "csksc56011987",
            "euc-kr",
            "iso-ir-149",
            "korean",
            "ks_c_5601-1987",
            "ks_c_5601-1989",
            "ksc5601",
            "ksc_5601",
            "windows-949",
        ],
    ),
    ("x-user-defined", &["x-user-defined"]),
];

/// Labels the standard does not hold that servers send for a body in bytes the scan reads:
/// `binary` and `unknown-8bit` are what `file --mime` and the libraries built on it print for a
/// body that is not text, and the other two are common spellings of Shift_JIS and ISO-8859-1.
const OTHER_LABELS: [&str; 4] = ["binary", "unknown-8bit", "cp932", "latin-1"];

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

/// Whether a scan of plain bytes reads a body in `charset`, a whole label matched as the
/// standard matches one: in any letter case, without the ASCII whitespace around it.
pub(crate) fn reads_as_ascii(charset: &str) -> bool {
    let label = charset.trim_ascii().to_ascii_lowercase();
    let label = label.as_str();
    OTHER_LABELS.contains(&label)
        || STANDARD_LABELS
            .iter()
            .any(|(_, labels)| labels.contains(&label))
}

/// Whether `charset` is a name of UTF-8, `utf-8` or `utf8`, in any letter case, without the
/// ASCII whitespace around it.
#[cfg(any(test, feature = "tls-intercept"))]
pub(crate) fn is_utf8(charset: &str) -> bool {
    let name = charset.trim_ascii();
    name.eq_ignore_ascii_case("utf-8") || name.eq_ignore_ascii_case("utf8")
}

/// The byte-order marks of UTF-16 and UTF-32. The UTF-32 little-endian mark starts with the
/// UTF-16 little-endian one.
const WIDE_MARKS: [&[u8]; 3] = [&[0xff, 0xfe], &[0xfe, 0xff], &[0x00, 0x00, 0xfe, 0xff]];

/// Whether `body` starts with the byte-order mark of UTF-16 or UTF-32, in either byte order.
pub(crate) fn starts_with_wide_mark(body: &[u8]) -> bool {
    WIDE_MARKS.iter().any(|mark| body.starts_with(mark))
}

/// Whether `start`, the first bytes of a body, is the start of a mark and not yet a whole one,
/// so the bytes that follow decide.
#[cfg(any(test, feature = "tls-intercept"))]
pub(crate) fn may_start_wide_mark(start: &[u8]) -> bool {
    WIDE_MARKS
        .iter()
        .any(|mark| start.len() < mark.len() && mark.starts_with(start))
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

    /// Every label of the table is read, in any letter case and with ASCII whitespace around it.
    #[test]
    fn every_listed_label_is_read_as_the_standard_matches_it() {
        let labels = STANDARD_LABELS
            .iter()
            .flat_map(|(_, labels)| labels.iter())
            .chain(&OTHER_LABELS);
        for label in labels {
            assert!(reads_as_ascii(label), "{label}");
            assert!(reads_as_ascii(&label.to_ascii_uppercase()), "{label}");
            assert!(reads_as_ascii(&format!(" \t\n\u{c}\r{label} ")), "{label}");
            // Whitespace outside ASCII is part of the name, and so is anything added to it.
            assert!(!reads_as_ascii(&format!("{label}\u{a0}")), "{label}");
            assert!(!reads_as_ascii(&format!("x{label}")), "{label}");
            assert!(!reads_as_ascii(&format!("{label}''utf-16")), "{label}");
        }
    }

    /// The labels servers send for a body the scan reads are read, and no other name is.
    #[test]
    fn only_a_charset_that_keeps_ascii_bytes_is_read() {
        for charset in [
            // What `file --mime` prints for a body that is not text.
            "binary",
            "unknown-8bit",
            // Other labels of encodings that keep ASCII bytes.
            "windows-31j",
            "cp932",
            "x-sjis",
            "iso8859-1",
            "latin-1",
            "ANSI_X3.4-1968",
            // One or two labels of each encoding kept.
            "UTF-8",
            "utf8",
            "unicode-1-1-utf-8",
            "ibm866",
            "cp866",
            "ISO-8859-1",
            "us-ascii",
            "ascii",
            "latin1",
            "l1",
            "cp1252",
            "windows-1252",
            "iso-8859-2",
            "latin2",
            "iso-8859-3",
            "iso-8859-4",
            "iso-8859-5",
            "cyrillic",
            "iso-8859-6",
            "ISO-8859-6-E",
            "iso-8859-6-i",
            "iso-8859-7",
            "greek",
            "iso-8859-8",
            "iso-8859-8-e",
            "iso-8859-8-i",
            "logical",
            "iso-8859-9",
            "iso-8859-10",
            "iso-8859-11",
            "iso-8859-13",
            "iso-8859-14",
            "iso-8859-15",
            "iso-8859-16",
            "koi8-r",
            "koi8-u",
            "macintosh",
            "x-mac-roman",
            "x-mac-cyrillic",
            "windows-874",
            "tis-620",
            "windows-1250",
            "Windows-1251",
            "windows-1253",
            "windows-1254",
            "windows-1255",
            "windows-1256",
            "windows-1257",
            "windows-1258",
            "gbk",
            "gb2312",
            "gb18030",
            "big5",
            "big5-hkscs",
            "euc-jp",
            "Shift_JIS",
            "shift-jis",
            "sjis",
            "euc-kr",
            "windows-949",
            "ks_c_5601-1987",
            "x-user-defined",
        ] {
            assert!(reads_as_ascii(charset), "{charset}");
        }
        for charset in [
            // The standard's labels of the encodings left out.
            "utf-16",
            "UTF-16LE",
            "utf-16be",
            "ucs-2",
            "iso-10646-ucs-2",
            "unicode",
            "unicodeFFFE",
            "unicodefeff",
            "csunicode",
            "iso-2022-jp",
            "csiso2022jp",
            "iso-2022-kr",
            "csiso2022kr",
            "iso-2022-cn",
            "iso-2022-cn-ext",
            "hz-gb-2312",
            "replacement",
            // Names the standard does not hold.
            "utf-32",
            "UTF-32LE",
            "utf-32be",
            "ucs-4",
            "utf-7",
            "UTF-7",
            "ibm037",
            "cp500",
            "ebcdic-cp-us",
            "utf-8x",
            "x-utf-8",
            "utf-8-sig",
            "cp437",
            "not-iso-8859-1",
            "x-windows-1252",
            "iso-8859",
            "iso-8859-",
            "iso-8859-0",
            "iso-8859-12",
            "iso-8859-17",
            "iso-8859-01",
            "iso-8859-+1",
            "iso-8859-1x",
            "iso-8859-1-i",
            "iso-8859-i",
            "iso-8859-1'en'utf-16",
            "windows-125",
            "windows-1259",
            "windows-12520",
            "windows-1252''utf-16",
            "utf-8''utf-16",
            "utf-8\u{fffd}",
            "utf-8\u{a0}",
            "utf-8, utf-16",
            "utf 8",
            "windows-1361",
            "x-user-defined-16",
            "binary2",
            "",
            "utf-16''x",
        ] {
            assert!(!reads_as_ascii(charset), "{charset}");
        }
    }

    /// The table holds the standard's encodings without the four that change ASCII bytes, each
    /// label once and in lowercase, so a new entry is a deliberate one.
    #[test]
    fn the_table_is_the_standards_without_the_encodings_that_change_ascii_bytes() {
        let names: Vec<&str> = STANDARD_LABELS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "UTF-8",
                "IBM866",
                "ISO-8859-2",
                "ISO-8859-3",
                "ISO-8859-4",
                "ISO-8859-5",
                "ISO-8859-6",
                "ISO-8859-7",
                "ISO-8859-8",
                "ISO-8859-8-I",
                "ISO-8859-10",
                "ISO-8859-13",
                "ISO-8859-14",
                "ISO-8859-15",
                "ISO-8859-16",
                "KOI8-R",
                "KOI8-U",
                "macintosh",
                "windows-874",
                "windows-1250",
                "windows-1251",
                "windows-1252",
                "windows-1253",
                "windows-1254",
                "windows-1255",
                "windows-1256",
                "windows-1257",
                "windows-1258",
                "x-mac-cyrillic",
                "GBK",
                "gb18030",
                "Big5",
                "EUC-JP",
                "Shift_JIS",
                "EUC-KR",
                "x-user-defined",
            ]
        );
        let mut labels: Vec<&str> = STANDARD_LABELS
            .iter()
            .flat_map(|(_, labels)| labels.iter().copied())
            .chain(OTHER_LABELS)
            .collect();
        assert_eq!(labels.len(), 211 + 4);
        assert_eq!(OTHER_LABELS, ["binary", "unknown-8bit", "cp932", "latin-1"]);
        for label in &labels {
            assert_eq!(*label, label.trim_ascii().to_ascii_lowercase(), "{label}");
        }
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), 211 + 4, "a label is listed twice");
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

    /// The four marks are found at the start of a body, and nowhere else.
    #[test]
    fn a_wide_mark_is_found_only_at_the_start() {
        for body in [
            &[0xff, 0xfe][..],
            &[0xfe, 0xff],
            &[0xff, 0xfe, b'{', 0x00],
            &[0xfe, 0xff, 0x00, b'{'],
            &[0xff, 0xfe, 0x00, 0x00],
            &[0x00, 0x00, 0xfe, 0xff],
            &[0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, b'{'],
        ] {
            assert!(starts_with_wide_mark(body), "{body:02x?}");
            assert!(!may_start_wide_mark(body), "{body:02x?}");
        }
        for body in [
            &[][..],
            &[0xff],
            &[0xfe],
            &[0x00, 0x00, 0xfe],
            &[0x00, 0xfe, 0xff],
            &[b'{', 0xff, 0xfe],
            // The UTF-8 mark starts a body the scan reads.
            &[0xef, 0xbb, 0xbf, b'{'],
            b"{\"a\":1}",
        ] {
            assert!(!starts_with_wide_mark(body), "{body:02x?}");
        }
    }

    /// Only the bytes that start a mark and are not yet a whole one wait for the bytes after.
    #[test]
    fn only_the_start_of_a_wide_mark_waits_for_more_bytes() {
        for start in [
            &[][..],
            &[0xff],
            &[0xfe],
            &[0x00],
            &[0x00, 0x00],
            &[0x00, 0x00, 0xfe],
        ] {
            assert!(may_start_wide_mark(start), "{start:02x?}");
        }
        for start in [
            &b"{"[..],
            b"ok",
            &[0xef],
            &[0xff, 0xff],
            &[0xfe, 0xfe],
            &[0xff, 0x00],
            &[0x00, b'a'],
            &[0x00, 0xfe],
            &[0x00, 0x00, 0x00],
            &[0x00, 0x00, 0xff],
            &[0x00, 0x00, 0xfe, 0xfe],
            &[b'a', 0x00],
        ] {
            assert!(!may_start_wide_mark(start), "{start:02x?}");
            assert!(!starts_with_wide_mark(start), "{start:02x?}");
        }
    }
}
