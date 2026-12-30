//! The charset a `Content-Type` names, and whether a scan of plain bytes reads a body written in it.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | A scan compares a body's bytes with a value's UTF-8 bytes, so it reads a body only in a charset that writes each ASCII character as its one ASCII byte, with nothing between two of them | [`reads_as_ascii`] lists those charsets by name, and every other name is one the scan does not read |
//! | Clients differ in where in a `Content-Type` they find a charset, so a name is taken from every place a client could find one | [`named_in`] takes what follows the next `=` after every `charset` in the value, up to the next `;`, and [`reads_as_ascii`] matches a whole name, so a value with anything added to a listed name is not read |
//! | A body that starts with a UTF-16 or UTF-32 byte-order mark is in one of those charsets whatever its `Content-Type` says | [`starts_with_wide_mark`] |

/// The charsets that write each ASCII character as its one ASCII byte, by the names servers send.
const ASCII_BYTE_CHARSETS: [&str; 22] = [
    "utf-8",
    "utf8",
    "us-ascii",
    "ascii",
    "latin1",
    "cp1252",
    "koi8-r",
    "koi8-u",
    "ibm866",
    "macintosh",
    "windows-874",
    "tis-620",
    "shift_jis",
    "shift-jis",
    "sjis",
    "euc-jp",
    "euc-kr",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "big5-hkscs",
];

/// Whether `charset`, in lowercase, is `iso-8859-1` to `iso-8859-16`, with or without the `-i`
/// or `-e` that gives a text direction, or `windows-1250` to `windows-1258`, which do the same.
fn in_ascii_byte_family(charset: &str) -> bool {
    if let Some(page) = charset.strip_prefix("windows-125") {
        return matches!(page, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8");
    }
    let Some(part) = charset.strip_prefix("iso-8859-") else {
        return false;
    };
    let part = part
        .strip_suffix("-i")
        .or_else(|| part.strip_suffix("-e"))
        .unwrap_or(part);
    let number = part.bytes().all(|byte| byte.is_ascii_digit()) && !part.starts_with('0');
    number && matches!(part.parse::<u8>(), Ok(1..=16))
}

/// Each charset that `content_type`, the value of one `Content-Type` header, names, without
/// quotes or spaces around it, and none where `charset` has no value after it.
pub(crate) fn named_in(content_type: &str) -> impl Iterator<Item = &str> {
    // Every `charset` in the value is read, whatever stands before it, not only one that is a
    // whole parameter name: that can only find one more name to check.
    content_type.char_indices().filter_map(move |(at, _)| {
        let rest = after_the_word(&content_type[at..])?;
        let rest = rest.split(';').next().unwrap_or(rest);
        let (_, value) = rest.split_once('=')?;
        let value = value.trim().trim_matches('"').trim();
        (!value.is_empty()).then_some(value)
    })
}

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

/// Whether a scan of plain bytes reads a body in `charset`, a whole name in any letter case.
pub(crate) fn reads_as_ascii(charset: &str) -> bool {
    let charset = charset.to_ascii_lowercase();
    ASCII_BYTE_CHARSETS.contains(&charset.as_str()) || in_ascii_byte_family(&charset)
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
            ("text/plain; chars", &[]),
            (
                "text/plain; charset=utf-8, text/plain; charset=utf-16",
                &["utf-8, text/plain", "utf-16"],
            ),
            (
                "text/plain; charset=charset=utf-16",
                &["charset=utf-16", "utf-16"],
            ),
        ] {
            assert_eq!(
                named_in(content_type).collect::<Vec<_>>(),
                names,
                "{content_type:?}"
            );
        }
    }

    /// A charset that writes ASCII as ASCII bytes is read, in any letter case, and no other is.
    #[test]
    fn only_a_charset_that_keeps_ascii_bytes_is_read() {
        for charset in ASCII_BYTE_CHARSETS {
            assert!(reads_as_ascii(charset), "{charset}");
            assert!(reads_as_ascii(&charset.to_ascii_uppercase()), "{charset}");
        }
        for charset in [
            "UTF-8",
            "Shift_JIS",
            "ISO-8859-1",
            "iso-8859-9",
            "iso-8859-10",
            "iso-8859-16",
            "iso-8859-8-i",
            "ISO-8859-6-E",
            "windows-1250",
            "Windows-1251",
            "windows-1252",
            "windows-1258",
        ] {
            assert!(reads_as_ascii(charset), "{charset}");
        }
        for charset in [
            "utf-16",
            "UTF-16LE",
            "utf-16be",
            "utf-32",
            "UTF-32LE",
            "utf-32be",
            "ucs-2",
            "iso-10646-ucs-2",
            "ucs-4",
            "utf-7",
            "UTF-7",
            "unicode",
            "unicodeFFFE",
            "iso-2022-jp",
            "iso-2022-kr",
            "hz-gb-2312",
            "ibm037",
            "cp500",
            "ebcdic-cp-us",
            "utf-8x",
            "x-utf-8",
            "not-iso-8859-1",
            "x-windows-1252",
            "iso-8859",
            "iso-8859-",
            "iso-8859-0",
            "iso-8859-17",
            "iso-8859-01",
            "iso-8859-016",
            "iso-8859-00001",
            "iso-8859-+1",
            "iso-8859-1x",
            "iso-8859-i",
            "iso-8859-1'en'utf-16",
            "windows-125",
            "windows-1259",
            "windows-12520",
            "windows-1252''utf-16",
            "utf-8''utf-16",
            "utf-8\u{fffd}",
            "utf-8, utf-16",
            "windows-1361",
            "windows-949",
            "binary",
            "utf-16''x",
        ] {
            assert!(!reads_as_ascii(charset), "{charset}");
        }
    }

    /// The names read are the ones the user page lists, so a new entry is a documented one.
    #[test]
    fn the_charsets_read_are_the_listed_ones() {
        assert_eq!(
            ASCII_BYTE_CHARSETS,
            [
                "utf-8",
                "utf8",
                "us-ascii",
                "ascii",
                "latin1",
                "cp1252",
                "koi8-r",
                "koi8-u",
                "ibm866",
                "macintosh",
                "windows-874",
                "tis-620",
                "shift_jis",
                "shift-jis",
                "sjis",
                "euc-jp",
                "euc-kr",
                "gbk",
                "gb2312",
                "gb18030",
                "big5",
                "big5-hkscs",
            ]
        );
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
