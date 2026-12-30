//! The charset a `Content-Type` names, and whether a scan of plain bytes reads a body written in it.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | A scan compares a body's bytes with a value's UTF-8 bytes, so it reads a body only in a charset that writes each ASCII character as its one ASCII byte, with nothing between two of them | [`reads_as_ascii`] lists those charsets by name, and every other name is one the scan does not read |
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

/// The start of the names of two families that do the same: ISO 8859 and Windows code pages 1250
/// to 1258.
const ASCII_BYTE_FAMILIES: [&str; 2] = ["iso-8859-", "windows-125"];

/// Each charset that `content_type`, the value of one `Content-Type` header, names, without
/// quotes or spaces around it, and none for a `charset` parameter with no value.
pub(crate) fn named_in(content_type: &str) -> impl Iterator<Item = &str> {
    // A `;` inside a quoted value also splits here, which can only find one more name to check.
    // The first part is read too, for a value that holds no media type.
    content_type.split(';').filter_map(|parameter| {
        let (name, value) = parameter.split_once('=')?;
        let value = value.trim().trim_matches('"').trim();
        (is_charset_parameter(name.trim()) && !value.is_empty()).then_some(value)
    })
}

/// Whether `name` is the `charset` parameter, in any letter case, or an extended or continued
/// spelling of it, such as `charset*` or `charset*0`.
fn is_charset_parameter(name: &str) -> bool {
    const PLAIN: &str = "charset";
    name.get(..PLAIN.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(PLAIN))
        && (name.len() == PLAIN.len() || name[PLAIN.len()..].trim_start().starts_with('*'))
}

/// Whether a scan of plain bytes reads a body in `charset`, a name in any letter case.
pub(crate) fn reads_as_ascii(charset: &str) -> bool {
    let charset = charset.to_ascii_lowercase();
    ASCII_BYTE_CHARSETS.contains(&charset.as_str())
        || ASCII_BYTE_FAMILIES
            .iter()
            .any(|family| charset.starts_with(family))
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

    /// Each `charset` parameter of a `Content-Type` value is found, however it is spelled.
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
            ("text/plain; xcharset=utf-16", &[]),
            ("text/plain; charsets=utf-16", &[]),
            ("text/plain; charset2=utf-16", &[]),
            ("text/plain; char=utf-16", &[]),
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
            "iso-8859-15",
            "iso-8859-8-i",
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
        assert_eq!(ASCII_BYTE_FAMILIES, ["iso-8859-", "windows-125"]);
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
