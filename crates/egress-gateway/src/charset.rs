//! The charset a `Content-Type` names, whether it is UTF-8, and whether a scan of a body's bytes can find a value in it.
//!
//! | Rule | Where it lives |
//! | --- | --- |
//! | A scan looks for a value's bytes as written and with zero bytes between its characters, so it finds a value in a body in any charset that writes an ASCII character as its own byte, alone or beside zero bytes; a few charsets write it as other bytes or put bytes between two characters, and a body in one of those cannot be scanned | [`hides_ascii`] knows the names of those charsets, and every other name, known or not, is one the scan reads |
//! | Clients differ in where in a `Content-Type` they find a charset, so a name is taken from every place a client could find one | [`named_in`] takes what follows the next `=` after every `charset` in the value, up to the next `;`, or up to a `,` that a second media type follows, without quotes, and a value that starts with a quote up to the quote that closes it |
//! | A JSON message is read as UTF-8, so a request that names any other charset for one is not the message that was read | [`is_utf8`] matches `utf-8` and `utf8` alone, as a whole name in any letter case, so a value with anything added to one of them is another charset |

/// The parts of a charset name that mark a charset the scan cannot read, in a name's letters and
/// digits in lower case: UTF-7 writes any character as base64 text, an EBCDIC charset writes every
/// ASCII character as another byte, and ISO-2022 charsets can put a shift sequence between two
/// characters.
const HIDING_PARTS: [&str; 3] = ["utf7", "ebcdic", "iso2022"];

/// Whole names, as letters and digits in lower case and without an `x` at the start, of other
/// charsets the scan cannot read: HZ and the JIS names of ISO-2022-JP can put a shift sequence
/// between two characters, SCSU and BOCU-1 write ASCII characters as other bytes, a mailbox name
/// is UTF-7 with another shift character, `replacement` is what the WHATWG Encoding Standard
/// decodes HZ and ISO-2022-KR and -CN as, `IBM-Thai` and `posix-bc` are EBCDIC, and `u7` is a
/// short name of UTF-7.
const HIDING_NAMES: [&str; 21] = [
    "hz",
    "hzgb",
    "hzgb2312",
    "cshzgb2312",
    "scsu",
    "csscsu",
    "bocu1",
    "csbocu1",
    "imapmailboxname",
    "replacement",
    "ibmthai",
    "csibmthai",
    "posixbc",
    "u7",
    "jis",
    "jisencoding",
    "csjisencoding",
    "jisautodetect",
    "7bitjis",
    "jis7",
    "jis8",
];

/// What stands before an IBM code page number in a charset name, an empty prefix last for a
/// number alone.
const PAGE_PREFIXES: [&str; 6] = ["csibm", "cpibm", "ibm", "ccsid", "cp", ""];

/// What stands before an IBM code page number in hex in a name of the OSF code set registry.
const REGISTRY_PREFIX: &str = "osf1002";

/// What stands before a Windows code page number in a charset name, an empty prefix last for a
/// number alone.
const WINDOWS_PREFIXES: [&str; 4] = ["windows", "cp", "ms", ""];

/// The Windows code pages the scan cannot read: the ISO-2022 ones, HZ, and UTF-7.
const SHIFTING_PAGES: [u32; 8] = [50220, 50221, 50222, 50225, 50227, 50229, 52936, 65000];

/// The IBM code pages that are EBCDIC, which a name gives after one of [`PAGE_PREFIXES`]: those
/// glibc, Java or ICU converts ASCII to as other bytes or cannot hold all of ASCII in, IBM00924,
/// and 39, which some libraries read as 37.
const EBCDIC_PAGES: [u32; 99] = [
    37, 38, 39, 256, 273, 274, 275, 277, 278, 280, 281, 282, 284, 285, 290, 297, 300, 420, 423,
    424, 500, 803, 833, 834, 835, 836, 837, 838, 870, 871, 875, 880, 905, 918, 924, 930, 933, 935,
    937, 939, 1025, 1026, 1027, 1047, 1070, 1079, 1081, 1084, 1097, 1112, 1122, 1123, 1130, 1132,
    1137, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149, 1153, 1154, 1155, 1156, 1157,
    1158, 1160, 1164, 1165, 1166, 1175, 1364, 1371, 1377, 1388, 1390, 1399, 4396, 4517, 4899, 4930,
    4933, 4971, 5026, 5035, 5123, 8482, 9030, 12712, 13121, 13124, 16684, 16804, 28709,
];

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

/// Whether `charset` names a charset in which a scan of a body's bytes cannot find a value, by
/// the letters and digits of the name alone, in any letter case.
pub(crate) fn hides_ascii(charset: &str) -> bool {
    let name: String = charset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect();
    // An unregistered name starts with an `x`, which is not part of what it names.
    let known = name.strip_prefix('x').unwrap_or(&name);
    // The page is the digits that follow the prefix; a name can go on after them, as a converter
    // name goes on with its version.
    let page = |prefix: &&str| {
        let rest = known.strip_prefix(*prefix)?;
        let digits = rest.len()
            - rest
                .trim_start_matches(|digit: char| digit.is_ascii_digit())
                .len();
        let number = rest[..digits].parse::<u32>().ok()?;
        EBCDIC_PAGES.contains(&number).then_some(())
    };
    let windows_page = |prefix: &&str| {
        let number = known.strip_prefix(*prefix)?.parse::<u32>().ok()?;
        SHIFTING_PAGES.contains(&number).then_some(())
    };
    let registry_page = || {
        let number = u32::from_str_radix(known.strip_prefix(REGISTRY_PREFIX)?, 16).ok()?;
        EBCDIC_PAGES.contains(&number).then_some(())
    };
    HIDING_PARTS.iter().any(|part| name.contains(part))
        || HIDING_NAMES.contains(&known)
        || PAGE_PREFIXES.iter().find_map(page).is_some()
        || WINDOWS_PREFIXES.iter().find_map(windows_page).is_some()
        || registry_page().is_some()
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

    /// Each name of a charset the scan cannot read is known, however it is spelled.
    #[test]
    fn each_name_of_a_charset_the_scan_cannot_read_is_known() {
        for charset in [
            // UTF-7 and the mailbox-name form of it.
            "utf-7",
            "UTF-7",
            "utf7",
            "utf_7",
            " utf-7 ",
            "unicode-1-1-utf-7",
            "csUnicode11UTF7",
            "x-unicode-2-0-utf-7",
            "csUTF7",
            "utf-7-imap",
            "csUTF7IMAP",
            "x-imap4-modified-utf7",
            "x-IMAP-mailbox-name",
            // A name with more around it, as an extended parameter value has.
            "iso-8859-1'en'utf-7",
            "utf-7''x",
            // EBCDIC by name and by code page.
            "ebcdic-cp-us",
            "EBCDIC-INT",
            "ebcdic-fr",
            "csEBCDICUS",
            "utf-ebcdic",
            "x-ebcdic-koreanandkoreanextended",
            "ibm037",
            "IBM-037",
            "ibm37",
            "cp037",
            "cp37",
            "csIBM037",
            "ccsid00037",
            "037",
            "ibm500",
            "cp500",
            "500",
            "ibm1047",
            "IBM-1047",
            "1047",
            "ibm039",
            "500V1",
            // The `x` of an unregistered name before a page, and a page some libraries add.
            "x-IBM1025",
            "xIBM037",
            "x-IBM930",
            "x-IBM1364",
            "x-IBM833",
            "X-ibm-1025",
            "x-cp500",
            "x-037",
            "IBM-Thai",
            "ibm-thai",
            "x-IBM-Thai",
            "cp838",
            "ibm-838",
            "cp833",
            "x-IBM834",
            "x-IBM300",
            "ibm-1027",
            "cpibm37",
            "cpibm284",
            // Text after the page number, as a converter name with its version has.
            "ibm-37_P100-1995",
            "ibm-1047_P100-1995,swaplfnl",
            "ibm-16804_X110-1999",
            "ibm-5123_P100-1999",
            "ibm-8482_P100-1999",
            "cp037x",
            "ibm-37-s390",
            "ibm-5026_P120-1999",
            "x-IBM4933",
            "cp1165",
            // The code set registry's name for a page, which ends in the page number in hex.
            "OSF10020025",
            "osf100201f4",
            "x-OSF10020417",
            "OSF100225",
            // UTF-7, EBCDIC and ISO-2022 names with that `x`.
            "x-utf-7",
            "x-utf7",
            "u7",
            "U7",
            "x-ebcdic-cp-us",
            "x-EBCDIC-KoreanAndKoreanExtended",
            "cs-ebcdic-cp-us",
            "ebcdic-us-037+euro",
            "x-iso-2022-jp",
            "x-windows-iso2022jp",
            // ISO-2022-JP, HZ and UTF-7 by other names and by Windows code page.
            "JIS",
            "jis_encoding",
            "csJISEncoding",
            "x-JISAutoDetect",
            "JISAutoDetect",
            "7bit-jis",
            "JIS7",
            "JIS8",
            "x-windows-50220",
            "x-windows-50221",
            "cp50220",
            "ms50221",
            "cp50222",
            "cp50225",
            "x-cp50227",
            "cp50229",
            "50220",
            "cp52936",
            "csHZGB2312",
            "windows-65000",
            "cp65000",
            "IMAP-mailbox-name",
            "csIBMThai",
            "posix-bc",
            "ibm01140",
            "ccsid01140",
            "cp01149",
            "cp875",
            "ibm-930",
            "ibm1390",
            "cp1026",
            // ISO-2022, HZ, and what the WHATWG standard decodes some of them as.
            "iso-2022-jp",
            "ISO-2022-JP-2",
            "iso-2022-jp-2004",
            "csISO2022JP",
            "iso2022_jp",
            "iso-2022-kr",
            "csISO2022KR",
            "iso-2022-cn",
            "iso-2022-cn-ext",
            "x-iso-2022-cn-cns",
            "hz",
            "hz-gb",
            "hz-gb-2312",
            "HZ-GB-2312",
            "replacement",
            // The compressed forms of Unicode.
            "scsu",
            "csSCSU",
            "bocu-1",
            "BOCU1",
            "csBOCU-1",
        ] {
            assert!(hides_ascii(charset), "{charset}");
        }
    }

    /// Every EBCDIC code page is known under each prefix, with and without zeros before it.
    #[test]
    fn every_ebcdic_code_page_is_known_under_each_prefix() {
        let pages = [
            37, 38, 39, 256, 273, 274, 275, 277, 278, 280, 281, 282, 284, 285, 290, 297, 300, 420,
            423, 424, 500, 803, 833, 834, 835, 836, 837, 838, 870, 871, 875, 880, 905, 918, 924,
            930, 933, 935, 937, 939, 1025, 1026, 1027, 1047, 1070, 1079, 1081, 1084, 1097, 1112,
            1122, 1123, 1130, 1132, 1137, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148,
            1149, 1153, 1154, 1155, 1156, 1157, 1158, 1160, 1164, 1165, 1166, 1175, 1364, 1371,
            1377, 1388, 1390, 1399, 4396, 4517, 4899, 4930, 4933, 4971, 5026, 5035, 5123, 8482,
            9030, 12712, 13121, 13124, 16684, 16804, 28709,
        ];
        assert_eq!(EBCDIC_PAGES, pages);
        for page in pages {
            for prefix in [
                "ibm", "IBM-", "cp", "CP-", "csIBM", "cpibm", "ccsid", "", "x-IBM", "x-cp", "x-",
            ] {
                assert!(hides_ascii(&format!("{prefix}{page}")), "{prefix}{page}");
                assert!(hides_ascii(&format!("{prefix}0{page}")), "{prefix}0{page}");
                assert!(
                    hides_ascii(&format!("{prefix}{page:05}")),
                    "{prefix}{page:05}"
                );
                assert!(
                    hides_ascii(&format!("{prefix}{page}_P100-1995")),
                    "{prefix}{page}_P100-1995"
                );
            }
            assert!(hides_ascii(&format!("OSF1002{page:04X}")), "OSF1002 {page}");
        }
    }

    /// A name of a charset that writes an ASCII character as its own byte, alone or beside zero
    /// bytes, is one the scan reads, and so is a name of no charset.
    #[test]
    fn every_other_name_is_one_the_scan_reads() {
        for charset in [
            "utf-8",
            "UTF-8",
            "utf8",
            "utf8mb4",
            "utf-8-sig",
            "cesu-8",
            "us-ascii",
            "ascii",
            "ANSI_X3.4-1968",
            "iso-8859-1",
            "ISO_8859-1:1987",
            "latin1",
            "latin-1",
            "l1",
            "iso-8859-15",
            "windows-1250",
            "windows-1252",
            "cp1252",
            "windows-1258",
            "windows-874",
            "koi8-r",
            "koi8-u",
            "macintosh",
            "macroman",
            "x-mac-roman",
            "x-user-defined",
            "tis-620",
            "viscii",
            "armscii-8",
            "hp-roman8",
            // The code pages that are not EBCDIC, under the same prefixes.
            "ibm437",
            "cp437",
            "437",
            "ibm850",
            "cp850",
            "ibm866",
            "866",
            "cp866",
            "cp932",
            "cp936",
            "cp949",
            "cp950",
            "cp1250",
            "cp1251",
            "ibm1252",
            "cp65001",
            "ibm367",
            "ibm819",
            "cp819",
            // The East Asian charsets, which write an ASCII character as its own byte.
            "shift_jis",
            "sjis",
            "ms932",
            "windows-31j",
            "euc-jp",
            "eucjp",
            "euc-kr",
            "uhc",
            "windows-949",
            "ks_c_5601-1987",
            "johab",
            "gbk",
            "gb2312",
            "gb18030",
            "big5",
            "big5-hkscs",
            "euc-tw",
            // UTF-16 and UTF-32, which the scan reads with zero bytes between the characters.
            "utf-16",
            "utf-16le",
            "UTF-16BE",
            "utf16",
            "unicode",
            "unicodefeff",
            "ucs-2",
            "iso-10646-ucs-2",
            "csUnicode",
            "utf-32",
            "utf-32le",
            "UTF-32BE",
            "ucs-4",
            "iso-10646-ucs-4",
            // What a server sends for a body that is not text, and names of no charset.
            "binary",
            "unknown-8bit",
            "undefined",
            "none",
            "default",
            "unknown",
            "x-unknown",
            "ansi",
            "oem",
            "raw",
            "x",
            "7",
            "utf",
            "u8",
            "u16",
            // The same spellings around a page that is not EBCDIC, or around no page.
            "x-IBM437",
            "x-IBM850",
            "x-IBM943",
            "x-IBM949",
            "x-IBM1252",
            "x-cp1252",
            "x-windows-949",
            "x-windows-1252",
            "x-sjis",
            "x-euc-jp",
            "cpibm437",
            "ibm-437_P100-1995",
            "ibm-1252_P100-2000",
            "ibm-5348_P100-1997",
            "ibm-943_P15A-2003",
            "cp1252x",
            "cp949c",
            "OSF100201B5",
            "OSF10020352",
            "osf1002",
            "osf1002zz",
            "ibm",
            "cp",
            "thai",
            "ibm-thaix",
            "8859-1",
            "windows-37",
            "page37",
            "xx-IBM037",
            "u7x",
            "OSF10020500",
            "OSF10020025x",
            // Names near the ones above that are other charsets or none.
            "jis_x0201",
            "jisx0208",
            "x-jis0208",
            "eucjis",
            "sjis",
            "shift-jis",
            "windows-50220x",
            "windows-5022",
            "ms932",
            "windows-65001",
            "cp65001",
            "ibm-50220",
            "windows-1047",
        ] {
            assert!(!hides_ascii(charset), "{charset}");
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
