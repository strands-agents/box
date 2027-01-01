//! The match of one wildcard path component against one name in a host folder.

/// The characters that make a path component a wildcard.
///
/// `[` is not one: a quoted name such as `"$d"/*` arrives here without its quotes, so a set would
/// match other names than the one it spells.
pub(crate) const CHARS: [char; 2] = ['*', '?'];

/// Whether `name` matches `pattern`, where only a literal dot matches a leading dot.
///
/// It returns to the last star only, so many stars cost no more than the two lengths multiplied.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut at, mut read) = (0, 0);
    let mut star = None;
    while read < name.len() {
        if pattern.get(at) == Some(&'*') {
            at += 1;
            star = Some((at, read));
        } else if pattern
            .get(at)
            .is_some_and(|c| *c == '?' || *c == name[read])
        {
            at += 1;
            read += 1;
        } else if let Some((after, from)) = star {
            at = after;
            read = from + 1;
            star = Some((after, read));
        } else {
            return false;
        }
    }
    pattern[at..].iter().all(|left| *left == '*')
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn a_component_matches_as_in_bash() {
        for (pattern, name, expected) in [
            ("*", "a", true),
            ("a*c*e", "abcde", true),
            ("a*c*e", "abcdef", false),
            ("a**", "a", true),
            ("?", "é", true),
            ("?", "", false),
            ("*", ".a", false),
            ("?a", ".a", false),
            (".*", ".a", true),
            ("a*", "a.b", true),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
    }

    #[test]
    fn a_bracket_matches_only_itself() {
        assert!(matches("[ab]*", "[ab]c"));
        assert!(!matches("[ab]*", "ac"));
    }
}
