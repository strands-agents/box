//! The match of one wildcard path component against one name in a host folder.

/// The characters that make a path component a wildcard.
pub(crate) const CHARS: [char; 3] = ['*', '?', '['];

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
        } else if let Some(next) = one(&pattern, at, name[read]) {
            at = next;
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

/// The index after the pattern element at `at`, when that element matches `found`.
fn one(pattern: &[char], at: usize, found: char) -> Option<usize> {
    match *pattern.get(at)? {
        '?' => Some(at + 1),
        '[' => match set(pattern, at + 1, found) {
            Some((matched, next)) => matched.then_some(next),
            None => (found == '[').then_some(at + 1),
        },
        literal => (literal == found).then_some(at + 1),
    }
}

/// Whether the set opened before `start` holds `found`, and the index after its `]`; `None` when
/// nothing closes it.
fn set(pattern: &[char], start: usize, found: char) -> Option<(bool, usize)> {
    let negated = matches!(pattern.get(start), Some('!' | '^'));
    let mut at = start + usize::from(negated);
    // A `]` in first place is a member.
    let close = at + 1 + pattern.get(at + 1..)?.iter().position(|c| *c == ']')?;
    let mut held = false;
    while at < close {
        if at + 2 < close && pattern[at + 1] == '-' {
            held |= (pattern[at]..=pattern[at + 2]).contains(&found);
            at += 3;
        } else {
            held |= pattern[at] == found;
            at += 1;
        }
    }
    Some((held != negated, close + 1))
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
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[!a-c]x", "dx", true),
            ("[^a-c]x", "bx", false),
            ("[a-cx]", "b", true),
            ("[xa-c]", "x", true),
            ("[]]", "]", true),
            ("[!]]", "]", false),
            ("[a-]", "-", true),
            ("[a", "[a", true),
            ("*[a", "x[a", true),
            ("[", "[", true),
            ("[", "a", false),
            ("*", ".a", false),
            ("?a", ".a", false),
            ("[.]a", ".a", false),
            (".*", ".a", true),
            ("a*", "a.b", true),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
    }
}
