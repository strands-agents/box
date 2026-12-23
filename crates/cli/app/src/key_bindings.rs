//! The `[key-bindings]` table of the operator's `config.toml`, and the keys it can name.

use std::fmt;
use std::path::Path;

use crate::error::Error;
use crate::lang::Lookup;
use crate::starter::read_toml;

/// The table of `config.toml` that sets the keys `box` takes from the agent.
pub(crate) const TABLE: &str = "key-bindings";

/// The keys a run takes from the agent's terminal, as the operator's `config.toml` sets them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyBindings {
    /// The key that opens and closes the activity view.
    pub(crate) activity_view: Key,
}

impl Default for KeyBindings {
    fn default() -> Self {
        Self {
            activity_view: Key::parse("ctrl+]").expect("the default key parses"),
        }
    }
}

impl KeyBindings {
    /// The `[key-bindings]` of the operator's `config.toml`, or the defaults without one.
    pub(crate) fn load(lookup: &Lookup) -> Result<Self, Error> {
        Self::read(&lookup.config_file())
    }

    fn read(path: &Path) -> Result<Self, Error> {
        let mut bindings = Self::default();
        let Some(table) = read_toml(path)? else {
            return Ok(bindings);
        };
        let Some(keys) = table.get(TABLE) else {
            return Ok(bindings);
        };
        let invalid = |reason: String| Error::Config {
            path: path.to_path_buf(),
            reason,
        };
        let keys = keys
            .as_table()
            .ok_or_else(|| invalid(format!("`{TABLE}` is not a table")))?;
        for (name, value) in keys {
            let slot = match name.as_str() {
                "activity-view" => &mut bindings.activity_view,
                _ => {
                    return Err(invalid(format!(
                        "`[{TABLE}]` holds the unknown key `{name}`; it holds `activity-view`"
                    )));
                }
            };
            let text = value
                .as_str()
                .ok_or_else(|| invalid(format!("`{TABLE}.{name}` is not a string")))?;
            *slot = Key::parse(text)
                .map_err(|reason| invalid(format!("`{TABLE}.{name}`: {reason}")))?;
        }
        Ok(bindings)
    }
}

/// One key with Ctrl, Alt, or both, in each form a terminal can send it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Key {
    /// The bytes a terminal sends without a keyboard protocol.
    legacy: Vec<u8>,
    /// The key's code in the kitty keyboard protocol and xterm's `modifyOtherKeys`.
    code: u32,
    /// The modifiers in those protocols' encoding: one plus 2 for Alt and 4 for Ctrl.
    modifiers: u32,
    label: String,
}

/// The Ctrl keys a run refuses to take, since a shell or terminal needs each: interrupt, end of
/// file, suspend, quit, flow control, Enter, Tab, Backspace, Escape, and a line feed.
const RESERVED_CTRL: &[char] = &['c', 'd', 'z', '\\', 's', 'q', 'm', 'i', 'h', 'j', '['];

impl Key {
    /// Parse a key such as `ctrl+]`, `ctrl+g`, `alt+v`, or `ctrl+alt+k`.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let lowered = text.trim().to_ascii_lowercase();
        let (modifiers, key) = match lowered.rsplit_once('+') {
            // `ctrl++` names the plus key.
            Some((modifiers, "")) if modifiers.ends_with('+') => {
                (modifiers.trim_end_matches('+'), "+")
            }
            Some((modifiers, key)) => (modifiers, key),
            None => ("", lowered.as_str()),
        };
        let mut ctrl = false;
        let mut alt = false;
        for modifier in modifiers.split('+').filter(|modifier| !modifier.is_empty()) {
            match modifier {
                "ctrl" if !ctrl => ctrl = true,
                "alt" if !alt => alt = true,
                _ => {
                    return Err(format!(
                        "`{text}` has the modifier `{modifier}`; a key takes `ctrl`, `alt`, or both"
                    ));
                }
            }
        }
        let mut characters = key.chars();
        let (Some(character), None) = (characters.next(), characters.next()) else {
            return Err(format!(
                "`{text}` does not end in one key, such as `ctrl+g` or `alt+v`"
            ));
        };
        if !ctrl && !alt {
            return Err(format!(
                "`{text}` has no `ctrl` or `alt`, so every press of it would go to `box`"
            ));
        }
        let control = if ctrl {
            // `@`, `^`, and `_` have Ctrl forms too, but they are shifted keys: a keyboard
            // protocol reports them as their unshifted key plus Shift, which depends on the layout.
            let byte = match character {
                'a'..='z' | '[' | '\\' | ']' => character as u8 & 0x1f,
                _ => {
                    return Err(format!(
                        "`{text}` has no Ctrl form `box` can tell apart; with `ctrl`, use a \
                         letter or `]`"
                    ));
                }
            };
            if RESERVED_CTRL.contains(&character) {
                return Err(format!(
                    "`{text}` is a key the shell or terminal needs; pick another, such as `ctrl+g`"
                ));
            }
            Some(byte)
        } else {
            if !character.is_ascii_lowercase() && !character.is_ascii_digit() {
                return Err(format!(
                    "`{text}` has no Alt form `box` can tell apart; with `alt` alone, use a \
                     letter or a digit"
                ));
            }
            None
        };
        if ctrl && alt && character == 'r' {
            return Err(format!(
                "`{text}` reloads the policy in the activity view; pick another"
            ));
        }
        let mut legacy = Vec::new();
        if alt {
            legacy.push(0x1b);
        }
        legacy.push(control.unwrap_or(character as u8));
        let named = |on: bool, name: &str| on.then(|| name.to_string());
        let label = [named(ctrl, "Ctrl"), named(alt, "Alt")]
            .into_iter()
            .flatten()
            .chain([character.to_ascii_uppercase().to_string()])
            .collect::<Vec<_>>()
            .join("+");
        Ok(Self {
            legacy,
            code: u32::from(character),
            modifiers: 1 + if alt { 2 } else { 0 } + if ctrl { 4 } else { 0 },
            label,
        })
    }

    /// Whether `bytes`, or the keyboard report parsed from them as code and modifiers, is this key.
    pub(crate) fn matches(&self, bytes: &[u8], report: Option<(u32, u32)>) -> bool {
        bytes == self.legacy || report == Some((self.code, self.modifiers))
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_parse_into_every_form_a_terminal_sends() {
        for (text, legacy, code, modifiers, label) in [
            ("ctrl+]", b"\x1d".as_slice(), 93, 5, "Ctrl+]"),
            ("Ctrl+G", b"\x07", 103, 5, "Ctrl+G"),
            ("alt+v", b"\x1bv", 118, 3, "Alt+V"),
            ("ctrl+alt+k", b"\x1b\x0b", 107, 7, "Ctrl+Alt+K"),
            (" alt+ctrl+] ", b"\x1b\x1d", 93, 7, "Ctrl+Alt+]"),
        ] {
            let key = Key::parse(text).unwrap();
            assert_eq!(
                (
                    key.legacy.as_slice(),
                    key.code,
                    key.modifiers,
                    key.to_string().as_str()
                ),
                (legacy, code, modifiers, label),
                "{text}"
            );
            assert!(key.matches(legacy, None));
            assert!(key.matches(b"", Some((code, modifiers))));
            assert!(!key.matches(b"x", Some((code, 1))));
        }
    }

    #[test]
    fn keys_the_agent_or_terminal_needs_are_refused() {
        for (text, reason) in [
            ("ctrl+c", "the shell or terminal needs"),
            ("ctrl+z", "the shell or terminal needs"),
            ("ctrl+\\", "the shell or terminal needs"),
            ("ctrl+[", "the shell or terminal needs"),
            ("ctrl+alt+r", "reloads the policy"),
            ("g", "no `ctrl` or `alt`"),
            ("shift+g", "the modifier `shift`"),
            ("ctrl+ctrl+g", "the modifier `ctrl`"),
            ("ctrl+1", "no Ctrl form"),
            ("ctrl+_", "no Ctrl form"),
            ("ctrl+^", "no Ctrl form"),
            ("ctrl+@", "no Ctrl form"),
            ("alt+[", "no Alt form"),
            ("ctrl+gg", "one key"),
            ("ctrl+", "one key"),
        ] {
            let error = Key::parse(text).unwrap_err();
            assert!(error.contains(reason), "{text}: {error}");
        }
    }

    #[test]
    fn the_config_file_sets_the_view_key_and_refuses_what_it_cannot_read() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("config.toml");
        assert_eq!(KeyBindings::read(&path).unwrap(), KeyBindings::default());
        std::fs::write(&path, "[starters]\nadd = []\n").unwrap();
        assert_eq!(
            KeyBindings::read(&path).unwrap().activity_view.to_string(),
            "Ctrl+]"
        );
        std::fs::write(&path, "[key-bindings]\nactivity-view = \"ctrl+g\"\n").unwrap();
        assert_eq!(
            KeyBindings::read(&path).unwrap().activity_view.to_string(),
            "Ctrl+G"
        );
        for (text, reason) in [
            ("key-bindings = 1\n", "`key-bindings` is not a table"),
            (
                "[key-bindings]\nreload = \"ctrl+g\"\n",
                "the unknown key `reload`",
            ),
            ("[key-bindings]\nactivity-view = 7\n", "is not a string"),
            (
                "[key-bindings]\nactivity-view = \"ctrl+c\"\n",
                "`key-bindings.activity-view`",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            let error = KeyBindings::read(&path).unwrap_err().to_string();
            assert!(error.contains(reason), "{text}: {error}");
            assert!(error.contains("config.toml"), "{error}");
        }
    }
}
