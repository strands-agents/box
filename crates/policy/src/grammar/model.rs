//! The checked tool grammar that loading builds from its table.

use std::borrow::Borrow;
use std::collections::BTreeMap;

use super::format::{
    CaseSpec, GrammarFile, OperandSpec, OptionSpec, ShellActionSpec, ValueSpec, WhenSpec,
};
use super::shell_grammar::ShellGrammar;
use super::{GrammarRefusal, OptionFault, Place};
use crate::schema::cedar_identifier;

/// The action that a command line raises when no shell action of its grammar matches it.
pub(crate) const UNMODELED_ACTION: &str = "unmodeled";

/// The name of one `[shell.<action>]` table of a checked grammar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ActionName(String);

/// The name of one `[effects]` entry of a checked grammar.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EffectName(String);

impl ActionName {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl EffectName {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for EffectName {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// One tool grammar, read and checked.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(crate) struct Grammar {
    pub(super) name: String,
    pub(super) version: u32,
    pub(super) program: String,
    pub(super) effects: BTreeMap<EffectName, String>,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "compiling reads these tables into `shell`")
    )]
    pub(super) global_options: BTreeMap<String, ShellOption>,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "compiling reads these tables into `shell`")
    )]
    pub(super) actions: BTreeMap<ActionName, ShellAction>,
    shell: ShellGrammar,
}

/// One `[shell.<action>]` table.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(crate) struct ShellAction {
    pub(super) usage: String,
    pub(super) aliases: Vec<Vec<String>>,
    pub(super) adds: Vec<EffectName>,
    pub(super) options: BTreeMap<String, ShellOption>,
    pub(super) operands: BTreeMap<String, Operand>,
    pub(super) options_first: bool,
}

/// One option of a shell action or of `[global]`.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(crate) struct ShellOption {
    pub(super) flags: Vec<String>,
    pub(super) value: OptionValue,
    pub(super) repeated: bool,
    pub(super) anywhere: bool,
    pub(super) overrides: bool,
    pub(super) effects: EffectChanges,
}

/// One operand of a shell action.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(crate) struct Operand {
    pub(super) rest: bool,
    pub(super) effects: EffectChanges,
}

/// Whether an option takes a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OptionValue {
    None,
    Required,
    Optional,
    OptionalNext,
    Boolean,
    Many,
}

impl OptionValue {
    /// Whether the option records a Bool and not the words it takes.
    pub(crate) fn is_flag(self) -> bool {
        matches!(self, Self::None | Self::Boolean)
    }
}

/// The patterns an option or operand value is like, and the declared effects it adds or removes.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Default)]
pub(crate) struct EffectChanges {
    pub(super) patterns: Patterns,
    pub(super) case: LetterCase,
    pub(super) adds: Vec<EffectName>,
    pub(super) removes: Vec<EffectName>,
    pub(super) when: Vec<When>,
}

/// The effects one `when` entry adds or removes when a value matches its patterns.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) struct WhenChanges {
    pub(super) patterns: Patterns,
    pub(super) adds: Vec<EffectName>,
    pub(super) removes: Vec<EffectName>,
}

/// What one `when` entry does when a value matches its patterns.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(crate) enum When {
    Effects(WhenChanges),
    /// Makes the line `unmodeled`. It keeps its own `case`, so an action option that overrides a
    /// global option matches the global's entry as the global does.
    Unmodeled {
        patterns: Patterns,
        case: LetterCase,
    },
}

impl When {
    /// The patterns that a value must match for this entry to apply.
    pub(super) fn patterns(&self) -> &Patterns {
        match self {
            Self::Effects(changes) => &changes.patterns,
            Self::Unmodeled { patterns, .. } => patterns,
        }
    }
}

/// A value matches when it is like a `like` pattern, or `like` is empty, and like no `not_like` pattern.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Default)]
pub(crate) struct Patterns {
    pub(super) like: Vec<String>,
    pub(super) not_like: Vec<String>,
}

/// Whether patterns compare letters exactly, or after ASCII lowercasing of both sides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum LetterCase {
    #[default]
    Sensitive,
    Insensitive,
}

impl Patterns {
    pub(super) fn is_empty(&self) -> bool {
        self.like.is_empty() && self.not_like.is_empty()
    }
}

impl Grammar {
    /// Check `file` and build the grammar it describes.
    pub(super) fn read(file: GrammarFile) -> Result<Self, GrammarRefusal> {
        let version = match &file.version {
            None => {
                return Err(GrammarRefusal::MissingVersion {
                    place: Place::Version,
                });
            }
            Some(toml::Value::Integer(version)) if *version >= 1 => u32::try_from(*version)
                .map_err(|_| GrammarRefusal::BadVersion {
                    place: Place::Version,
                    value: version.to_string(),
                })?,
            Some(other) => {
                return Err(GrammarRefusal::BadVersion {
                    place: Place::Version,
                    value: other.to_string(),
                });
            }
        };
        identifier(Place::Name, &file.name)?;
        if file.program.is_empty()
            || file.program.contains('/')
            || file.program.chars().any(char::is_whitespace)
        {
            return Err(GrammarRefusal::BadProgram {
                place: Place::Program,
                program: file.program,
            });
        }
        let mut effects = BTreeMap::new();
        for (effect, description) in file.effects {
            identifier(Place::Effect(effect.clone()), &effect)?;
            effects.insert(EffectName(effect), description);
        }
        let mut global_options = BTreeMap::new();
        let mut global_flags = BTreeMap::new();
        for (name, spec) in file.global.options {
            let place = Place::GlobalOption(name.clone());
            identifier(place.clone(), &name)?;
            let option = ShellOption::read(spec, &place, &effects, true)?;
            claim_flags(&mut global_flags, &option, &place)?;
            global_options.insert(name, option);
        }
        let mut actions = BTreeMap::new();
        let mut spellings: BTreeMap<Vec<String>, String> = BTreeMap::new();
        for (name, spec) in file.shell {
            let action = ShellAction::read(&name, spec, &file.program, &effects)?;
            for alias in &action.aliases {
                if let Some(other) = spellings.insert(alias.clone(), name.clone()) {
                    return Err(GrammarRefusal::SpellingTaken {
                        place: Place::ActionAliases(name),
                        spelling: alias.join(" "),
                        other: Box::new(Place::Action(other)),
                    });
                }
            }
            actions.insert(ActionName(name), action);
        }
        let shell = ShellGrammar::compile(&file.program, &global_options, &actions)?;
        Ok(Self {
            name: file.name,
            version,
            program: file.program,
            effects,
            global_options,
            actions,
            shell,
        })
    }

    /// The shell grammar compiled from the usage lines of this grammar.
    pub(crate) fn shell(&self) -> &ShellGrammar {
        &self.shell
    }
}

impl ShellAction {
    fn read(
        name: &str,
        spec: ShellActionSpec,
        program: &str,
        effects: &BTreeMap<EffectName, String>,
    ) -> Result<Self, GrammarRefusal> {
        let place = Place::Action(name.to_string());
        identifier(place.clone(), name)?;
        if name == UNMODELED_ACTION {
            return Err(GrammarRefusal::ReservedAction { place });
        }
        let first = spec.usage.split_whitespace().next().unwrap_or_default();
        if first != program {
            return Err(GrammarRefusal::UsageDisagrees {
                place: Place::ActionUsage(name.to_string()),
                first: first.to_string(),
                program: program.to_string(),
            });
        }
        let mut aliases = Vec::new();
        for alias in spec.aliases {
            let words: Vec<String> = alias.split_whitespace().map(str::to_string).collect();
            if words.is_empty() || !words.iter().all(|word| command_word(word)) {
                return Err(GrammarRefusal::BadAlias {
                    place: Place::ActionAliases(name.to_string()),
                    alias,
                });
            }
            aliases.push(words);
        }
        let adds = declared(&Place::ActionAdds(name.to_string()), spec.adds, effects)?;
        let mut options = BTreeMap::new();
        let mut flags = BTreeMap::new();
        for (option, option_spec) in spec.options {
            let place = Place::ActionOption {
                action: name.to_string(),
                option: option.clone(),
            };
            identifier(place.clone(), &option)?;
            let shell_option = ShellOption::read(option_spec, &place, effects, false)?;
            claim_flags(&mut flags, &shell_option, &place)?;
            options.insert(option, shell_option);
        }
        let mut operands = BTreeMap::new();
        for (operand, operand_spec) in spec.operands {
            let place = Place::Operand {
                action: name.to_string(),
                operand: operand.clone(),
            };
            identifier(place.clone(), &operand)?;
            operands.insert(operand, Operand::read(operand_spec, &place, effects)?);
        }
        Ok(Self {
            usage: spec.usage,
            aliases,
            adds,
            options,
            operands,
            options_first: spec.options_first,
        })
    }
}

impl ShellOption {
    fn read(
        spec: OptionSpec,
        place: &Place,
        effects: &BTreeMap<EffectName, String>,
        global: bool,
    ) -> Result<Self, GrammarRefusal> {
        let refuse = |fault| {
            Err(GrammarRefusal::BadOption {
                place: place.clone(),
                fault,
            })
        };
        if spec.flag.is_empty() {
            return refuse(OptionFault::NoFlag);
        }
        if let Some(flag) = spec.flag.iter().find(|flag| !readable_flag(flag)) {
            return refuse(OptionFault::MalformedFlag(flag.clone()));
        }
        let value = match spec.value {
            ValueSpec::None => OptionValue::None,
            ValueSpec::Required => OptionValue::Required,
            ValueSpec::Optional => OptionValue::Optional,
            ValueSpec::OptionalNext => OptionValue::OptionalNext,
            ValueSpec::Boolean => OptionValue::Boolean,
            ValueSpec::Many => OptionValue::Many,
        };
        if value.is_flag()
            && (!spec.like.is_empty()
                || !spec.not_like.is_empty()
                || !spec.when.is_empty()
                || spec.case.is_some())
        {
            return refuse(OptionFault::PatternWithoutValue);
        }
        if value.is_flag() && spec.repeated {
            return refuse(OptionFault::RepeatedWithoutValue);
        }
        if spec.anywhere && !global {
            return refuse(OptionFault::AnywhereOnAction);
        }
        if spec.overrides && global {
            return refuse(OptionFault::OverridesOnGlobal);
        }
        Ok(Self {
            flags: spec.flag,
            value,
            repeated: spec.repeated,
            anywhere: spec.anywhere,
            overrides: spec.overrides,
            effects: EffectChanges::read(
                place,
                WhenSpec {
                    like: spec.like,
                    not_like: spec.not_like,
                    adds: spec.adds,
                    removes: spec.removes,
                    unmodeled: false,
                },
                spec.case,
                spec.when,
                effects,
            )?,
        })
    }
}

impl Operand {
    fn read(
        spec: OperandSpec,
        place: &Place,
        effects: &BTreeMap<EffectName, String>,
    ) -> Result<Self, GrammarRefusal> {
        Ok(Self {
            rest: spec.rest,
            effects: EffectChanges::read(
                place,
                WhenSpec {
                    like: spec.like,
                    not_like: spec.not_like,
                    adds: spec.adds,
                    removes: spec.removes,
                    unmodeled: false,
                },
                spec.case,
                spec.when,
                effects,
            )?,
        })
    }
}

impl EffectChanges {
    fn read(
        place: &Place,
        entry: WhenSpec,
        case: Option<CaseSpec>,
        when: Vec<WhenSpec>,
        effects: &BTreeMap<EffectName, String>,
    ) -> Result<Self, GrammarRefusal> {
        let own = WhenChanges::read(place, entry, effects)?;
        let letter_case = match case {
            None | Some(CaseSpec::Sensitive) => LetterCase::Sensitive,
            Some(CaseSpec::Insensitive) => LetterCase::Insensitive,
        };
        let when = when
            .into_iter()
            .map(|entry| {
                let unmodeled = entry.unmodeled;
                if unmodeled && (!entry.adds.is_empty() || !entry.removes.is_empty()) {
                    return Err(GrammarRefusal::UnmodeledWithEffects {
                        place: place.clone(),
                    });
                }
                let entry = WhenChanges::read(place, entry, effects)?;
                if entry.patterns.is_empty() {
                    return Err(GrammarRefusal::WhenWithoutPattern {
                        place: place.clone(),
                    });
                }
                Ok(if unmodeled {
                    When::Unmodeled {
                        patterns: entry.patterns,
                        case: letter_case,
                    }
                } else {
                    When::Effects(entry)
                })
            })
            .collect::<Result<Vec<_>, GrammarRefusal>>()?;
        if case.is_some() && own.patterns.is_empty() && when.is_empty() {
            return Err(GrammarRefusal::CaseWithoutPattern {
                place: place.clone(),
            });
        }
        Ok(Self {
            patterns: own.patterns,
            case: letter_case,
            adds: own.adds,
            removes: own.removes,
            when,
        })
    }
}

impl WhenChanges {
    fn read(
        place: &Place,
        entry: WhenSpec,
        effects: &BTreeMap<EffectName, String>,
    ) -> Result<Self, GrammarRefusal> {
        if !entry.not_like.is_empty() && !entry.removes.is_empty() {
            return Err(GrammarRefusal::NegatedRemoval {
                place: place.clone(),
            });
        }
        if let Some(pattern) = entry.not_like.iter().find(|pattern| has_wildcard(pattern)) {
            return Err(GrammarRefusal::WildcardNotLike {
                place: place.clone(),
                pattern: pattern.clone(),
            });
        }
        Ok(Self {
            patterns: Patterns {
                like: entry.like,
                not_like: entry.not_like,
            },
            adds: declared(place, entry.adds, effects)?,
            removes: declared(place, entry.removes, effects)?,
        })
    }
}

/// Whether `pattern` holds a `*` that is not escaped as `\*`.
fn has_wildcard(pattern: &str) -> bool {
    let mut characters = pattern.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\\' if characters.peek() == Some(&'*') => {
                characters.next();
            }
            '*' => return true,
            _ => {}
        }
    }
    false
}

/// Whether `word` is a command word: spelled like one, and not all uppercase.
pub(super) fn command_word(word: &str) -> bool {
    spelled_like_a_command_word(word) && !all_uppercase(word)
}

/// Whether `word` is one optional `+`, then `[A-Za-z0-9][A-Za-z0-9_-]*`.
pub(super) fn spelled_like_a_command_word(word: &str) -> bool {
    let mut characters = word.strip_prefix('+').unwrap_or(word).chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        })
}

/// Whether `word` has an uppercase letter and no lowercase letter, as `FILE` does.
pub(super) fn all_uppercase(word: &str) -> bool {
    word.chars().any(|character| character.is_ascii_uppercase())
        && !word.chars().any(|character| character.is_ascii_lowercase())
}

/// Whether a command line can give `flag`: `--` and a name with no `=`, or `-` and one character.
fn readable_flag(flag: &str) -> bool {
    if let Some(long) = flag.strip_prefix("--") {
        !long.is_empty() && !long.contains('=')
    } else if let Some(short) = flag.strip_prefix('-') {
        let mut characters = short.chars();
        matches!((characters.next(), characters.next()), (Some(_), None))
    } else {
        false
    }
}

fn claim_flags(
    claimed: &mut BTreeMap<String, Place>,
    option: &ShellOption,
    place: &Place,
) -> Result<(), GrammarRefusal> {
    for flag in &option.flags {
        if let Some(other) = claimed.insert(flag.clone(), place.clone()) {
            return Err(GrammarRefusal::FlagTaken {
                place: place.clone(),
                flag: flag.clone(),
                other: Box::new(other),
            });
        }
    }
    Ok(())
}

/// Whether `name` is an identifier that a Cedar name carries unchanged.
pub(super) fn is_identifier(name: &str) -> bool {
    !name.is_empty() && cedar_identifier(name) == name
}

fn identifier(place: Place, name: &str) -> Result<(), GrammarRefusal> {
    if is_identifier(name) {
        Ok(())
    } else {
        Err(GrammarRefusal::NotIdentifier {
            place,
            name: name.to_string(),
        })
    }
}

/// The declared effect that each of `names` refers to.
fn declared(
    place: &Place,
    names: Vec<String>,
    effects: &BTreeMap<EffectName, String>,
) -> Result<Vec<EffectName>, GrammarRefusal> {
    names
        .into_iter()
        .map(|name| match effects.get_key_value(name.as_str()) {
            Some((effect, _)) => Ok(effect.clone()),
            None => Err(GrammarRefusal::UndeclaredEffect {
                place: place.clone(),
                effect: name,
            }),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn effects(values: &[&str]) -> Vec<EffectName> {
        values
            .iter()
            .map(|value| EffectName(value.to_string()))
            .collect()
    }

    fn patterns(like: &[&str], not_like: &[&str]) -> Patterns {
        Patterns {
            like: strings(like),
            not_like: strings(not_like),
        }
    }

    fn changes(like: &[&str], adds: &[&str], removes: &[&str]) -> EffectChanges {
        EffectChanges {
            patterns: patterns(like, &[]),
            case: LetterCase::Sensitive,
            adds: effects(adds),
            removes: effects(removes),
            when: Vec::new(),
        }
    }

    #[test]
    fn a_command_word_is_literal_and_may_start_with_one_plus() {
        for word in [
            "push",
            "payment_intents",
            "test_helpers",
            "emptyTrash",
            "batchUpdate",
            "Xy",
            "3d",
            "3D_x",
            "+send",
            "+Send_2-x",
        ] {
            assert!(command_word(word), "{word:?} is a command word");
        }
        for word in [
            "", "+", "++send", "+-send", "+_send", "-send", "_send", "send+", "a.b", "a/b", "é",
            "<send>", "+<send>", "X", "FILE", "DEP_ID", "+SEND", "3D",
        ] {
            assert!(!command_word(word), "{word:?} is not a command word");
        }
    }

    #[test]
    fn every_nested_field_reads_into_its_own_place() {
        let text = r#"
name = "git"
program = "git"
format = 1
version = 2

[effects]
force_push = "Replaces commits on a remote branch"
network = "Contacts a remote repository"
override_config = "Overrides git configuration for this one command"

[global]
options.config = { flag = "-c", value = "required", repeated = true, adds = ["override_config"] }
options.directory = { flag = "-C", value = "many", anywhere = true }

[shell.push]
usage = "git [global options] push [options] [<refspec>...]"
aliases = ["send"]
adds = ["network"]
options.lease = { flag = ["--force-with-lease"], value = "optional", like = ["*:*", "*"], when = [{ like = "*", adds = ["force_push"], removes = ["network"] }] }
options.dry_run = { flag = ["-n", "--dry-run"], removes = ["force_push"] }
operands.refspec = { like = "+*", adds = ["force_push"], removes = ["network"], case = "insensitive", when = [{ like = ["a", "b"] }, { not_like = "c", adds = ["network"] }, { like = "-*", unmodeled = true }], rest = true }
"#;
        let option = |flags: &[&str], value, repeated, anywhere, effects| ShellOption {
            flags: strings(flags),
            value,
            repeated,
            anywhere,
            overrides: false,
            effects,
        };
        let lease = EffectChanges {
            when: vec![When::Effects(WhenChanges {
                patterns: patterns(&["*"], &[]),
                adds: effects(&["force_push"]),
                removes: effects(&["network"]),
            })],
            ..changes(&["*:*", "*"], &[], &[])
        };
        let refspec = EffectChanges {
            case: LetterCase::Insensitive,
            when: vec![
                When::Effects(WhenChanges {
                    patterns: patterns(&["a", "b"], &[]),
                    adds: Vec::new(),
                    removes: Vec::new(),
                }),
                When::Effects(WhenChanges {
                    patterns: patterns(&[], &["c"]),
                    adds: effects(&["network"]),
                    removes: Vec::new(),
                }),
                When::Unmodeled {
                    patterns: patterns(&["-*"], &[]),
                    case: LetterCase::Insensitive,
                },
            ],
            ..changes(&["+*"], &["force_push"], &["network"])
        };
        let global_options = BTreeMap::from([
            (
                "config".to_string(),
                option(
                    &["-c"],
                    OptionValue::Required,
                    true,
                    false,
                    changes(&[], &["override_config"], &[]),
                ),
            ),
            (
                "directory".to_string(),
                option(
                    &["-C"],
                    OptionValue::Many,
                    false,
                    true,
                    changes(&[], &[], &[]),
                ),
            ),
        ]);
        let actions = BTreeMap::from([(
            ActionName("push".to_string()),
            ShellAction {
                usage: "git [global options] push [options] [<refspec>...]".to_string(),
                aliases: vec![strings(&["send"])],
                adds: effects(&["network"]),
                options: BTreeMap::from([
                    (
                        "dry_run".to_string(),
                        option(
                            &["-n", "--dry-run"],
                            OptionValue::None,
                            false,
                            false,
                            changes(&[], &[], &["force_push"]),
                        ),
                    ),
                    (
                        "lease".to_string(),
                        option(
                            &["--force-with-lease"],
                            OptionValue::Optional,
                            false,
                            false,
                            lease,
                        ),
                    ),
                ]),
                operands: BTreeMap::from([(
                    "refspec".to_string(),
                    Operand {
                        rest: true,
                        effects: refspec,
                    },
                )]),
                options_first: false,
            },
        )]);
        let grammar = ShellGrammar::compile("git", &global_options, &actions)
            .expect("the expected grammar compiles");
        let expected = Grammar {
            name: "git".to_string(),
            version: 2,
            program: "git".to_string(),
            effects: BTreeMap::from(
                [
                    ("force_push", "Replaces commits on a remote branch"),
                    ("network", "Contacts a remote repository"),
                    (
                        "override_config",
                        "Overrides git configuration for this one command",
                    ),
                ]
                .map(|(name, description)| (EffectName(name.to_string()), description.to_string())),
            ),
            global_options,
            actions,
            shell: grammar,
        };

        assert_eq!(Grammar::parse(text).expect("the grammar loads"), expected);
    }
}
