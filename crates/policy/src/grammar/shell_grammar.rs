//! The shell grammar that compiling a grammar's usage lines builds.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{
    ActionName, EffectChanges, EffectName, OptionValue, ShellAction, ShellOption, When,
};
use super::usage::{Separator, Usage};
use super::{GrammarRefusal, Place};

/// What the shell grammar made of one command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Parsed {
    Action {
        action: ActionName,
        fields: BTreeMap<String, FieldValue>,
        effects: BTreeSet<EffectName>,
    },
    Unmodeled,
}

/// The value of one field that a command line gives its action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldValue {
    Bool(bool),
    String(String),
    Set(Vec<String>),
}

/// The `context.input` attributes that the schema gives every action of a grammar.
pub(crate) const BASE_FIELDS: [&str; 6] = [
    "program",
    "program_path",
    "cwd",
    "args",
    "effects",
    "credential_reads",
];

/// Every shell action of one grammar, compiled from its usage lines.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(crate) struct ShellGrammar {
    pub(super) globals: OptionTable,
    pub(super) toolchain: bool,
    pub(super) bare: bool,
    pub(super) actions: Vec<ActionGrammar>,
}

/// The grammar of one shell action.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(super) struct ActionGrammar {
    pub(super) name: ActionName,
    pub(super) spellings: Vec<Vec<String>>,
    pub(super) globals: bool,
    pub(super) toolchain: Option<String>,
    pub(super) adds: Vec<EffectName>,
    pub(super) between: OptionTable,
    pub(super) after: OptionTable,
    pub(super) operands: Vec<OperandSlot>,
    pub(super) separator: Separator,
    pub(super) options_first: bool,
    pub(super) fields: Vec<Field>,
}

/// The options that one position of a command line accepts, by flag.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Default)]
pub(super) struct OptionTable {
    pub(super) flags: BTreeMap<String, OptionSlot>,
}

/// One option as a command line reads it.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone)]
pub(super) struct OptionSlot {
    pub(super) field: String,
    pub(super) value: OptionValue,
    pub(super) repeated: bool,
}

/// One operand position of a usage line.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(super) struct OperandSlot {
    pub(super) required: bool,
    pub(super) variadic: bool,
    pub(super) rest: bool,
}

/// One field of an action, and where its value comes from.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(super) struct Field {
    pub(super) name: String,
    pub(super) kind: FieldKind,
    pub(super) source: FieldSource,
}

/// The type of one field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldKind {
    Bool,
    String,
    Set,
}

/// Where the value of a field comes from.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug)]
pub(super) enum FieldSource {
    Option(EffectChanges),
    Operand(usize, EffectChanges),
    Toolchain(EffectChanges),
}

impl ShellGrammar {
    /// Compile the usage line of each shell action of a grammar for `program`.
    pub(super) fn compile(
        program: &str,
        global_options: &BTreeMap<String, ShellOption>,
        actions: &BTreeMap<ActionName, ShellAction>,
    ) -> Result<Self, GrammarRefusal> {
        let mut spellings: BTreeMap<Vec<String>, String> = BTreeMap::new();
        for (name, action) in actions {
            for alias in &action.aliases {
                spellings.insert(alias.clone(), name.as_str().to_string());
            }
        }
        let anywhere = OptionTable::of(global_options, |option| option.anywhere);
        let mut compiled = Vec::new();
        for (name, action) in actions {
            compiled.push(ActionGrammar::compile(
                name,
                action,
                program,
                global_options,
                &anywhere,
                &mut spellings,
            )?);
        }
        if let Some(selector) = compiled.iter().find(|action| action.toolchain.is_some()) {
            for action in &compiled {
                for (index, spelling) in action.spellings.iter().enumerate() {
                    if spelling.first().is_some_and(|word| word.starts_with('+')) {
                        let name = action.name.as_str().to_string();
                        return Err(GrammarRefusal::PlusBesideToolchain {
                            place: if index == 0 {
                                Place::ActionUsage(name)
                            } else {
                                Place::ActionAliases(name)
                            },
                            spelling: spelling.join(" "),
                            other: Box::new(Place::ActionUsage(selector.name.as_str().to_string())),
                        });
                    }
                }
            }
        }
        Ok(Self {
            globals: OptionTable::of(global_options, |_| true),
            toolchain: compiled.iter().any(|action| action.toolchain.is_some()),
            bare: compiled
                .iter()
                .any(|action| action.spellings.iter().any(Vec::is_empty)),
            actions: compiled,
        })
    }

    /// The name of each action, and the name and type of each of its fields.
    pub(crate) fn action_fields(
        &self,
    ) -> impl Iterator<Item = (&ActionName, Vec<(&str, FieldKind)>)> {
        self.actions.iter().map(|action| {
            (
                &action.name,
                action
                    .fields
                    .iter()
                    .map(|field| (field.name.as_str(), field.kind))
                    .collect(),
            )
        })
    }
}

impl ActionGrammar {
    fn compile(
        name: &ActionName,
        action: &ShellAction,
        program: &str,
        global_options: &BTreeMap<String, ShellOption>,
        anywhere: &OptionTable,
        spellings: &mut BTreeMap<Vec<String>, String>,
    ) -> Result<Self, GrammarRefusal> {
        let place = Place::Action(name.as_str().to_string());
        let usage =
            Usage::read(&action.usage, program).map_err(|fault| GrammarRefusal::BadUsage {
                place: Place::ActionUsage(name.as_str().to_string()),
                fault,
            })?;
        let bare = usage.words.is_empty();
        if let Some(other) = spellings.insert(usage.words.clone(), name.as_str().to_string()) {
            if bare {
                return Err(GrammarRefusal::SecondBareAction {
                    place,
                    other: Box::new(Place::Action(other)),
                });
            }
            return Err(GrammarRefusal::SpellingTaken {
                place,
                spelling: usage.words.join(" "),
                other: Box::new(Place::Action(other)),
            });
        }
        if !action.options.is_empty() && !usage.options {
            return Err(GrammarRefusal::OptionsNotInUsage { place });
        }
        let every_global = OptionTable::of(global_options, |_| true);
        let reachable = if bare { &every_global } else { anywhere };
        if action.options_first && usage.separator != Separator::None {
            return Err(GrammarRefusal::OptionsFirstWithSeparator { place });
        }
        if action.options_first && usage.globals && !reachable.flags.is_empty() {
            return Err(GrammarRefusal::OptionsFirstWithAnywhere { place });
        }
        let overrides = |option: &String| {
            usage.globals
                && action
                    .options
                    .get(option)
                    .is_some_and(|shell_option| shell_option.overrides)
        };
        for (option, shell_option) in &action.options {
            let option_place = || Place::ActionOption {
                action: name.as_str().to_string(),
                option: option.clone(),
            };
            if shell_option.overrides {
                let Some(global) = global_options
                    .get(option)
                    .filter(|global| global.anywhere && usage.globals)
                else {
                    return Err(GrammarRefusal::NothingToOverride {
                        place: option_place(),
                    });
                };
                let mut flags = shell_option.flags.clone();
                let mut global_flags = global.flags.clone();
                flags.sort();
                global_flags.sort();
                if flags != global_flags
                    || shell_option.value != global.value
                    || shell_option.repeated != global.repeated
                {
                    return Err(GrammarRefusal::BadOverride {
                        place: option_place(),
                        other: Box::new(Place::GlobalOption(option.clone())),
                    });
                }
                continue;
            }
            if usage.globals
                && let Some((flag, global)) = shell_option
                    .flags
                    .iter()
                    .find_map(|flag| reachable.flags.get(flag).map(|slot| (flag, slot)))
            {
                return Err(GrammarRefusal::FlagTaken {
                    place: option_place(),
                    flag: flag.clone(),
                    other: Box::new(Place::GlobalOption(global.field.clone())),
                });
            }
        }
        let operand_place = |operand: &str| Place::Operand {
            action: name.as_str().to_string(),
            operand: operand.to_string(),
        };
        if let Some(operand) = action.operands.keys().find(|operand| {
            usage.toolchain.as_ref() != Some(*operand)
                && !usage.operands.iter().any(|slot| &slot.name == *operand)
        }) {
            return Err(GrammarRefusal::OperandNotInUsage {
                place: operand_place(operand),
            });
        }

        let mut fields = Vec::new();
        if usage.globals {
            fields.extend(
                global_options
                    .iter()
                    .filter(|(option, _)| !overrides(option))
                    .map(option_field),
            );
        }
        fields.extend(action.options.iter().map(|(option, shell_option)| {
            let mut field = option_field((option, shell_option));
            // An override takes the place of the global option's effects, but an `unmodeled` entry
            // says how the program reads the flag's value, so the override keeps it.
            if overrides(option)
                && let Some(global) = global_options.get(option)
                && let FieldSource::Option(changes) = &mut field.source
            {
                changes.when.extend(
                    global
                        .effects
                        .when
                        .iter()
                        .filter(|when| matches!(when, When::Unmodeled { .. }))
                        .cloned(),
                );
            }
            field
        }));
        let mut operands = Vec::new();
        for (index, placeholder) in usage.operands.iter().enumerate() {
            let declared = action.operands.get(&placeholder.name);
            let rest = declared.is_some_and(|operand| operand.rest);
            let alone = usage.operands.len() == 1 && placeholder.variadic;
            if rest && (!alone || matches!(usage.separator, Separator::Required(_))) {
                return Err(GrammarRefusal::BadRest {
                    place: operand_place(&placeholder.name),
                });
            }
            let changes = declared.map(|operand| operand.effects.clone());
            fields.push(Field {
                name: placeholder.name.clone(),
                kind: if placeholder.variadic {
                    FieldKind::Set
                } else {
                    FieldKind::String
                },
                source: FieldSource::Operand(index, changes.unwrap_or_default()),
            });
            operands.push(OperandSlot {
                required: placeholder.required,
                variadic: placeholder.variadic,
                rest,
            });
        }
        if let Some(toolchain) = &usage.toolchain {
            let declared = action.operands.get(toolchain);
            if declared.is_some_and(|operand| operand.rest) {
                return Err(GrammarRefusal::BadRest {
                    place: operand_place(toolchain),
                });
            }
            if let Some(pattern) = declared.and_then(|operand| {
                let changes = &operand.effects;
                changes
                    .patterns
                    .like
                    .iter()
                    .chain(&changes.patterns.not_like)
                    .chain(changes.when.iter().flat_map(|when| {
                        when.patterns().like.iter().chain(&when.patterns().not_like)
                    }))
                    .find(|pattern| pattern.starts_with('+'))
            }) {
                return Err(GrammarRefusal::ToolchainPattern {
                    place: operand_place(toolchain),
                    pattern: pattern.clone(),
                });
            }
            fields.push(Field {
                name: toolchain.clone(),
                kind: FieldKind::String,
                source: FieldSource::Toolchain(
                    declared
                        .map(|operand| operand.effects.clone())
                        .unwrap_or_default(),
                ),
            });
        }
        if let Some(field) = fields
            .iter()
            .find(|field| BASE_FIELDS.contains(&field.name.as_str()))
        {
            return Err(GrammarRefusal::ReservedField {
                place,
                field: field.name.clone(),
            });
        }
        if let Some(field) = fields.iter().find(|field| field.name.starts_with("__")) {
            return Err(GrammarRefusal::CedarReservedField {
                place,
                field: field.name.clone(),
            });
        }
        let mut names = BTreeSet::new();
        if let Some(field) = fields.iter().find(|field| !names.insert(&field.name)) {
            return Err(GrammarRefusal::FieldTaken {
                place,
                field: field.name.clone(),
            });
        }

        let mut after = OptionTable::of(&action.options, |_| true);
        let mut between = OptionTable::default();
        if usage.globals {
            after.flags.extend(reachable.flags.clone());
            between = anywhere.clone();
        }
        let mut action_spellings = vec![usage.words];
        action_spellings.extend(action.aliases.iter().cloned());
        Ok(Self {
            name: name.clone(),
            spellings: action_spellings,
            globals: usage.globals,
            toolchain: usage.toolchain,
            adds: action.adds.clone(),
            between,
            after,
            operands,
            separator: usage.separator,
            options_first: action.options_first,
            fields,
        })
    }
}

impl OptionTable {
    fn of(options: &BTreeMap<String, ShellOption>, keep: impl Fn(&ShellOption) -> bool) -> Self {
        let flags = options
            .iter()
            .filter(|(_, option)| keep(option))
            .flat_map(|(name, option)| {
                option.flags.iter().map(|flag| {
                    (
                        flag.clone(),
                        OptionSlot {
                            field: name.clone(),
                            value: option.value,
                            repeated: option.repeated,
                        },
                    )
                })
            })
            .collect();
        Self { flags }
    }
}

fn option_field((name, option): (&String, &ShellOption)) -> Field {
    Field {
        name: name.clone(),
        kind: match option.value {
            OptionValue::None | OptionValue::Boolean => FieldKind::Bool,
            OptionValue::Many => FieldKind::Set,
            _ if option.repeated => FieldKind::Set,
            _ => FieldKind::String,
        },
        source: FieldSource::Option(option.effects.clone()),
    }
}
