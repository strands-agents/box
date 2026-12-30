use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::detect::{self, Detect, Line, Reading, Source};
use crate::error::Error;
use crate::files::io_error;
use crate::host::Host;
use crate::lang::{self, Declaration, Lookup, VENDORED};
use crate::prompt::{self, Entry, Paragraph, Start, Terminal};

/// The inputs that packs declare, by name.
type Declarations = BTreeMap<String, Declaration>;

/// The file that holds the settings of `box` itself.
pub(crate) const CONFIG_FILE: &str = "config.toml";

/// The folder beside the packs, and the folder in the box home, that holds one folder for each
/// starter.
pub(crate) const STARTERS: &str = "starters";

/// The file that holds a starter.
pub(crate) const STARTER_FILE: &str = "starter.toml";

/// The regions that serve Amazon Bedrock (bedrock-runtime), from AWS's "Regional availability by
/// endpoints" page, checked 2026-11-25. The region prompt offers them in this order: the pack's
/// default and the other large US regions first, then the busiest outside the US, then the rest
/// by geography. Any other region that passes the input's pattern still works.
const BEDROCK_REGIONS: &[&str] = &[
    "us-west-2",
    "us-east-1",
    "us-east-2",
    "eu-central-1",
    "eu-west-1",
    "ap-northeast-1",
    "us-west-1",
    "ca-central-1",
    "ca-west-1",
    "mx-central-1",
    "eu-central-2",
    "eu-north-1",
    "eu-south-1",
    "eu-south-2",
    "eu-west-2",
    "eu-west-3",
    "ap-east-2",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-south-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "ap-southeast-5",
    "ap-southeast-6",
    "ap-southeast-7",
    "il-central-1",
    "me-central-1",
    "me-south-1",
    "af-south-1",
    "sa-east-1",
    "us-gov-east-1",
    "us-gov-west-1",
];

/// The last segment of a pack or starter name.
pub(crate) fn short_name(pack: &str) -> &str {
    pack.rsplit('/').next().unwrap_or(pack)
}

/// The `resources/` directory that holds the packs of `lookup`.
pub(crate) fn resources_root(lookup: &Lookup) -> Option<&Path> {
    lookup.vendored.as_deref().and_then(Path::parent)
}

/// The folder of the starter `name`: `@box/<name>` in the `starters/` folder beside the packs that
/// `box` ships, and `<name>` in `~/.strands/box/starters/`.
fn starter_folder(lookup: &Lookup, name: &str) -> Option<PathBuf> {
    let (root, short) = match (name.strip_prefix(VENDORED), lookup.in_collection(name)) {
        (Some(short), _) => (resources_root(lookup)?.join(STARTERS), short),
        (None, Some(found)) => {
            let (collection, short) = found.ok()?;
            (collection.join(STARTERS), short)
        }
        (None, None) => (lookup.operator.parent()?.join(STARTERS), name),
    };
    let valid = !short.is_empty()
        && !short.starts_with('.')
        && short
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    valid.then(|| root.join(short))
}

/// The text of the starter file `path` in `folder`, refusing a symbolic link at the file, at its
/// folder, or at the `starters/` or `policies/` folder that holds it, and a file with more than
/// one hard link. Policy starters read their files through it too.
pub(crate) fn read_unlinked(folder: &Path, path: &Path) -> std::io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    for at in [folder.parent(), Some(folder)].into_iter().flatten() {
        if std::fs::symlink_metadata(at).is_ok_and(|metadata| metadata.is_symlink()) {
            return Err(std::io::Error::other(format!(
                "{} is a symbolic link; a starter is a regular file in a folder of its own",
                at.display()
            )));
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            Some(nix::libc::ELOOP) => std::io::Error::other(
                "a symbolic link; a starter is a regular file in a folder of its own",
            ),
            _ => error,
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(std::io::Error::other(
            "starter files must have exactly one hard link; use a separate copy",
        ));
    }
    std::io::read_to_string(file)
}

/// The full starter name that `name` gives: a full name as written; a short name is your
/// starter, else nothing when it names your pack, else `@box/<name>`.
fn resolve(lookup: &Lookup, name: &str) -> Option<String> {
    if name.contains('/') {
        return Some(name.to_string());
    }
    if starter_folder(lookup, name).is_some_and(|folder| folder.join(STARTER_FILE).is_file()) {
        return Some(name.to_string());
    }
    if lookup.full_name(name).is_ok_and(|pack| pack == name) {
        return None;
    }
    Some(format!("{VENDORED}{name}"))
}

/// The agent's name as a person reads it: the `label` of the starter that has the name of the
/// agent pack `agent`, else of the pack it extends that runs an agent. The menu does not change
/// it, so a team starter that lists the agent pack never names the agent.
pub(crate) fn agent_name(lookup: &Lookup, agent: &str) -> Result<Option<String>, String> {
    let mut packs = vec![agent.to_string()];
    for pack in lang::imported(lookup, &[agent.to_string()])? {
        if pack != agent && lang::runs_agent(lookup, &pack)? {
            packs.push(pack);
        }
    }
    Ok(packs.iter().find_map(|pack| {
        Starter::load(pack, lookup)
            .ok()
            .map(|starter| starter.label)
    }))
}

/// Whether the starter `name` is the own starter of the pack `pack`: it has the pack's name, or
/// it is your starter with the short name of a pack that `box` ships, which it replaces.
pub(crate) fn owns(name: &str, pack: &str) -> bool {
    name == pack || (!name.contains('/') && pack.strip_prefix(VENDORED) == Some(name))
}

/// The starters that `box` offers, in menu order, by full starter name.
#[derive(Debug, Clone, Default)]
pub(crate) struct Menu {
    pub(crate) starters: Vec<String>,
}

impl Menu {
    /// The built-in list beside the packs, changed by `~/.strands/box/config.toml`.
    pub(crate) fn load(lookup: &Lookup) -> Result<Self, Error> {
        let mut built_in = match resources_root(lookup) {
            Some(root) => {
                let path = root.join(CONFIG_FILE);
                let lists = read_lists(&path, Kind::Shipped)?.unwrap_or_default();
                if !lists.add.is_empty() || !lists.remove.is_empty() {
                    return Err(Error::Config {
                        path,
                        reason: "the built-in list uses `only`".to_string(),
                    });
                }
                lists.only.unwrap_or_default()
            }
            None => Vec::new(),
        };
        // Every starter that a layer has offered, so a `remove` of one that an earlier layer
        // already removed is no change, and a name that no layer offers is still refused.
        let mut offered = built_in.clone();
        for collection in &lookup.collections {
            let menus = crate::collection::read(collection)?;
            let path = collection.root.join(crate::collection::COLLECTION_FILE);
            change(
                &mut built_in,
                &mut offered,
                &menus.starters_remove,
                menus.starters_add,
                &path,
            )?;
            Self::checked(built_in.clone(), &path, lookup)?;
        }
        let path = lookup.config_file();
        let Some(user) = read_lists(&path, Kind::Operator)? else {
            return Self::checked(built_in, &path, lookup);
        };
        let invalid = |reason: String| Error::Config {
            path: path.clone(),
            reason,
        };
        if let Some(only) = user.only {
            if !user.add.is_empty() || !user.remove.is_empty() {
                return Err(invalid(
                    "`[starters]` holds `only` with `add` or `remove`; `only` is the whole list"
                        .to_string(),
                ));
            }
            return Self::checked(only, &path, lookup);
        }
        change(&mut built_in, &mut offered, &user.remove, user.add, &path)?;
        Self::checked(built_in, &path, lookup)
    }

    fn checked(starters: Vec<String>, path: &Path, lookup: &Lookup) -> Result<Self, Error> {
        for (index, starter) in starters.iter().enumerate() {
            match lookup.in_collection(starter) {
                Some(Err(reason)) => {
                    return Err(Error::Config {
                        path: path.to_path_buf(),
                        reason,
                    });
                }
                None if starter.contains('/') && !starter.starts_with(VENDORED) => {
                    return Err(Error::Config {
                        path: path.to_path_buf(),
                        reason: format!(
                            "`[starters]` names {starter:?}, which is not a starter name; a \
                             starter that box ships is {VENDORED}<name>"
                        ),
                    });
                }
                _ => {}
            }
            if let Some(earlier) = starters[..index]
                .iter()
                .find(|earlier| short_name(earlier) == short_name(starter))
            {
                return Err(Error::Config {
                    path: path.to_path_buf(),
                    reason: format!(
                        "the starters {earlier} and {starter} share the name {:?}; remove one of \
                         them in `[starters]`",
                        short_name(starter)
                    ),
                });
            }
        }
        Ok(Self { starters })
    }

    /// The starter in the menu that the name `name` resolves to.
    pub(crate) fn named(&self, lookup: &Lookup, name: &str) -> Option<&str> {
        let full = resolve(lookup, name)?;
        self.starters
            .iter()
            .find(|starter| **starter == full)
            .map(String::as_str)
    }

    /// The name that `--with` and `box profile create` take for the starter `name`: its short
    /// name, unless that names something else.
    pub(crate) fn spelling(lookup: &Lookup, name: &str) -> String {
        let short = short_name(name);
        if resolve(lookup, short).is_some_and(|full| full == name) {
            short.to_string()
        } else {
            name.to_string()
        }
    }
}

/// Take each of `remove` out of `starters`, then add each of `add`, as `[starters]` in `path`
/// asks; `offered` is every starter that a layer has offered.
fn change(
    starters: &mut Vec<String>,
    offered: &mut Vec<String>,
    remove: &[String],
    add: Vec<String>,
    path: &Path,
) -> Result<(), Error> {
    let invalid = |reason: String| Error::Config {
        path: path.to_path_buf(),
        reason,
    };
    for starter in remove {
        if !offered.contains(starter) {
            return Err(invalid(format!(
                "`[starters] remove` names {starter:?}, which is not in the starter menu; the \
                 menu offers {}",
                offered.join(", ")
            )));
        }
        starters.retain(|kept| kept != starter);
    }
    for starter in add {
        if starters.contains(&starter) {
            return Err(invalid(format!(
                "`[starters] add` names {starter:?}, which is already a starter"
            )));
        }
        offered.push(starter.clone());
        starters.push(starter);
    }
    Ok(())
}

/// The lists of one `[starters]` table.
#[derive(Debug, Default)]
struct Lists {
    only: Option<Vec<String>>,
    add: Vec<String>,
    remove: Vec<String>,
}

/// Which `config.toml` a reader reads: the one `box` ships beside its packs, or the operator's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Shipped,
    Operator,
}

/// The `config.toml` at `path` as a table, refusing a key that `kind` does not hold, or `None`
/// when the file is absent.
fn read_config(path: &Path, kind: Kind) -> Result<Option<toml::Table>, Error> {
    let Some(table) = read_toml(path)? else {
        return Ok(None);
    };
    let known: &[&str] = match kind {
        Kind::Shipped => &["starters", "policy-starters", "tools"],
        Kind::Operator => &["starters", "policy-starters", lang::BANNER],
    };
    if let Some(key) = table.keys().find(|key| !known.contains(&key.as_str())) {
        let holds = known
            .iter()
            .map(|key| format!("`[{key}]`"))
            .collect::<Vec<_>>()
            .join(" and ");
        return Err(Error::Config {
            path: path.to_path_buf(),
            reason: format!("`config.toml` holds the unknown key `{key}`; it holds {holds}"),
        });
    }
    Ok(Some(table))
}

/// The TOML file at `path` as a table, or `None` when the file is absent.
pub(crate) fn read_toml(path: &Path) -> Result<Option<toml::Table>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error("read", path, source)),
    };
    toml::from_str::<toml::Table>(&text)
        .map(Some)
        .map_err(|error| Error::Config {
            path: path.to_path_buf(),
            reason: error.to_string(),
        })
}

/// The strings of the list `value`, or `None` when it is not a list of strings.
pub(crate) fn string_list(value: &toml::Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_string))
        .collect()
}

/// The operator's `[banner] enabled` in the `config.toml` in the box home of `lookup`, or `None`
/// when the file or the key is absent.
pub(crate) fn banner_enabled(lookup: &Lookup) -> Result<Option<bool>, Error> {
    let path = lookup.config_file();
    let Some(table) = read_config(&path, Kind::Operator)? else {
        return Ok(None);
    };
    lang::banner_enabled(&table).map_err(|reason| Error::Config { path, reason })
}

/// The tools `box profile create` adds when `--tools` names none, by full pack name: the
/// `[tools] defaults` of the `config.toml` beside the packs `box` ships.
pub(crate) fn default_tools(lookup: &Lookup) -> Result<Vec<String>, Error> {
    let Some(root) = resources_root(lookup) else {
        return Ok(Vec::new());
    };
    let path = root.join(CONFIG_FILE);
    let invalid = |reason: String| Error::Config {
        path: path.clone(),
        reason,
    };
    let Some(table) = read_config(&path, Kind::Shipped)? else {
        return Err(invalid(
            "the `config.toml` that ships with `box` is missing; it names the default tools"
                .to_string(),
        ));
    };
    let Some(tools) = table.get("tools") else {
        return Err(invalid(
            "`config.toml` holds no `[tools] defaults`; it names the default tools".to_string(),
        ));
    };
    let tools = tools
        .as_table()
        .ok_or_else(|| invalid("`tools` is not a table".to_string()))?;
    if let Some(key) = tools.keys().find(|key| *key != "defaults") {
        return Err(invalid(format!(
            "`[tools]` holds the unknown key `{key}`; it holds `defaults`"
        )));
    }
    let names = match tools.get("defaults") {
        None => {
            return Err(invalid(
                "`config.toml` holds no `[tools] defaults`; it names the default tools".to_string(),
            ));
        }
        Some(value) => string_list(value)
            .ok_or_else(|| invalid("`[tools] defaults` is not a list of tool names".to_string()))?,
    };
    let shipped = lookup.tool_packs();
    let mut packs: Vec<String> = Vec::new();
    for name in names {
        let pack = format!("{}{name}", lang::VENDORED);
        if !shipped.contains(&pack) {
            return Err(invalid(format!(
                "`[tools] defaults` names `{name}`, which is not a tool pack `box` ships; the tool \
                 packs are {}",
                shipped
                    .iter()
                    .map(|pack| pack.trim_start_matches(lang::VENDORED))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        if packs.contains(&pack) {
            return Err(invalid(format!("`[tools] defaults` names `{name}` twice")));
        }
        packs.push(pack);
    }
    Ok(packs)
}

/// The `[starters]` table of the `config.toml` at `path`, or `None` when the file is absent.
fn read_lists(path: &Path, kind: Kind) -> Result<Option<Lists>, Error> {
    let invalid = |reason: String| Error::Config {
        path: path.to_path_buf(),
        reason,
    };
    let Some(table) = read_config(path, kind)? else {
        return Ok(None);
    };
    let Some(starters) = table.get("starters") else {
        return Ok(Some(Lists::default()));
    };
    let starters = starters
        .as_table()
        .ok_or_else(|| invalid("`starters` is not a table".to_string()))?;
    if let Some(key) = starters
        .keys()
        .find(|key| !matches!(key.as_str(), "only" | "add" | "remove"))
    {
        return Err(invalid(format!(
            "`[starters]` holds the unknown key `{key}`; it holds `add`, `remove`, or `only`"
        )));
    }
    let list = |key: &str| -> Result<Option<Vec<String>>, Error> {
        let Some(value) = starters.get(key) else {
            return Ok(None);
        };
        string_list(value)
            .map(Some)
            .ok_or_else(|| invalid(format!("`[starters] {key}` is not a list of starter names")))
    };
    Ok(Some(Lists {
        only: list("only")?,
        add: list("add")?.unwrap_or_default(),
        remove: list("remove")?.unwrap_or_default(),
    }))
}

/// A starter: the `starter.toml` that turns `box profile create <name>` into a profile.
#[derive(Debug, Clone)]
pub(crate) struct Starter {
    pub(crate) name: String,
    pub(crate) label: String,
    pub(crate) packs: Vec<String>,
    pub(crate) options: Vec<(String, String)>,
    pub(crate) ask: Vec<String>,
    pub(crate) sources: Vec<Source>,
    pub(crate) questions: Vec<Question>,
    /// The policy starter that answers the policy question for each profile this starter writes.
    pub(crate) policy: Option<String>,
}

/// One question of a starter.
#[derive(Debug, Clone)]
pub(crate) struct Question {
    pub(crate) id: String,
    pub(crate) prompt: String,
    default: Option<usize>,
    pub(crate) when: Option<(String, String)>,
    pub(crate) choices: Vec<Choice>,
}

/// One answer to a question.
#[derive(Debug, Clone)]
pub(crate) struct Choice {
    pub(crate) id: String,
    pub(crate) label: String,
    pub(crate) packs: Vec<String>,
    pub(crate) options: Vec<(String, String)>,
    pub(crate) detect: Option<Detect>,
}

impl Choice {
    fn is_none(&self) -> bool {
        self.packs.is_empty()
    }

    /// Whether the choice gives the input `name` a value.
    fn sets(&self, name: &str) -> bool {
        self.options.iter().any(|(option, _)| option == name)
    }

    /// Whether the pack `pack` is one of the choice's, or stands for one.
    fn lists(&self, lookup: &Lookup, pack: &str) -> bool {
        self.packs
            .iter()
            .any(|listed| stands_for(lookup, pack, listed))
    }
}

impl Question {
    fn none_choice(&self) -> Option<usize> {
        self.choices.iter().position(Choice::is_none)
    }

    /// Whether `answers`, one for each question of `starter`, meet the question's `when`.
    fn applies(&self, starter: &Starter, answers: &[Option<usize>]) -> bool {
        self.when.as_ref().is_none_or(|(target, equals)| {
            starter
                .questions
                .iter()
                .zip(answers)
                .any(|(question, answer)| {
                    question.id == *target
                        && answer.is_some_and(|choice| question.choices[choice].id == *equals)
                })
        })
    }
}

impl Starter {
    /// Each choice of each question.
    fn choices(&self) -> impl Iterator<Item = &Choice> {
        self.questions.iter().flat_map(|question| &question.choices)
    }

    /// The choice that `answers` picks for each question that has one.
    fn chosen<'a>(&'a self, answers: &'a [Option<usize>]) -> impl Iterator<Item = &'a Choice> {
        self.questions
            .iter()
            .zip(answers)
            .filter_map(|(question, answer)| Some(&question.choices[(*answer)?]))
    }

    /// The starter `name`, from its `starter.toml`.
    pub(crate) fn load(name: &str, lookup: &Lookup) -> Result<Self, String> {
        let folder = starter_folder(lookup, name).ok_or_else(|| {
            let shipped = lang::renamed(name).filter(|shipped| {
                starter_folder(lookup, shipped)
                    .is_some_and(|folder| folder.join(STARTER_FILE).is_file())
            });
            match shipped {
                Some(shipped) => {
                    format!(
                        "{name:?} is not a starter name; the starter that box ships is {shipped}"
                    )
                }
                None => format!("{name:?} is not a starter name"),
            }
        })?;
        let path = folder.join(STARTER_FILE);
        let text = match read_unlinked(&folder, &path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "the starter {name} does not exist: {} is missing",
                    path.display()
                ));
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let table: toml::Table =
            toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        Self::parse(name, &table, lookup)
            .map_err(|reason| format!("the starter {name}: {}: {reason}", path.display()))
    }

    /// The starter `name`, whose `starter.toml` is `table`.
    pub(crate) fn parse(name: &str, table: &toml::Table, lookup: &Lookup) -> Result<Self, String> {
        known_keys(table, "starter.toml", &["starter", "source", "question"])?;
        let starter = match table.get("starter") {
            None => return Err("a starter needs a `[starter]` table".to_string()),
            Some(toml::Value::Table(starter)) => starter,
            Some(_) => return Err("`starter` is not a table".to_string()),
        };
        known_keys(
            starter,
            "[starter]",
            &["name", "label", "packs", "options", "ask", "policy"],
        )?;
        let written = required_string(starter, "name", "[starter]")?;
        if written != name {
            return Err(format!(
                "`[starter] name` is {written:?}, and the folder holds {name}"
            ));
        }
        let label = prompt::plain(&required_string(starter, "label", "[starter]")?);
        let policy = match starter.get("policy") {
            None => None,
            Some(toml::Value::String(name)) => {
                let starter = crate::policy_starter::PolicyStarter::find(name, lookup)
                    .map_err(|reason| format!("`[starter] policy`: {reason}"))?;
                Some(starter.name)
            }
            Some(_) => return Err("`[starter] policy` is not a policy name".to_string()),
        };
        let sources = detect::parse_sources(table.get("source"), lookup)?;
        let packs = pack_list(
            starter
                .get("packs")
                .ok_or("`[starter]` has no `packs`; name the packs each profile starts with")?,
            "[starter] packs",
            lookup,
        )?;
        let ask = match starter.get("ask") {
            None => Vec::new(),
            Some(value) => strings(value, "[starter] ask")?,
        };
        if let Some(name) = ask
            .iter()
            .find(|name| !name.contains('.') || name.split('.').any(|part| part.is_empty()))
        {
            return Err(format!(
                "`[starter] ask` names {name:?}; name an input as <namespace>.<key>"
            ));
        }
        let mut questions: Vec<Question> = Vec::new();
        let items: &[toml::Value] = match table.get("question") {
            None => &[],
            Some(toml::Value::Array(items)) => items,
            Some(_) => return Err("`[[question]]` is not a list of tables".to_string()),
        };
        for item in items {
            let question = parse_question(item, &questions, &sources, lookup)?;
            questions.push(question);
        }
        Ok(Self {
            name: name.to_string(),
            label,
            packs,
            options: options(starter.get("options"), "[starter] options")?,
            ask,
            sources,
            questions,
            policy,
        })
    }
}

fn parse_question(
    item: &toml::Value,
    earlier: &[Question],
    sources: &[Source],
    lookup: &Lookup,
) -> Result<Question, String> {
    let table = item
        .as_table()
        .ok_or("`[[question]]` is not a list of tables")?;
    known_keys(
        table,
        "[[question]]",
        &["id", "prompt", "default", "when", "choice"],
    )?;
    let id = required_string(table, "id", "[[question]]")?;
    let owner = format!("question {id:?}");
    if earlier.iter().any(|question| question.id == id) {
        return Err(format!("two questions have the id {id:?}"));
    }
    let prompt = required_string(table, "prompt", &owner)?;
    let when = table
        .get("when")
        .map(|value| parse_when(value, &owner, earlier))
        .transpose()?;
    let mut choices: Vec<Choice> = Vec::new();
    let items: &[toml::Value] = match table.get("choice") {
        Some(toml::Value::Array(items)) => items,
        None => &[],
        Some(_) => return Err(format!("the choices of {owner} are not a list of tables")),
    };
    for item in items {
        let choice = item
            .as_table()
            .ok_or_else(|| format!("the choices of {owner} are not a list of tables"))?;
        known_keys(
            choice,
            "[[question.choice]]",
            &["id", "label", "packs", "options", "detect"],
        )?;
        let choice_id = required_string(choice, "id", &owner)?;
        let at = format!("choice {choice_id:?} of {owner}");
        if choices.iter().any(|known| known.id == choice_id) {
            return Err(format!("two choices of {owner} have the id {choice_id:?}"));
        }
        let packs = pack_list(
            choice
                .get("packs")
                .ok_or_else(|| format!("{at} has no `packs`"))?,
            &format!("{at} packs"),
            lookup,
        )?;
        let options = options(choice.get("options"), &format!("{at} options"))?;
        let detect = choice
            .get("detect")
            .map(|value| detect::parse_detect(value, &at, sources))
            .transpose()?;
        if packs.is_empty() && !options.is_empty() {
            return Err(format!(
                "{at} adds no pack, so it is the none choice, and the none choice sets no options"
            ));
        }
        if let Some((pack, other)) = packs.iter().find_map(|pack| {
            choices
                .iter()
                .find(|known| known.packs.contains(pack))
                .map(|known| (pack, known))
        }) {
            return Err(format!(
                "choices {:?} and {choice_id:?} of {owner} both add {pack}, so `--with` cannot \
                 tell them apart",
                other.id
            ));
        }
        choices.push(Choice {
            id: choice_id.clone(),
            label: match choice.get("label") {
                None => choice_id,
                Some(toml::Value::String(text)) => text.clone(),
                Some(_) => return Err(format!("the label of {at} is not a string")),
            },
            packs,
            options,
            detect,
        });
    }
    let nones = choices.iter().filter(|choice| choice.is_none()).count();
    if nones > 1 {
        return Err(format!(
            "{owner} has {nones} choices that add no pack; a question has at most one"
        ));
    }
    if choices.len() < 2 && choices.iter().all(Choice::is_none) {
        return Err(format!(
            "{owner} needs two choices, or one choice that adds a pack"
        ));
    }
    let default = if table.contains_key("default") {
        let id = required_string(table, "default", &owner)?;
        let Some(index) = choices.iter().position(|choice| choice.id == id) else {
            return Err(format!(
                "the `default` of {owner} names an unknown choice {id:?}"
            ));
        };
        Some(index)
    } else {
        None
    };
    Ok(Question {
        id,
        prompt,
        default,
        when,
        choices,
    })
}

fn parse_when(
    value: &toml::Value,
    owner: &str,
    earlier: &[Question],
) -> Result<(String, String), String> {
    let table = value
        .as_table()
        .ok_or_else(|| format!("the `when` of {owner} is not a table"))?;
    known_keys(table, "when", &["variable", "equals"])?;
    let variable = required_string(table, "variable", &format!("the `when` of {owner}"))?;
    let equals = required_string(table, "equals", &format!("the `when` of {owner}"))?;
    let target = variable.strip_prefix("answers.").ok_or_else(|| {
        format!("the `when` of {owner} reads {variable:?}; a starter reads answers.<question id>")
    })?;
    let question = earlier
        .iter()
        .find(|question| question.id == target)
        .ok_or_else(|| {
            format!("the `when` of {owner} reads {variable:?}, and no earlier question has that id")
        })?;
    if !question.choices.iter().any(|choice| choice.id == equals) {
        return Err(format!(
            "the `when` of {owner} compares with {equals:?}, which is not a choice of question \
             {target:?}; its choices are {}",
            question
                .choices
                .iter()
                .map(|choice| choice.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok((target.to_string(), equals))
}

fn known_keys(table: &toml::Table, owner: &str, known: &[&str]) -> Result<(), String> {
    match table.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(format!(
            "`{owner}` holds the unknown key `{key}`; it holds {}",
            known
                .iter()
                .map(|key| format!("`{key}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        None => Ok(()),
    }
}

fn required_string(table: &toml::Table, key: &str, owner: &str) -> Result<String, String> {
    match table.get(key) {
        Some(toml::Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        Some(_) => Err(format!("the `{key}` of {owner} is not a string")),
        None => Err(format!("{owner} has no `{key}`")),
    }
}

fn strings(value: &toml::Value, owner: &str) -> Result<Vec<String>, String> {
    string_list(value).ok_or_else(|| format!("`{owner}` is not a list of strings"))
}

fn pack_list(value: &toml::Value, owner: &str, lookup: &Lookup) -> Result<Vec<String>, String> {
    let mut packs = Vec::new();
    for pack in strings(value, owner)? {
        let pack = lookup.full_name(&pack)?;
        if !packs.contains(&pack) {
            packs.push(pack);
        }
    }
    Ok(packs)
}

fn options(value: Option<&toml::Value>, owner: &str) -> Result<Vec<(String, String)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let table = value
        .as_table()
        .ok_or_else(|| format!("`{owner}` is not a table"))?;
    table
        .iter()
        .map(|(name, value)| {
            let value = match value {
                toml::Value::String(text) => text.clone(),
                toml::Value::Boolean(flag) => flag.to_string(),
                toml::Value::Integer(number) => number.to_string(),
                _ => {
                    return Err(format!(
                        "`{owner}` sets {name:?} to a value that is not a string, a number, or \
                         true or false"
                    ));
                }
            };
            Ok((name.clone(), value))
        })
        .collect()
}

/// What a starter, the flags, and the operator's answers give a new profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) packs: Vec<String>,
    pub(crate) options: Vec<(String, String)>,
    /// The lines of the create report's `Detected` block.
    pub(crate) detected: Vec<Line>,
    /// The policy starter that `[starter] policy` names.
    pub(crate) policy: Option<String>,
}

/// The facts the create step answers a starter with.
pub(crate) struct Request<'a> {
    pub(crate) name: &'a str,
    pub(crate) with: &'a [String],
    pub(crate) options: &'a [(String, String)],
    pub(crate) lookup: &'a Lookup,
    pub(crate) path: &'a Path,
    /// Refuse before the first prompt: the profile exists, and `--force` is not given.
    pub(crate) exists: bool,
    /// The host that a starter's sources read.
    pub(crate) host: &'a Host,
    /// The current directory, which a source never reads.
    pub(crate) workspace: &'a Path,
}

impl Request<'_> {
    /// A question is refused when the profile exists and nothing says to replace it.
    fn refuse_existing(&self) -> Result<(), Error> {
        if self.exists {
            return Err(Error::Exists {
                path: self.path.to_path_buf(),
            });
        }
        Ok(())
    }
}

/// The starter that a request selects: a `--with` entry that names a starter, else the profile
/// name.
pub(crate) fn select(menu: &Menu, request: &Request<'_>) -> Result<Option<String>, Error> {
    let mut selected: Option<String> = None;
    for entry in request.with {
        let Some(pack) = starter_entry(menu, request, entry)? else {
            continue;
        };
        if let Some(first) = &selected
            && *first != pack
        {
            return Err(profile_error(
                request,
                format!("`--with` names two starters, {first} and {pack}; name one"),
            ));
        }
        selected = Some(pack);
    }
    Ok(selected.or_else(|| menu.named(request.lookup, request.name).map(str::to_string)))
}

/// The starter that the `--with` entry `entry` names, when the menu holds it. Any other entry is
/// a pack, and must exist.
fn starter_entry(menu: &Menu, request: &Request<'_>, entry: &str) -> Result<Option<String>, Error> {
    if let Some(starter) = menu.named(request.lookup, entry) {
        return Ok(Some(starter.to_string()));
    }
    full(request, entry)?;
    Ok(None)
}

fn full(request: &Request<'_>, entry: &str) -> Result<String, Error> {
    request
        .lookup
        .full_name(entry)
        .map_err(|reason| profile_error(request, reason))
}

fn profile_error(request: &Request<'_>, reason: String) -> Error {
    Error::Profile {
        path: request.path.to_path_buf(),
        line: None,
        reason,
    }
}

/// What a guided setup keeps while the operator goes back and forth over its questions.
#[derive(Default)]
pub(crate) struct Kept {
    /// The saved profile that the operator picked, as it was when the setup read it.
    pub(crate) editing: Option<crate::Profile>,
    /// What the sources of the starter with this name gave.
    readings: Option<(String, Vec<Reading>)>,
    /// Ask for each detected value too.
    pub(crate) review: bool,
}

/// Answer `starter` from the flags and the host, then from the terminal: for a new profile, or for
/// an edit of `saved`.
pub(crate) fn answer(
    starter: &Starter,
    request: &Request<'_>,
    terminal: Option<&mut Terminal<'_>>,
    saved: Option<&crate::Profile>,
    kept: &mut Kept,
) -> Result<Answered, Error> {
    let known = match saved {
        Some(profile) => lang::merge(&profile.layers(None, request.lookup)?)?.declarations,
        None => Declarations::new(),
    };
    for (index, (name, _)) in request.options.iter().enumerate() {
        if request.options[..index]
            .iter()
            .any(|(earlier, _)| earlier == name)
        {
            return Err(Error::OptionFlag {
                option: name.clone(),
                reason: "is given twice",
            });
        }
    }
    let mut extras: Vec<String> = Vec::new();
    for entry in request.with {
        if saved.is_none() && resolve(request.lookup, entry).as_ref() == Some(&starter.name) {
            continue;
        }
        let pack = full(request, entry)?;
        if !extras.contains(&pack) {
            extras.push(pack);
        }
    }
    let answers = match saved {
        Some(_) => {
            let imported = lang::imported(request.lookup, &extras)
                .map_err(|reason| profile_error(request, reason))?;
            answers_of(starter, &imported, request)?
        }
        None => answers_of(starter, &extras, request)?,
    };
    let readings = match &kept.readings {
        Some((name, readings)) if *name == starter.name => readings.clone(),
        _ => {
            let readings = read_sources(starter, &extras, request, saved)?;
            kept.readings = Some((starter.name.clone(), readings.clone()));
            readings
        }
    };
    let pass = Pass {
        starter,
        request,
        terminal,
        extras,
        known,
        readings,
        review: kept.review,
        lines: Vec::new(),
    };
    match saved {
        Some(saved) => pass.edit(saved, answers),
        None => pass.create(answers),
    }
}

/// The choice that each question of `starter` has when a profile imports `packs`.
fn answers_of(
    starter: &Starter,
    packs: &[String],
    request: &Request<'_>,
) -> Result<Vec<Option<usize>>, Error> {
    let mut answers: Vec<Option<usize>> = vec![None; starter.questions.len()];
    for pack in packs {
        let matches: Vec<(usize, usize)> = starter
            .questions
            .iter()
            .enumerate()
            .filter_map(|(index, question)| {
                let choice = question
                    .choices
                    .iter()
                    .position(|choice| choice.lists(request.lookup, pack))?;
                Some((index, choice))
            })
            .collect();
        match matches.as_slice() {
            [] => {}
            [(index, choice)] => match answers[*index] {
                Some(earlier) if earlier != *choice => {
                    let question = &starter.questions[*index];
                    return Err(profile_error(
                        request,
                        format!(
                            "`--with` answers {:?} twice, with {:?} and {:?}",
                            question.prompt,
                            question.choices[earlier].id,
                            question.choices[*choice].id
                        ),
                    ));
                }
                _ => answers[*index] = Some(*choice),
            },
            several => {
                let prompts: Vec<String> = several
                    .iter()
                    .map(|(index, _)| format!("{:?}", starter.questions[*index].prompt))
                    .collect();
                return Err(profile_error(
                    request,
                    format!(
                        "`--with {}` answers more than one question: {}",
                        request.lookup.spelling(pack),
                        prompts.join(", ")
                    ),
                ));
            }
        }
    }
    Ok(answers)
}

/// One pass over the questions and the inputs of a starter.
struct Pass<'a, 't> {
    starter: &'a Starter,
    request: &'a Request<'a>,
    terminal: Option<&'a mut Terminal<'t>>,
    /// The packs that `--with` or the saved profile names.
    extras: Vec<String>,
    /// The inputs that the saved profile has.
    known: Declarations,
    /// What each source of the starter gave.
    readings: Vec<Reading>,
    review: bool,
    /// Each line of the `Detected` block, with its source.
    lines: Vec<(usize, Line)>,
}

impl<'t> Pass<'_, 't> {
    /// A new profile: ask what the flags and the host leave open.
    fn create(mut self, mut answers: Vec<Option<usize>>) -> Result<Answered, Error> {
        let (starter, request) = (self.starter, self.request);
        for (index, question) in starter.questions.iter().enumerate() {
            match (question.applies(starter, &answers), answers[index]) {
                (true, None) => answers[index] = Some(self.answer(question)?),
                (true, Some(_)) | (false, None) => {}
                (false, Some(choice)) => {
                    let (target, equals) = question.when.clone().unwrap_or_default();
                    return Err(profile_error(
                        request,
                        format!(
                            "`--with {}` answers {:?}, which this starter asks only when \
                             question {target:?} is answered {equals:?}",
                            request.lookup.spelling(&question.choices[choice].packs[0]),
                            question.prompt
                        ),
                    ));
                }
            }
        }
        let mut packs = starter.packs.clone();
        let mut options = starter.options.clone();
        for choice in starter.chosen(&answers) {
            for listed in &choice.packs {
                let pack = in_place(request.lookup, &self.extras, listed);
                add(&mut packs, pack.clone());
            }
            for (name, value) in &choice.options {
                set(&mut options, name, value);
            }
        }
        for pack in &self.extras {
            add(&mut packs, pack.clone());
        }
        let layers = layers(&packs, request, None)?;
        let declarations = lang::merge(&layers)?.declarations;
        self.detect_inputs(&layers, &declarations, &mut options)?;
        for name in open_inputs(starter, &declarations) {
            if value_of(&options, name).is_none() {
                self.fill(name, &declarations[name], &mut options)?;
            }
        }
        Ok(self.finish(packs, options, &layers))
    }

    /// A saved profile: ask each question again with its answer chosen, and keep what the operator
    /// does not change.
    fn edit(
        mut self,
        saved: &crate::Profile,
        before: Vec<Option<usize>>,
    ) -> Result<Answered, Error> {
        let (starter, request) = (self.starter, self.request);
        let mut answers = before.clone();
        for (index, question) in starter.questions.iter().enumerate() {
            if !question.applies(starter, &answers) {
                answers[index] = None;
            } else if let Some(terminal) = self.terminal()? {
                let preset = before[index].or_else(|| question.none_choice());
                answers[index] = Some(ask_question(question, terminal, preset)?);
            }
            if let Some(choice) = before[index].filter(|_| answers[index] != before[index]) {
                self.refuse_inherited(&question.choices[choice])?;
            }
        }
        let mut values = BTreeMap::new();
        if let Some(options) = saved.table.get("options") {
            lang::collect_values(options, &mut Vec::new(), &mut values)
                .map_err(|reason| profile_error(request, reason))?;
        }
        let packs = self.edited_packs(saved, &before, &answers)?;
        let layers = layers(&packs, request, Some(saved))?;
        let declarations = lang::merge(&layers)?.declarations;
        let mut options = edited_options(starter, &values, &before, &answers);
        options.retain(|(name, _)| declarations.contains_key(name));

        self.detect_inputs(&layers, &declarations, &mut options)?;
        let mut names = open_inputs(starter, &declarations);
        for name in values.keys() {
            let asked = declarations
                .get(name)
                .is_some_and(|declaration| !declaration.reads_host());
            if asked && !starter.choices().any(|choice| choice.sets(name)) {
                add(&mut names, name.as_str());
            }
        }
        for name in names {
            if self.terminal.is_some() || value_of(&options, name).is_none() {
                self.fill(name, &declarations[name], &mut options)?;
            }
        }
        Ok(self.finish(packs, options, &layers))
    }

    /// The packs of `saved` with those of each changed question replaced, in the saved order.
    fn edited_packs(
        &self,
        saved: &crate::Profile,
        before: &[Option<usize>],
        answers: &[Option<usize>],
    ) -> Result<Vec<String>, Error> {
        let (starter, lookup) = (self.starter, self.request.lookup);
        let mut packs = Vec::new();
        let mut replaced: Vec<&Choice> = Vec::new();
        for (index, question) in starter.questions.iter().enumerate() {
            if answers[index] == before[index] {
                continue;
            }
            replaced.extend(&question.choices);
            for listed in answers[index]
                .iter()
                .flat_map(|choice| &question.choices[*choice].packs)
            {
                let pack = in_place(lookup, &self.extras, listed);
                add(&mut packs, pack.clone());
            }
        }
        for pack in &self.extras {
            if !replaced.iter().any(|choice| choice.lists(lookup, pack)) {
                add(&mut packs, pack.clone());
            }
        }
        let mut ordered = saved.packs();
        ordered.retain(|pack| packs.contains(pack));
        let inherited = lang::imported(lookup, &ordered)
            .map_err(|reason| profile_error(self.request, reason))?;
        packs.retain(|pack| !inherited.contains(pack) && !ordered.contains(pack));
        ordered.extend(packs);
        Ok(ordered)
    }

    /// The terminal to ask on, after a check that no profile is in the way.
    fn terminal(&mut self) -> Result<Option<&mut Terminal<'t>>, Error> {
        if self.terminal.is_some() {
            self.request.refuse_existing()?;
        }
        Ok(self.terminal.as_deref_mut())
    }

    /// The choice of a new profile for `question`, which no flag answers. A detected choice is only
    /// the default at a terminal, so an answer that detection cannot see, such as an API key, stays
    /// in view.
    fn answer(&mut self, question: &Question) -> Result<usize, Error> {
        let detected = self.detect_choice(question);
        let preset = detected.map(|(choice, _)| choice);
        let choice = if preset.is_none() && question.choices.len() == 1 {
            0
        } else if let Some(terminal) = self.terminal()? {
            ask_question(question, terminal, preset.or(question.default))?
        } else if let Some(choice) = preset
            .or(question.default)
            .or_else(|| question.none_choice())
        {
            choice
        } else {
            let rows: Vec<(String, String)> = question
                .choices
                .iter()
                .map(|choice| {
                    let pack = self.request.lookup.spelling(&choice.packs[0]);
                    (format!("--with {pack}"), choice.label.clone())
                })
                .collect();
            return Err(self.unanswered(&question.prompt, &rows));
        };
        // A choice that the operator changed does not come from the host's settings.
        if let Some((_, source)) =
            detected.filter(|(detected, _)| self.review || *detected == choice)
        {
            let (_, place) = self.readings[source].value.clone().unwrap_or_default();
            self.report(source, Some(question.choices[choice].label.clone()), place);
        }
        Ok(choice)
    }

    /// Ask for the input `name`, else take its default where that is allowed.
    fn fill(
        &mut self,
        name: &str,
        declaration: &Declaration,
        options: &mut Vec<(String, String)>,
    ) -> Result<(), Error> {
        if value_of(self.request.options, name).is_some() {
            return Ok(());
        }
        let value = if let Some(terminal) = self.terminal()? {
            let preset = value_of(options, name).map(str::to_string);
            ask_input(name, declaration, terminal, preset.as_deref())?
        } else if let Some(default) = declaration.default_value() {
            (!declaration.warnings().is_empty()).then(|| default.to_string())
        } else if declaration.reads_host() {
            None
        } else {
            let description = declaration.description().unwrap_or_default();
            let mut rows: Vec<(String, String)> = declaration
                .allowed()
                .iter()
                .map(|value| (format!("--option {name}={value}"), String::new()))
                .collect();
            if rows.is_empty() {
                rows.push((format!("--option {name}=<value>"), description.to_string()));
            }
            return Err(self.unanswered(declaration.description().unwrap_or(name), &rows));
        };
        if let Some(value) = value {
            set(options, name, &value);
        }
        Ok(())
    }

    fn unanswered(&self, question: &str, rows: &[(String, String)]) -> Error {
        Error::StarterUnanswered {
            command: format!("box profile create {}", self.request.name),
            question: question.to_string(),
            flags: columns(rows),
        }
    }

    /// Fill each of `declarations` that is new, has no value, and has one from a source.
    fn detect_inputs(
        &mut self,
        layers: &[lang::Layer],
        declarations: &Declarations,
        options: &mut Vec<(String, String)>,
    ) -> Result<(), Error> {
        for (index, source) in self.starter.sources.iter().enumerate() {
            let Some(name) = &source.input else {
                continue;
            };
            let Some(declaration) = declarations.get(name) else {
                continue;
            };
            if !applies(source, layers, self.request.lookup)
                || self.known.contains_key(name)
                || value_of(options, name).is_some()
                || value_of(self.request.options, name).is_some()
            {
                continue;
            }
            let Some((value, mut line)) =
                detect_input(source, name, declaration, &self.readings[index])
                    .map_err(|reason| profile_error(self.request, reason))?
            else {
                continue;
            };
            if let Some(mut value) = value {
                if self.review
                    && let Some(terminal) = self.terminal()?
                {
                    if let Some(answer) = ask_input(name, declaration, terminal, Some(&value))? {
                        value = answer;
                    }
                    line.answer = Some(value.clone());
                }
                set(options, name, &value);
            }
            self.lines.push((index, line));
        }
        Ok(())
    }

    /// The one choice of `question` whose `detect` holds, with its source, if exactly one holds. A
    /// source that gives a value which picks no choice, or more than one, adds a line that names
    /// only its place.
    fn detect_choice(&mut self, question: &Question) -> Option<(usize, usize)> {
        let mut held: Vec<(usize, usize)> = Vec::new();
        let mut read: Vec<usize> = Vec::new();
        for (index, choice) in question.choices.iter().enumerate() {
            let Some(detect) = &choice.detect else {
                continue;
            };
            let sources = &self.starter.sources;
            let Some(source) = sources.iter().position(|source| source.id == detect.source) else {
                continue;
            };
            let Some((value, _)) = &self.readings[source].value else {
                continue;
            };
            if !read.contains(&source) {
                read.push(source);
            }
            if detect.equals.contains(value) {
                held.push((index, source));
            }
        }
        if let [detected] = held.as_slice() {
            return Some(*detected);
        }
        let why = match held.len() {
            0 => "matches no choice",
            _ => "matches more than one choice",
        };
        for source in read {
            let (_, place) = self.readings[source].value.clone().unwrap_or_default();
            self.report(source, None, format!("{place} {why}"));
        }
        None
    }

    fn report(&mut self, source: usize, answer: Option<String>, text: String) {
        let label = self.starter.sources[source].label.clone();
        let line = Line {
            label,
            answer,
            text,
        };
        self.lines.push((source, line));
    }

    /// Refuse to take `choice` away when a custom pack of the profile brings its packs.
    fn refuse_inherited(&self, choice: &Choice) -> Result<(), Error> {
        let lookup = self.request.lookup;
        for root in &self.extras {
            let inherited = lang::imported(lookup, std::slice::from_ref(root))
                .map_err(|reason| profile_error(self.request, reason))?;
            for pack in &choice.packs {
                if !stands_for(lookup, root, pack)
                    && inherited.iter().any(|name| stands_for(lookup, name, pack))
                {
                    return Err(profile_error(
                        self.request,
                        format!(
                            "{pack} comes from a custom pack; change that pack before changing \
                             this answer"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish(
        mut self,
        packs: Vec<String>,
        mut options: Vec<(String, String)>,
        layers: &[lang::Layer],
    ) -> Answered {
        for (name, value) in self.request.options {
            set(&mut options, name, value);
        }
        for (index, source) in self.starter.sources.iter().enumerate() {
            if applies(source, layers, self.request.lookup) {
                for reason in std::mem::take(&mut self.readings[index].skipped) {
                    self.report(index, None, reason);
                }
            }
        }
        self.lines.sort_by_key(|(source, _)| *source);
        Answered {
            packs,
            options,
            policy: self.starter.policy.clone(),
            detected: self.lines.into_iter().map(|(_, line)| line).collect(),
        }
    }
}

/// The saved `values` with those of each changed question replaced.
fn edited_options(
    starter: &Starter,
    values: &BTreeMap<String, String>,
    before: &[Option<usize>],
    answers: &[Option<usize>],
) -> Vec<(String, String)> {
    let mut changed: Vec<&Choice> = Vec::new();
    for (index, question) in starter.questions.iter().enumerate() {
        if answers[index] != before[index] {
            let choices = before[index].into_iter().chain(answers[index]);
            changed.extend(choices.map(|choice| &question.choices[choice]));
        }
    }
    let reset = |name: &str| changed.iter().any(|choice| choice.sets(name));
    let mut options: Vec<(String, String)> = values
        .iter()
        .filter(|(name, _)| !reset(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    for (name, value) in starter.chosen(answers).flat_map(|choice| &choice.options) {
        if reset(name) {
            set(&mut options, name, value);
        }
    }
    options
}

/// The inputs that a profile of `starter` sets: each one that nothing gives a value, each one that
/// `ask` names, and each one with a warning.
fn open_inputs<'a>(starter: &'a Starter, declarations: &'a Declarations) -> Vec<&'a str> {
    let mut names: Vec<&str> = declarations
        .iter()
        .filter(|(_, declaration)| {
            declaration.default_value().is_none() && !declaration.reads_host()
        })
        .map(|(name, _)| name.as_str())
        .collect();
    for name in &starter.ask {
        if declarations
            .get(name)
            .is_some_and(|declaration| !declaration.reads_host())
        {
            add(&mut names, name.as_str());
        }
    }
    for (name, declaration) in declarations {
        if !declaration.warnings().is_empty() {
            add(&mut names, name.as_str());
        }
    }
    names
}

/// Whether one of `layers` is the pack that `source` is for.
fn applies(source: &Source, layers: &[lang::Layer], lookup: &Lookup) -> bool {
    source.pack.as_ref().is_none_or(|pack| {
        layers
            .iter()
            .any(|layer| layer.shared && stands_for(lookup, &layer.name, pack))
    })
}

/// Whether the `--with` pack `pack` takes the place of the choice pack `listed`: it is that pack,
/// or the operator's own pack of the same short name.
fn stands_for(lookup: &Lookup, pack: &str, listed: &str) -> bool {
    pack == listed || (lookup.shadows(pack) && listed.strip_prefix(lang::VENDORED) == Some(pack))
}

/// The `--with` pack of `extras` that stands for the choice pack `listed`, else `listed`.
fn in_place<'a>(lookup: &Lookup, extras: &'a [String], listed: &'a String) -> &'a String {
    extras
        .iter()
        .find(|pack| stands_for(lookup, pack, listed))
        .unwrap_or(listed)
}

/// Read each source once, after checking credentials and write grants in every candidate layer.
fn read_sources(
    starter: &Starter,
    extras: &[String],
    request: &Request<'_>,
    saved: Option<&crate::Profile>,
) -> Result<Vec<Reading>, Error> {
    if starter.sources.is_empty() {
        return Ok(Vec::new());
    }
    let mut candidates = saved.map_or_else(|| starter.packs.clone(), crate::Profile::packs);
    for pack in starter
        .choices()
        .flat_map(|choice| &choice.packs)
        .map(|listed| in_place(request.lookup, extras, listed))
        .chain(extras)
    {
        if !candidates.contains(pack) {
            candidates.push(pack.clone());
        }
    }
    let mut credentials = crate::reference::Credentials::default();
    let mut refusals = crate::storage_files::Refusals {
        home: request.host.home.clone(),
        roots: Vec::new(),
        shipped: None,
        protected: Vec::new(),
    };
    for layer in layers(&candidates, request, saved)? {
        let mut table = layer.table;
        for key in ["pack", "packs", "extends", "inputs", "policies"] {
            table.remove(key);
        }
        let denied = detect::refusals(
            &table,
            &request.host.home,
            &request.host.box_home,
            request.workspace,
        );
        for root in denied.roots {
            if !refusals.roots.contains(&root) {
                refusals.roots.push(root);
            }
        }
        credentials = credentials.join(crate::reference::Credentials::of_file(&table, &layer.name));
    }
    refusals.protected = credentials.protected(&request.host.home);
    if let Some(reason) = detect::credential_place(&starter.sources, &credentials) {
        return Err(profile_error(request, reason));
    }
    Ok(starter
        .sources
        .iter()
        .map(|source| detect::read(source, request.host, &refusals))
        .collect())
}

/// The value `source` gives the input `name`, with its report line, or why the step stops. A
/// `bool` input is `true` when the value is one of `equals`, else `false`. A `string` input takes
/// the value only when `check_value` accepts it. The value itself is never in a line.
fn detect_input(
    source: &Source,
    name: &str,
    declaration: &Declaration,
    reading: &Reading,
) -> Result<Option<(Option<String>, Line)>, String> {
    let owner = format!("source {:?}", source.id);
    if declaration.kind == "bool" {
        if source.equals.is_empty() {
            return Err(format!(
                "{owner} fills the `bool` input {name}, so it has `equals`"
            ));
        }
    } else if !source.equals.is_empty() {
        return Err(format!(
            "{owner} has `equals`, but {name} is not `bool`; `equals` is only for a `bool` input"
        ));
    } else if declaration.kind != "string" || !declaration.is_bounded() {
        return Err(format!(
            "{owner} fills {name}, which has no `pattern` or `values`; detection fills only a \
             bounded `string` input or a `bool` input"
        ));
    }
    let Some((value, place)) = &reading.value else {
        return Ok(None);
    };
    let line = |answer: Option<String>, text: String| Line {
        label: source.label.clone(),
        answer,
        text,
    };
    if declaration.kind == "bool" {
        let value = source.equals.contains(value).to_string();
        return Ok(Some((
            Some(value.clone()),
            line(Some(value), place.clone()),
        )));
    }
    if lang::check_value(name, declaration, value).is_err() {
        return Ok(Some((
            None,
            line(None, format!("{place} is not a valid {name}")),
        )));
    }
    Ok(Some((
        Some(value.clone()),
        line(Some(value.clone()), place.clone()),
    )))
}

/// The answer to each input of `packs` that has a `warning` and no `--option` value, for a profile
/// that no starter answers. At a terminal the step asks; without one, it records the default.
pub(crate) fn answer_warnings(
    packs: &[String],
    request: &Request<'_>,
    mut terminal: Option<&mut Terminal<'_>>,
) -> Result<Vec<(String, String)>, Error> {
    let packs = packs
        .iter()
        .map(|entry| full(request, entry))
        .collect::<Result<Vec<_>, _>>()?;
    let declarations = merged(&packs, request, None)?.declarations;
    let mut options = Vec::new();
    for (name, declaration) in &declarations {
        if declaration.warnings().is_empty()
            || request.options.iter().any(|(known, _)| known == name)
        {
            continue;
        }
        match terminal.as_deref_mut() {
            Some(terminal) => {
                request.refuse_existing()?;
                if let Some(value) = ask_input(name, declaration, terminal, None)? {
                    set(&mut options, name, &value);
                }
            }
            None => {
                if let Some(default) = declaration.default_value() {
                    set(&mut options, name, default);
                }
            }
        }
    }
    Ok(options)
}

/// Set `name` to `value`, in place of an earlier value.
fn set(options: &mut Vec<(String, String)>, name: &str, value: &str) {
    match options.iter_mut().find(|(known, _)| known == name) {
        Some((_, old)) => *old = value.to_string(),
        None => options.push((name.to_string(), value.to_string())),
    }
}

fn value_of<'a>(options: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let (_, value) = options.iter().find(|(known, _)| known == name)?;
    Some(value)
}

/// Add `item` to `list`, once.
fn add<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// The merged `packs`, with the inputs they declare.
fn merged(
    packs: &[String],
    request: &Request<'_>,
    saved: Option<&crate::Profile>,
) -> Result<lang::Merged, Error> {
    lang::merge(&layers(packs, request, saved)?)
}

fn layers(
    packs: &[String],
    request: &Request<'_>,
    saved: Option<&crate::Profile>,
) -> Result<Vec<lang::Layer>, Error> {
    let mut table = saved
        .map(|profile| profile.table.clone())
        .unwrap_or_default();
    table.remove("options");
    table.insert(
        "packs".to_string(),
        toml::Value::Array(packs.iter().cloned().map(toml::Value::String).collect()),
    );
    lang::chain(&table, "", request.path, None, request.lookup)
}

/// Two aligned columns, one row for each line, each line indented by two spaces.
pub(crate) fn columns(rows: &[(String, String)]) -> String {
    let width = rows.iter().map(|(left, _)| left.len()).max().unwrap_or(0);
    rows.iter()
        .map(|(left, right)| {
            if right.is_empty() {
                format!("  {left}")
            } else {
                format!("  {left:<width$}   {right}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Ask `question`, with its none choice first; Enter answers `preset`, else the none choice.
fn ask_question(
    question: &Question,
    terminal: &mut Terminal<'_>,
    preset: Option<usize>,
) -> Result<usize, Error> {
    let none = question.none_choice();
    let mut order: Vec<usize> = (0..question.choices.len()).collect();
    order.sort_by_key(|index| Some(*index) != none);
    let start = order
        .iter()
        .position(|index| Some(*index) == preset.or(none))
        .map_or(Start::Unset, Start::Default);
    let entries = order
        .iter()
        .map(|index| Entry::new(&question.choices[*index].label))
        .collect();
    let picked = terminal.choose(prompt::Question::new(&question.prompt), entries, start)?;
    Ok(order[picked])
}

/// Ask for the input `name`. Enter keeps the default, and returns `None`, so the profile does not
/// repeat what a pack says. An input with a `warning` returns each answer, the default included, so
/// the profile records it.
fn ask_input(
    name: &str,
    declaration: &Declaration,
    terminal: &mut Terminal<'_>,
    preset: Option<&str>,
) -> Result<Option<String>, Error> {
    let default = preset.or(declaration.default_value());
    let boolean = declaration.kind == "bool";
    let description = declaration.description().unwrap_or_default();
    let title = match description.trim_end_matches('.') {
        "" => name.to_string(),
        description if boolean => description.to_string(),
        description => format!("{description} ({name})"),
    };
    let warnings = declaration.warnings();
    let question = prompt::Question::new(&title).with(
        warnings
            .iter()
            .flat_map(|text| text.lines())
            .map(Paragraph::warning),
    );
    let check = |value: &str| {
        if value.is_empty() {
            return Err(format!("{name} has no default; type a value."));
        }
        lang::check_value(name, declaration, value)
    };
    let mut allowed = declaration.allowed();
    allowed.retain(|value| check(value).is_ok());
    let value = if allowed.is_empty() {
        terminal.text(question, suggestions(name, default), default, &check)?
    } else {
        let entries = allowed
            .iter()
            .map(|value| match (boolean, value.as_str()) {
                (true, "true") => Entry::new("Yes").words(&["yes", "y", "true"]),
                (true, _) => Entry::new("No").words(&["no", "n", "false"]),
                (false, value) => Entry::new(value),
            })
            .collect();
        let start = allowed
            .iter()
            .position(|value| Some(value.as_str()) == default)
            .map_or(Start::Unset, Start::Default);
        allowed.swap_remove(terminal.choose(question, entries, start)?)
    };
    Ok((!warnings.is_empty() || Some(value.as_str()) != default).then_some(value))
}

/// The values that the prompt for the input `name` lists: Bedrock's regions for `bedrock.region`,
/// with a saved or detected `default` that is not one of them first, so Enter keeps it.
fn suggestions(name: &str, default: Option<&str>) -> Vec<String> {
    if name != "bedrock.region" {
        return Vec::new();
    }
    default
        .filter(|default| !BEDROCK_REGIONS.contains(default))
        .into_iter()
        .chain(BEDROCK_REGIONS.iter().copied())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
#[path = "starter_tests.rs"]
mod tests;
