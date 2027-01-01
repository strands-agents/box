//! The model providers of the operator's own settings: the address of each one gets a route with the
//! provider's key, and the agent gets the provider with the variable of a stand-in.
//!
//! The key is one that the agent saved, or a variable. A text that can be a key keeps its provider out.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::compile::authority;
use crate::files::open_regular;
use crate::host::tilde;
use crate::lang::Layer;
use crate::mcp::{self, Format};
use crate::optional_routes::{Taken, covers, place_of, served};
use crate::plugin::SECRET_SOURCE;
use crate::profile::Resolved;
use crate::reference::{Credentials, Sources};
use crate::saved_logins::{SCHEME, SavedLogins, shipped_secrets};
use crate::storage_edit::{KeyPath, Setting};
use crate::tool::is_host_name;

/// The pack table that says where the agent's settings hold its providers.
pub(crate) const TABLE: &str = "model-providers";

const ENV: &str = "env://";
const NO_HEADER: &str = "box does not know which header takes its key";
const UNREADABLE: &str = "box can't read it";
const SHARED: &str = "it has a second name (a hard link), through which a box could change it; keep one name, or \
                      save a copy under this one";
const TAKEN: &str = "another provider, route, or MCP server has its host or its variable";

/// A `[[model-providers]]` row: where the settings hold a table of providers, and what a provider holds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Row {
    pub(crate) files: Vec<String>,
    /// The table of providers, in the files and in `target`.
    key: KeyPath,
    pub(crate) target: String,
    /// Each place of the address; the first that is there counts.
    address: Vec<KeyPath>,
    /// The list of variables that can hold the key, before `api_key`. A saved key needs it.
    #[serde(default)]
    variables: KeyPath,
    api_key: KeyPath,
    #[serde(default)]
    headers: KeyPath,
    #[serde(default)]
    package: KeyPath,
    /// The name of the provider whose package one with no package takes.
    #[serde(default)]
    canonical: KeyPath,
    /// The header of the key by package, when it is not always `Authorization`. For a provider with no
    /// package and no route of `box`, by the canonical provider or its own name, else by `""`.
    #[serde(default)]
    key_headers: BTreeMap<String, String>,
    /// Each field and header whose text is no key.
    #[serde(default)]
    plain: Vec<String>,
    /// How a text names a variable; without it, a text is a variable's name.
    #[serde(default)]
    env_var_syntax: String,
    pub(crate) when: Option<toml::Value>,
}

impl Row {
    fn is_plain(&self, field: &str) -> bool {
        self.plain.iter().any(|one| one.eq_ignore_ascii_case(field))
    }

    /// The names in the list of variables of a provider, when it has one.
    fn listed<'a>(&self, written: &'a Value) -> Option<Vec<&'a str>> {
        let names = at(written, &self.variables)?.as_array()?;
        Some(names.iter().filter_map(Value::as_str).collect())
    }

    /// Whether a provider names its key itself, and not only by its name.
    fn names_a_key(&self, written: &Value) -> bool {
        self.listed(written)
            .is_some_and(|listed| !listed.is_empty())
            || at(written, &self.api_key).is_some_and(|text| text != "")
    }

    /// The header of the key of the provider `name`: the one of its package, or without one, of the route
    /// that `box` ships for it or for its canonical provider.
    fn key_header<'a>(
        &'a self,
        written: &Value,
        name: &str,
        layers: &'a [Layer],
    ) -> Result<Option<&'a str>, &'static str> {
        let has_packages = !self.key_headers.is_empty();
        let by_name = |name: &str| self.key_headers.get(name).map(String::as_str);
        if let Some(package) = at(written, &self.package).filter(|_| has_packages) {
            let header = package.as_str().and_then(by_name);
            return header.map(Some).ok_or(NO_HEADER);
        }
        let canonical = at(written, &self.canonical).filter(|_| !self.canonical.is_empty());
        let canonical = canonical.map(|name| name.as_str().ok_or(NO_HEADER));
        let canonical = canonical.transpose()?;
        let shipped = shipped_secrets(layers, canonical.unwrap_or(name));
        if has_packages && shipped.is_empty() {
            return Ok(match canonical {
                Some(other) => by_name(other),
                None => by_name(name).or(by_name("")),
            });
        }
        let header = shipped.first().and_then(|(_, one)| one.get("header"));
        Ok(header.map_or(Some("Authorization"), toml::Value::as_str))
    }

    /// The first field of `value`, which is at `path` of a provider, that holds a text `box` does not know,
    /// or that is no list of names or no table where the row says that one is.
    fn unknown<'a>(&self, value: &'a Value, path: &mut Vec<&'a str>) -> Option<&'a str> {
        let field = path.last().copied().unwrap_or_default();
        let is_here = |own: &KeyPath| !own.is_empty() && own.iter().eq(path.iter());
        if is_here(&self.variables) {
            let names = value.as_array();
            let is_list = names.is_some_and(|names| names.iter().all(Value::is_string));
            return (!is_list).then_some(field);
        }
        let mut own = vec![&self.api_key, &self.headers];
        own.extend(&self.address);
        if !self.key_headers.is_empty() {
            let names = [&self.package, &self.canonical];
            if names.into_iter().any(is_here) {
                return (!value.is_string()).then_some(field);
            }
            own.extend(names);
        }
        if own.iter().any(|own| is_here(own)) {
            return None;
        }
        own.push(&self.variables);
        let is_below = |own: &&KeyPath| {
            own.len() > path.len() && own.iter().zip(&*path).all(|(own, key)| own == key)
        };
        if !value.is_object() && own.iter().any(is_below) {
            return Some(field);
        }
        match value {
            Value::String(text) => (!text.is_empty() && !self.is_plain(field)).then_some(field),
            Value::Array(items) => items.iter().find_map(|item| self.unknown(item, path)),
            Value::Object(fields) => fields.iter().find_map(|(name, value)| {
                path.push(name);
                let found = self.unknown(value, path);
                path.pop();
                found
            }),
            _ => None,
        }
    }

    /// The scheme before a key, such as `Bearer `, and the variable, of a text that holds nothing else.
    fn variable<'a>(&self, text: &'a Value) -> Option<(&'a str, &'a str)> {
        let text = text.as_str()?;
        let (before, name) = match self.env_var_syntax.split_once("NAME") {
            None => ("", text),
            Some((open, close)) => text.strip_suffix(close)?.split_once(open)?,
        };
        let is_scheme = ["", "Bearer ", "Basic ", "Token "].contains(&before);
        (is_scheme && mcp::is_variable(name)).then_some((before, name))
    }
}

/// A row with its paths filled in.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Table {
    pub(crate) row: Row,
    /// Each settings file, and why `box` does not read it.
    pub(crate) files: Vec<(PathBuf, Option<String>)>,
    /// The index of the storage row that writes `target`.
    pub(crate) copy: usize,
    /// Whether the profile chooses where the files are.
    pub(crate) is_chosen: bool,
}

/// The rows of `table`, or what is wrong with one.
pub(crate) fn rows(table: &toml::Table) -> Result<Vec<Row>, String> {
    let rows = table.get(TABLE).cloned();
    let rows = rows.unwrap_or(toml::Value::Array(Vec::new())).try_into();
    let rows: Vec<Row> =
        rows.map_err(|error: toml::de::Error| format!("`[[{TABLE}]]`: {}", error.message()))?;
    for row in &rows {
        let paths = [&row.key, &row.api_key].into_iter().chain(&row.address);
        if row.address.is_empty() || paths.into_iter().any(Vec::is_empty) {
            return Err(format!(
                "`[[{TABLE}]]` has an empty `key`, `api-key`, or `address`"
            ));
        }
        if !row.env_var_syntax.is_empty() && !row.env_var_syntax.contains("NAME") {
            return Err(format!("`[[{TABLE}]] env-var-syntax` holds no `NAME`"));
        }
    }
    Ok(rows)
}

/// What brings the operator's providers in, and the routes of the ones that are in so far.
struct Split<'a, S> {
    resolved: &'a Resolved,
    layers: &'a [Layer],
    logins: &'a SavedLogins,
    sources: &'a S,
    credentials: Credentials,
    routes: toml::Table,
}

/// Give each provider of the operator's settings a route in `resolved`, and the agent the provider, or
/// say why it stays out.
pub fn bring_in(
    resolved: &mut Resolved,
    layers: &[Layer],
    logins: &SavedLogins,
    sources: &mut impl Sources,
    home: &Path,
) {
    let mut lines: Vec<String> = Vec::new();
    let mut found: Vec<(usize, String, Value)> = Vec::new();
    for (index, table) in resolved.provider_tables.iter().enumerate() {
        let target = resolved.storage.files[table.copy].edit.as_ref();
        let kind = target.map_or(Format::Json, |edit| edit.kind);
        for (file, refused) in &table.files {
            let checked = match refused {
                Some(why) => Err(why.clone()),
                None => sources.check_settings(file),
            };
            let document = checked.and_then(|()| {
                let text = read(file).map_err(str::to_string)?;
                // not the words of a parser, which can hold a line of the file
                kind.parse(&text).map_err(|_| UNREADABLE.to_string())
            });
            match document {
                Ok(document) => {
                    let providers = at(&document, &table.row.key).and_then(Value::as_object);
                    for (name, block) in providers.into_iter().flatten() {
                        found.push((index, name.clone(), block.clone()));
                    }
                }
                Err(_) if std::fs::symlink_metadata(file).is_err() => {}
                Err(why) => {
                    let file = tilde(home, file);
                    lines.push(format!("not in the box: your providers in {file}: {why}"));
                }
            }
        }
    }
    // a run reads nothing from a refused file
    let files = resolved
        .provider_tables
        .iter()
        .flat_map(|table| &table.files);
    for (file, _) in files.filter(|(_, refused)| refused.is_none()) {
        resolved.servers.protect(file);
    }
    let declared = resolved.secret_source.clone().into();
    let declared = toml::Table::from_iter([(SECRET_SOURCE.to_string(), declared)]);
    let mut split = Split {
        resolved,
        layers,
        logins,
        sources: &*sources,
        credentials: Credentials::of(&declared, &resolved.source_owners),
        routes: toml::Table::new(),
    };
    // two rows can write one table
    let mut kept: BTreeMap<(usize, &KeyPath), toml::Table> = BTreeMap::new();
    for table in &resolved.provider_tables {
        kept.entry((table.copy, &table.row.key)).or_default();
    }
    for (number, (index, name, block)) in found.iter().enumerate() {
        let table = &resolved.provider_tables[*index];
        let result = match found.iter().filter(|(_, other, _)| other == name).count() {
            1 => split.provider(table, name, block, number),
            _ => Err("your settings hold it more than once; keep it in one place".into()),
        };
        let shown = format!("your provider {}", name.escape_debug());
        match result {
            Ok((block, place)) => {
                let kept = kept.entry((table.copy, &table.row.key)).or_default();
                kept.insert(name.clone(), block);
                lines.extend(place.map(|place| format!("{shown} {place}")));
            }
            Err(why) => lines.push(format!("not in the box: {shown}: {why}")),
        }
    }
    let routes = split.routes;
    let kept = kept
        .into_iter()
        .map(|((copy, key), kept)| (copy, key.clone(), kept.into()));
    for (copy, key, value) in kept.collect::<Vec<_>>() {
        let edit = resolved.storage.files[copy].edit.as_mut();
        edit.expect("a row that sets values")
            .set
            .push(Setting { key, value });
    }
    resolved.egress.extend(routes);
    // one cause can stop two rows, or a provider that is there twice
    let mut seen = BTreeSet::new();
    lines.retain(|line| seen.insert(line.clone()));
    resolved.optional_routes.own_providers = lines;
    // after the routes of these providers, which take a saved key too
    logins.leave_out(layers, resolved);
}

impl<S: Sources> Split<'_, S> {
    /// The provider `name` as the agent gets it, with its key and its host for a line, or why it stays out.
    fn provider(
        &mut self,
        table: &Table,
        name: &str,
        written: &Value,
        number: usize,
    ) -> Result<(toml::Value, Option<String>), String> {
        let row = &table.row;
        if !mcp::allowed_name(name) {
            return Err("its name holds more than letters, digits, `.`, `_`, and `-`".into());
        }
        if !written.is_object() {
            return Err("it is not a table of settings".into());
        }
        let mut addresses = Vec::new();
        for url in row.address.iter().filter_map(|path| at(written, path)) {
            let url = url.as_str().unwrap_or_default();
            addresses.push((url, destination(url)?));
        }
        let address = addresses.first();
        if let Some(field) = row.unknown(written, &mut Vec::new()) {
            let field = field.escape_debug();
            return Err(format!("box can't tell whether its `{field}` holds a key"));
        }
        let shipped = shipped_secrets(self.layers, name);
        let key = self.key(table, name, written, &shipped, number)?;
        let mut secrets = self.header_keys(row, written)?;

        let mut block = written.clone();
        let is_alone = secrets.is_empty();
        let has_own_key = row.names_a_key(written) || !is_alone;
        let mut is_served = address.is_none() && !has_own_key;
        if let Some((reference, mut variable)) = key.filter(|_| !is_served) {
            let header = row.key_header(written, name, self.layers)?;
            // without an address, the header is the one of the route that `box` ships
            let header = match address {
                Some(_) => header.ok_or(NO_HEADER)?,
                None => header.unwrap_or_default(),
            };
            // what the agent asks for lies below the address
            let place = address.map(|(_, destination)| format!("{destination}/"));
            // without an address, only a route of this provider goes to its host
            let is_its = |one: &String| shipped.iter().any(|(name, _)| *name == one);
            let routes = self.resolved.egress.iter().chain(&self.routes);
            let routes = routes.filter(|(one, _)| address.is_some() || is_its(one));
            let routes = routes.map(|(_, route)| route);
            let other = served(routes, &reference, header, place.as_deref()).filter(|_| is_alone);
            if let Some(other) = other {
                (is_served, variable) = (true, other);
            }
            if !row.variables.is_empty() {
                take(&mut block, &row.api_key);
                put(&mut block, &row.variables, json!([variable]));
            }
            secrets.insert(
                0,
                json!({ "ref": reference, "env": variable, "header": header }),
            );
        }
        let block = toml::Value::try_from(block);
        let block = block.map_err(|_| "it holds a value that box can't write")?;
        let Some((url, destination)) = address else {
            return match is_served {
                true => Ok((block, None)),
                false => Err("it names a key of its own and no address".into()),
            };
        };
        if url.starts_with("http://") && !secrets.is_empty() {
            return Err("its url is http://, and box sends a key only over https://".into());
        }
        let reference = secrets.first().and_then(|secret| secret["ref"].as_str());
        let host = destination.split('/').next().unwrap_or_default();
        let line = format!("({}) at {host}", reference.map_or("no key", place_of));
        if !is_served {
            // a route with no key is a rule of the policy, which names a host alone
            let destination = if secrets.is_empty() {
                host
            } else {
                destination
            };
            self.attach(name, destination, secrets)?;
        }
        Ok((block, Some(line)))
    }

    /// The reference and the variable of the key of `name`, in the agent's order: a saved key, a listed
    /// variable, then `api-key`.
    fn key(
        &self,
        Table { row, is_chosen, .. }: &Table,
        name: &str,
        written: &Value,
        shipped: &[(&String, &toml::Value)],
        number: usize,
    ) -> Result<Option<(String, String)>, String> {
        let from = |variable: &str| Some((format!("{ENV}{variable}"), variable.to_string()));
        let has_list = !row.variables.is_empty();
        if has_list && !is_chosen && self.logins.goes_to_own_provider(name, self.layers) {
            return Ok(Some((
                format!("{SCHEME}://{name}"),
                format!("BOX_KEY_{number}"),
            )));
        }
        let known = shipped.iter().filter(|_| has_list);
        let known = known.filter_map(|(_, one)| one.get("ref")?.as_str()?.strip_prefix(ENV));
        let listed = row.listed(written);
        let variables = listed.clone().unwrap_or_else(|| known.collect());
        let mut usable = variables.iter().filter(|variable| self.holds_key(variable));
        if let Some(&variable) = usable.next() {
            return Ok(from(variable));
        }
        let no_key = |field: &KeyPath, variables: &[&str]| {
            let why = self.no_key(last(field), variables);
            Err(format!("{why}, or save the key in the agent"))
        };
        let Some(text) = at(written, &row.api_key).filter(|text| *text != "") else {
            return match listed.is_none_or(|listed| listed.is_empty()) {
                true => Ok(None),
                false => no_key(&row.variables, &variables),
            };
        };
        let variable = row.variable(text).filter(|(before, _)| before.is_empty());
        let (_, variable) = variable.ok_or_else(|| is_a_key(last(&row.api_key)))?;
        match self.holds_key(variable) {
            true => Ok(from(variable)),
            false => no_key(&row.api_key, &[variable]),
        }
    }

    /// The secret of each header in `written`.
    fn header_keys(&self, row: &Row, written: &Value) -> Result<Vec<Value>, String> {
        let headers = at(written, &row.headers).filter(|_| !row.headers.is_empty());
        let headers = headers.map(|headers| headers.as_object().ok_or(last(&row.headers)));
        let headers = headers.transpose().map_err(is_a_key)?;
        let headers = headers.into_iter().flatten();
        let is_shape = |held: &Value| held.is_object() || held.is_array();
        let keys = headers.filter(|(header, held)| !row.is_plain(header) || is_shape(held));
        let secrets = keys.map(|(header, text)| {
            let variable = row.variable(text).filter(|_| mcp::allowed_name(header));
            let (before, name) = variable.ok_or_else(|| is_a_key(header))?;
            let reference = format!("{ENV}{name}");
            match self.holds_key(name) {
                true => {
                    Ok(json!({ "ref": reference, "env": name, "header": header, "prefix": before }))
                }
                false => Err(self.no_key(header, &[name])),
            }
        });
        secrets.collect()
    }

    /// Why none of the `variables` in `field` of a provider gives it a key. It names none of them, because
    /// a key can stand there by mistake.
    fn no_key(&self, field: &str, variables: &[&str]) -> String {
        let field = field.escape_debug();
        let value = |name: &&str| self.sources.env(name).filter(|_| mcp::is_variable(name));
        let mut values = variables.iter().filter_map(value);
        match values.any(|value| !value.trim().is_empty()) {
            true => format!(
                "the variable that its `{field}` names is set, but the box has another use for it, or its \
                 value has a line break; use another one"
            ),
            false => {
                format!("no variable that its `{field}` names is set in this terminal; set one")
            }
        }
    }

    /// Whether the variable `name` holds a key that Box Core takes and that the agent gets no other way.
    fn holds_key(&self, name: &str) -> bool {
        let value = self.sources.env(name).unwrap_or_default();
        let is_key = !value.trim().is_empty() && !value.contains(char::is_control);
        let mut agent = self.resolved.agent.env.iter();
        is_key
            && mcp::is_variable(name)
            && !mcp::reserved_for_key(name)
            && !agent.any(|(other, held)| other == name || *held == value)
            && self.credentials.passing(name).is_none()
    }

    /// Give `destination` a route that attaches `secrets`, or say why Box Core would refuse it.
    fn attach(
        &mut self,
        name: &str,
        destination: &str,
        mut secrets: Vec<Value>,
    ) -> Result<(), String> {
        let mut route = json!({ "destinations": [destination] });
        let mut seen = BTreeSet::new();
        for secret in &mut secrets {
            let header = secret["header"].to_string().to_lowercase();
            if !seen.insert(header) || !seen.insert(secret["ref"].to_string()) {
                return Err("it sends one key in two headers, or two keys in one".into());
            }
            // the stand-in of one variable starts in one way on every route
            let egress = self.resolved.egress.values();
            let mut others = egress.filter_map(|route| route.get("secret"));
            let other = others
                .find(|one| one.get("ref").and_then(toml::Value::as_str) == secret["ref"].as_str());
            if let Some(start) = other.and_then(|one| one.get("phantom_prefix")) {
                secret["phantom_prefix"] = json!(start);
            }
        }
        match secrets.len() {
            0 => {}
            1 => route["secret"] = secrets.remove(0),
            _ => {
                for (number, secret) in secrets.into_iter().enumerate() {
                    route["credential"][format!("key-{number}")] = secret;
                }
            }
        }
        let route = toml::Value::try_from(route).expect("tables of text");
        // of two providers with the same keys, the wider address counts for both
        if self.routes.values().any(|one| covers(one, &route)) {
            return Ok(());
        }
        let name = format!("own-{name}");
        let Resolved { egress, mcp, .. } = self.resolved;
        let own = self.routes.values().filter(|one| !covers(&route, one));
        let mut taken = Taken::default();
        for (_, server) in mcp.iter() {
            taken.add(server, true);
        }
        for one in egress.values().chain(own) {
            taken.add(one, false);
        }
        if egress.contains_key(&name) || taken.shares(&route) {
            return Err(TAKEN.into());
        }
        self.routes.retain(|_, one| !covers(&route, one));
        self.routes.insert(name, route);
        Ok(())
    }
}

/// The text of the settings file `file`, which only its own name leads to, or why `box` does not read it.
fn read(file: &Path) -> Result<String, &'static str> {
    let opened = open_regular(file).map_err(|_| UNREADABLE)?;
    let names = opened.metadata().map_err(|_| UNREADABLE)?.nlink();
    match names {
        1 => std::io::read_to_string(opened).map_err(|_| UNREADABLE),
        _ => Err(SHARED),
    }
}

/// The value at `path` in `block`.
fn at<'a>(block: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(block, |value, key| value.get(key))
}

/// Take the value at `path` out of `block`.
fn take(block: &mut Value, path: &[String]) -> Option<Value> {
    let (last, parents) = path.split_last()?;
    let mut parents = parents.iter();
    let parent = parents.try_fold(block, |value, key| value.get_mut(key))?;
    parent.as_object_mut()?.shift_remove(last)
}

/// Put `value` at `path` in `block`, in place of all that is no table on the way.
fn put(mut block: &mut Value, path: &[String], value: Value) {
    for key in path {
        if !block.is_object() {
            *block = json!({});
        }
        block = &mut block[key];
    }
    *block = value;
}

fn last(path: &[String]) -> &str {
    path.last().map_or("", String::as_str)
}

/// Why a provider stays out whose `field` holds more than the name of a variable.
fn is_a_key(field: &str) -> String {
    let field = field.escape_debug();
    format!(
        "its `{field}` holds text that can be a key; save the key in the agent, or put it in a variable"
    )
}

/// The destination of the address `url`, with its path, or why its provider stays out.
fn destination(url: &str) -> Result<String, String> {
    let destination = mcp::destination(url)?;
    let (host, port) = authority(&destination);
    let ip = host.parse::<Ipv4Addr>().ok();
    if ["localhost", "host.box.internal"].contains(&host)
        || host.ends_with(".localhost")
        || ip.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified())
    {
        return Err("it is a server on this machine, which box does not bring in".into());
    }
    // a name that ends in a number is an IPv4 address in another form
    let end = host.rsplit('.').next().unwrap_or_default();
    let is_name = is_host_name(host) && !end.starts_with(|c: char| c.is_ascii_digit());
    let is_port = |port: &str| !port.starts_with('0') && port.parse::<NonZeroU16>().is_ok();
    let path = url.splitn(4, '/').nth(3).filter(|path| !path.is_empty());
    // `/v1/` in a route takes no request for `/v1`
    let path = path.map(|path| path.strip_suffix('/').unwrap_or(path));
    let is_plain = path.is_none_or(|path| path.split('/').all(is_plain_part));
    let is_host = (is_name || ip.is_some()) && port.is_none_or(is_port);
    match is_host && is_plain && !url.contains(['?', '#']) {
        true => Ok(path.map_or(destination.clone(), |path| format!("{destination}/{path}"))),
        false => {
            Err("its url is not a host with an optional port and a plain path, such as /v1".into())
        }
    }
}

/// Whether each server, and Box Core, reads `part` of a path in one way. Box Core takes a `*` for any text,
/// and refuses a `..` with a `+` in it.
fn is_plain_part(part: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "-._~!$&'(),=:@".contains(c);
    !part.is_empty() && part != "." && !part.starts_with("..") && part.chars().all(is_plain)
}
