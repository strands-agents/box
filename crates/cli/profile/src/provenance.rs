//! The declarations behind the settings that survive profile resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::lang::{Layer, Piece, pieces, unwrapped};
use crate::profile::Resolved;

/// A setting in the preview, without its value or any credential reference.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Setting {
    pub name: String,
    pub source: String,
    pub supplied_by: Vec<String>,
    /// A storage target relative to the profile's storage root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl Setting {
    fn new(name: String, source: &str, owner: &str) -> Self {
        Self {
            name,
            source: source.into(),
            supplied_by: vec![owner.into()],
            target: None,
        }
    }
}

/// Declaration names and placeholder names, kept apart from the configuration sent to Box Core.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Origins {
    pub(crate) env: BTreeMap<String, Setting>,
    routes: BTreeMap<Vec<String>, Setting>,
    directories: BTreeMap<String, Setting>,
    rows: BTreeMap<String, Setting>,
    sets: BTreeMap<String, BTreeMap<usize, String>>,
}

fn entries(value: Option<&toml::Value>) -> impl Iterator<Item = (&String, &toml::Value)> {
    value
        .map(unwrapped)
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
}

/// Keep just the names in a template, in the order the value reads them.
pub(crate) fn placeholders(text: &str, names: &mut Vec<String>) {
    for piece in pieces(text).unwrap_or_default() {
        if let Piece::Name(name) = piece
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
}

fn source(value: &toml::Value) -> String {
    fn collect(value: &toml::Value, names: &mut Vec<String>) {
        match value {
            toml::Value::String(text) => placeholders(text, names),
            toml::Value::Array(items) => {
                for item in items {
                    collect(item, names);
                }
            }
            _ => {}
        }
    }
    let mut names = Vec::new();
    collect(unwrapped(value), &mut names);
    if names.is_empty() {
        "literal".into()
    } else {
        names.join(", ")
    }
}

fn rows<'a>(table: &'a toml::Value, key: &str) -> impl Iterator<Item = (usize, &'a toml::Value)> {
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
}

/// Use the same names before binding, after merging, and after conditional entries disappear.
fn environment<'a>(
    table: &'a toml::Table,
    replaced: Option<&'a BTreeSet<String>>,
) -> impl Iterator<Item = (String, &'a toml::Value)> {
    let agent = table.get("agent").map(|agent| ("agent".to_string(), agent));
    let others = ["tool", "mcp"].into_iter().flat_map(move |group| {
        entries(table.get(group))
            .filter(move |(name, _)| {
                group != "tool" || !replaced.is_some_and(|tools| tools.contains(*name))
            })
            .map(move |(name, entry)| (format!("{group}.{name}"), entry))
    });
    agent
        .into_iter()
        .chain(others)
        .flat_map(|(scope, process)| {
            entries(unwrapped(process).get("env"))
                .map(move |(key, value)| (format!("{scope}.env.{key}"), unwrapped(value)))
        })
}

/// Read the lifted declarations before binding `pack` turns a template into a literal path.
pub(crate) fn sources(table: &toml::Table) -> BTreeMap<String, String> {
    let mut sources = BTreeMap::new();
    for (name, value) in environment(table, None) {
        let from = value
            .get("from")
            .and_then(toml::Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| source(value));
        sources.insert(name, from);
    }
    let mut storage_sources = |prefix: &str, storage: Option<&toml::Value>| {
        let Some(storage) = storage else { return };
        for list in ["files", "hooks"] {
            for (index, row) in rows(storage, list) {
                let at = format!("{prefix}storage.{list}[{index}]");
                if let Some(value) = row.get("source") {
                    sources.insert(at.clone(), source(value));
                }
                for (place, edit) in rows(row, "set") {
                    if let Some(value) = edit.get("value") {
                        sources.insert(format!("{at}.set[{place}]"), source(value));
                    }
                }
            }
        }
    };
    storage_sources("", table.get("storage"));
    for (name, tool) in entries(table.get("tool")) {
        storage_sources(&format!("tool.{name}."), unwrapped(tool).get("storage"));
    }
    sources
}

impl Origins {
    /// Record the layer's writes after merging so joined storage rows have their final indices.
    pub(crate) fn record(
        &mut self,
        layer: &Layer,
        merged: &toml::Table,
        replaced: Option<&BTreeSet<String>>,
    ) {
        let owner = if layer.shared {
            &layer.name
        } else {
            "your profile"
        };
        let table = &layer.table;
        for (name, _) in environment(table, replaced) {
            if let Some(from) = layer.sources.get(&name) {
                self.env
                    .insert(name.clone(), Setting::new(name, from, owner));
            }
        }
        self.storage(
            "",
            "agent",
            table.get("storage"),
            merged.get("storage"),
            owner,
            &layer.sources,
        );
        for (name, process) in entries(table.get("tool")) {
            if replaced.is_some_and(|tools| tools.contains(name)) {
                continue;
            }
            let storage = merged
                .get("tool")
                .and_then(|tools| tools.get(name))
                .and_then(|tool| tool.get("storage"));
            self.storage(
                &format!("tool.{name}."),
                &format!("tool/{name}"),
                unwrapped(process).get("storage"),
                storage,
                owner,
                &layer.sources,
            );
        }
        for (name, route) in entries(table.get("egress")) {
            self.route(&mut vec![name.clone()], route, owner);
        }
    }

    /// A profile can replace one field of a pack's route and keep the others.
    fn route(&mut self, path: &mut Vec<String>, value: &toml::Value, owner: &str) {
        let value = unwrapped(value);
        if let Some(table) = value.as_table() {
            for (name, child) in table {
                if name != "when" {
                    path.push(name.clone());
                    self.route(path, child, owner);
                    path.pop();
                }
            }
        } else {
            let name = format!("egress.{}", path.join("."));
            self.routes
                .insert(path.clone(), Setting::new(name, "literal", owner));
        }
    }

    fn storage(
        &mut self,
        prefix: &str,
        folder: &str,
        written: Option<&toml::Value>,
        merged: Option<&toml::Value>,
        owner: &str,
        sources: &BTreeMap<String, String>,
    ) {
        let (Some(written), Some(merged)) = (written, merged) else {
            return;
        };
        for directory in written
            .get("directories")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            let target = format!("{folder}/{directory}");
            let setting = self
                .directories
                .entry(target.clone())
                .or_insert_with(|| Setting {
                    name: format!("{prefix}storage.directories"),
                    source: "literal".into(),
                    supplied_by: vec![],
                    target: Some(target),
                });
            if !setting.supplied_by.iter().any(|name| name == owner) {
                setting.supplied_by.push(owner.into());
            }
        }
        for list in ["files", "hooks"] {
            let Some(joined) = merged.get(list).and_then(toml::Value::as_array) else {
                continue;
            };
            for (local, row) in rows(written, list) {
                let Some(index) = joined.iter().position(|candidate| candidate == row) else {
                    continue;
                };
                let original = format!("{prefix}storage.{list}[{local}]");
                let at = format!("{prefix}storage.{list}[{index}]");
                let Some(from) = sources.get(&original) else {
                    continue;
                };
                let setting = self
                    .rows
                    .entry(at.clone())
                    .or_insert_with(|| Setting::new(at.clone(), from, owner));
                if !setting.supplied_by.iter().any(|name| name == owner) {
                    setting.supplied_by.push(owner.into());
                }
                for (place, _) in rows(row, "set") {
                    if let Some(from) = sources.get(&format!("{original}.set[{place}]")) {
                        self.sets
                            .entry(at.clone())
                            .or_default()
                            .insert(place, from.clone());
                    }
                }
            }
        }
    }

    /// Keep only surviving environment entries and the placeholders used by active routes.
    pub(crate) fn expanded(&mut self, expanded: &mut crate::lang::Expanded) {
        for (at, sets) in &mut self.sets {
            sets.retain(|place, _| {
                expanded
                    .active_sets
                    .get(at)
                    .is_some_and(|active| active.contains(place))
            });
        }
        for (path, names) in &expanded.route_inputs {
            if !names.is_empty()
                && let Some(route) = self.routes.get_mut(path)
            {
                route.source = names.join(", ");
            }
        }
        let active: BTreeSet<_> = environment(&expanded.table, None)
            .map(|(name, _)| name)
            .collect();
        self.env.retain(|name, _| active.contains(name));
        for input in &mut expanded.inputs {
            if input.supplied_by.is_empty()
                && input.source.starts_with("env:")
                && let Some(setting) = self.env.get(&input.name)
            {
                input.supplied_by.clone_from(&setting.supplied_by);
            }
        }
    }

    pub(crate) fn mcp_path(&mut self, server: &str, source: &str) {
        let name = format!("mcp.{server}.env.PATH");
        self.env
            .insert(name.clone(), Setting::new(name, source, "box"));
    }

    /// Copy the origin at the same point that a tool inherits a base's variable.
    pub(crate) fn inherit(&mut self, tool: &str, base: &str, key: &str) {
        if let Some(mut setting) = self.env.get(&format!("tool.{base}.env.{key}")).cloned() {
            setting.name = format!("tool.{tool}.env.{key}");
            self.env.insert(setting.name.clone(), setting);
        }
    }
}

impl Resolved {
    /// Only report settings still present after conditions, tool discovery and MCP resolution.
    pub(crate) fn settings(&self) -> Vec<Setting> {
        let mut settings = Vec::new();
        let origins = &self.origins;
        for (scope, process) in self.processes() {
            for key in process.env.keys() {
                let name = format!("{scope}.env.{key}");
                settings.push(
                    origins
                        .env
                        .get(&name)
                        .cloned()
                        .unwrap_or_else(|| Setting::new(name, "default", "box")),
                );
            }
        }
        for (server, entry) in &self.mcp {
            for (key, _) in entries(entry.get("env")) {
                let name = format!("mcp.{server}.env.{key}");
                let setting = if let Some(launcher) = self
                    .servers
                    .launcher(server)
                    .filter(|launcher| launcher.env.contains_key(key))
                {
                    Setting::new(name, "launcher", &launcher.pack)
                } else if let Some(setting) = origins.env.get(&name) {
                    setting.clone()
                } else {
                    Setting::new(name, "MCP configuration", "box")
                };
                settings.push(setting);
            }
        }
        for (path, setting) in &origins.routes {
            if path[1..]
                .iter()
                .fold(self.egress.get(&path[0]), |value, key| value?.get(key))
                .is_some()
            {
                settings.push(setting.clone());
            }
        }
        let storage = &self.storage;
        let relative = |path: &Path| {
            path.strip_prefix(&storage.root)
                .unwrap_or(path)
                .display()
                .to_string()
        };
        for directory in storage.directories.iter().chain(&storage.tool_states) {
            if let Some(setting) = origins.directories.get(&relative(directory)) {
                settings.push(setting.clone());
            }
        }
        let files = storage.files.iter().map(|f| (&f.at, &f.target));
        let links = storage.links.iter().map(|l| (&l.at, &l.target));
        let hooks = storage.hooks.iter().map(|h| (&h.at, &h.target));
        for (at, path) in files.chain(links).chain(hooks) {
            if let Some(mut row) = origins.rows.get(at).cloned() {
                row.target = Some(relative(path));
                settings.push(row.clone());
                if let Some(sets) = origins.sets.get(at) {
                    for (place, from) in sets {
                        settings.push(Setting {
                            name: format!("{at}.set[{place}]"),
                            source: from.clone(),
                            ..row.clone()
                        });
                    }
                }
            }
        }
        settings
    }
}
