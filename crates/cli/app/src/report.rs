use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use crate::create::{CreatedProfile, Resolution, Route};
use crate::credential::Credential;
use crate::error::Error;
use crate::prompt::{Entry, Paragraph, Question, Stage, Start, Terminal, Tone};
use crate::starter::Kept;

/// The column a report line wraps at.
const WIDTH: usize = 100;

/// The width of a label in the list of files.
const LABEL: usize = 10;

/// The widest name column in the list of what discovery found.
pub(crate) const NAME_COLUMN: usize = 24;

/// ANSI styling, or none.
#[derive(Debug, Clone, Copy)]
pub struct Report {
    guided: bool,
    color: bool,
}

impl Report {
    /// The Strands green that accents commands, choices, and headings.
    pub const ACCENT: &'static str = "38;2;74;222;128";

    /// Select the layout and whether text uses ANSI color.
    pub fn new(guided: bool, color: bool) -> Self {
        Self { guided, color }
    }

    /// The terminal width, or 80 columns when no size is available.
    pub fn columns(self) -> usize {
        crate::prompt::size().map(|(width, _)| width).unwrap_or(80)
    }

    /// Text wrapped to the terminal, with room for a prefix on its first line.
    pub fn wrap(self, message: &str, first_indent: usize) -> String {
        let width = self.columns().min(WIDTH);
        message
            .split('\n')
            .enumerate()
            .map(|(index, line)| {
                let indent = if index == 0 {
                    first_indent
                } else {
                    line.len() - line.trim_start().len()
                };
                let wrapped = crate::prompt::wrap(line.trim_start(), indent, width).join("\n");
                if index == 0 {
                    wrapped.trim_start().to_string()
                } else {
                    wrapped
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The lines of `text` from a file of the host, with a space for each control character.
    pub fn plain(text: &str) -> String {
        let lines: Vec<String> = text.lines().map(crate::prompt::plain).collect();
        lines.join("\n")
    }

    /// A command title.
    pub fn heading(self, title: &str) -> String {
        let title = format!("{} {}\n", self.accent("box:"), self.bold(title));
        if self.guided {
            format!("\n  {title}\n")
        } else {
            format!("{title}\n")
        }
    }

    /// A section title, separated from its contents.
    pub fn section(self, title: &str) -> String {
        if self.guided {
            format!(
                "  {}\n",
                self.paint(Tone::Chosen.code(), &title.to_uppercase())
            )
        } else {
            self.bold(title)
        }
    }

    /// Text styling without a background fill.
    pub fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    fn yellow(self, text: &str) -> String {
        self.paint("33", text)
    }

    fn accent(self, text: &str) -> String {
        self.paint(Self::ACCENT, text)
    }
}

/// Where the operator puts a credential that the routes name.
enum CredentialSource<'a> {
    /// A variable, and the hosts of each route that reads it.
    Variable(String, Vec<&'a str>),
    /// An AWS profile, and the route that signs with it.
    AwsProfile(&'a str, String),
    /// The host's ambient AWS identity, and the route that signs with it.
    AwsDefaultChain(&'a str),
    /// The hosts of a route that reads from a declared source, its scheme, and its plugin.
    Source(Vec<&'a str>, String, Option<String>),
}

/// The steps that tell the operator where the routes' credentials come from, in route order. Each
/// variable has one, and so does each route that signs with an AWS profile or the default chain or
/// reads from a source of `declared`.
fn credential_steps(routes: &[Route], declared: &BTreeMap<String, Option<String>>) -> Vec<String> {
    let mut sources: Vec<CredentialSource> = Vec::new();
    let credentials = routes.iter().flat_map(|route| {
        route
            .secrets
            .iter()
            .filter_map(|reference| Credential::from_reference(reference, declared))
            .map(move |credential| (route, credential))
    });
    for (route, credential) in credentials {
        match credential {
            Credential::Environment(name) => {
                let hosts = route.destinations.iter().map(String::as_str);
                let known = sources.iter_mut().find_map(|source| match source {
                    CredentialSource::Variable(variable, known_hosts) if *variable == name => {
                        Some(known_hosts)
                    }
                    _ => None,
                });
                match known {
                    Some(known_hosts) => known_hosts.extend(hosts),
                    None => sources.push(CredentialSource::Variable(name, hosts.collect())),
                }
            }
            Credential::AwsProfile(profile) => {
                sources.push(CredentialSource::AwsProfile(&route.name, profile));
            }
            Credential::AwsDefaultChain => {
                sources.push(CredentialSource::AwsDefaultChain(&route.name));
            }
            Credential::Source(scheme, plugin) => {
                let hosts = route.destinations.iter().map(String::as_str).collect();
                sources.push(CredentialSource::Source(hosts, scheme, plugin));
            }
        }
    }
    sources
        .into_iter()
        .map(|source| match source {
            CredentialSource::Variable(name, hosts) => {
                format!("Put the key for {} in {name}.", hosts.join(" and "))
            }
            CredentialSource::AwsProfile(route, profile) => format!(
                "The {route} route signs with the AWS profile {profile}. Box Core signs with that \
                 profile's static keys, credential_process, assume-role, or web identity, not an \
                 AWS SSO or aws login profile."
            ),
            CredentialSource::AwsDefaultChain(route) => format!(
                "The {route} route signs with your default AWS identity. Box Core warns about it."
            ),
            CredentialSource::Source(hosts, scheme, plugin) => {
                let program = match plugin {
                    Some(plugin) => format!("the program of {plugin}"),
                    None => format!("the program of your `[secret-source.{scheme}]`"),
                };
                format!(
                    "When the box starts, it reads the key for {} with {program}, so you set no \
                     variable for it.",
                    hosts.join(" and ")
                )
            }
        })
        .collect()
}

/// What discovery found on the host, as the report lists it.
struct Found<'a> {
    home: &'a Path,
    agent_label: &'a str,
    agent: &'a Path,
    agent_pack: &'a str,
    resolutions: &'a [Resolution],
    skipped: &'a [(String, String)],
}

impl Found<'_> {
    fn write(&self, paint: Report, out: &mut String) {
        let label = if self
            .resolutions
            .iter()
            .any(|tool| tool.name == self.agent_label)
        {
            format!("{} (agent)", self.agent_label)
        } else {
            self.agent_label.to_string()
        };
        let width = std::iter::once(label.len())
            .chain(self.resolutions.iter().map(|tool| tool.name.len()))
            .chain(self.skipped.iter().map(|(name, _)| name.len()))
            .max()
            .unwrap_or_default()
            .min(NAME_COLUMN);
        let _ = writeln!(out, "{}", paint.section("Programs"));
        let mut row = |mark: String, name: &str, what: String, details: Vec<String>| {
            let _ = writeln!(
                out,
                "  {mark} {}  {what}",
                paint.bold(&format!("{name:<width$}"))
            );
            for detail in details {
                for line in wrap(&detail, WIDTH - 6 - width) {
                    let _ = writeln!(out, "    {:<width$}  {}", "", paint.dim(&line));
                }
            }
        };
        row(
            paint.green("✓"),
            &label,
            paint.dim(self.agent_pack),
            vec![shown(self.home, self.agent)],
        );
        for tool in self.resolutions {
            let path = if tool.spelling == tool.identity {
                shown(self.home, &tool.identity)
            } else {
                format!(
                    "{} → {}",
                    shown(self.home, &tool.spelling),
                    shown(self.home, &tool.identity)
                )
            };
            row(
                paint.green("✓"),
                &tool.name,
                paint.dim(&tool.pack),
                vec![path],
            );
        }
        for (name, why) in self.skipped {
            row(
                paint.yellow("!"),
                name,
                paint.yellow(&format!("skipped: {}", shown_text(self.home, why))),
                Vec::new(),
            );
        }
        out.push('\n');
    }
}

/// Add the section `title` with its `rows` below what `details` holds.
fn section(details: &mut Vec<Paragraph>, title: &str, rows: impl IntoIterator<Item = Paragraph>) {
    details.extend([
        Paragraph::blank(),
        Paragraph::heading(title),
        Paragraph::blank(),
    ]);
    details.extend(rows);
}

/// `path` for reading, with the operator home as `~`.
fn shown(home: &Path, path: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if !rest.as_os_str().is_empty() => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

/// `text` for reading, with every path under the operator home written with `~`.
fn shown_text(home: &Path, text: &str) -> String {
    text.replace(&format!("{}/", home.display()), "~/")
}

/// One numbered step, wrapped under its number.
fn step(out: &mut String, number: usize, text: &str) {
    let mut lines = wrap(text, WIDTH - 5).into_iter();
    let _ = writeln!(out, "  {number}. {}", lines.next().unwrap_or_default());
    for rest in lines {
        let _ = writeln!(out, "     {rest}");
    }
}

/// `text` broken into lines of at most `width` characters, at spaces.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let current = lines.last_mut().expect("one line");
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word.chars().count() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(word.to_string());
        }
    }
    lines
}

impl CreatedProfile {
    /// Say what was saved, on a page of its own, and pick one of `actions`.
    pub fn saved(&self, terminal: &mut Terminal<'_>, actions: &[&str]) -> Result<usize, Error> {
        let rows = [
            ("Name", self.name.clone()),
            ("Agent", self.label()),
            ("Packs", self.short_packs()),
        ];
        let mut details = vec![Paragraph::heading("PROFILE"), Paragraph::blank()];
        details.extend(rows.map(|(label, value)| Paragraph::row(label, 7, &value)));
        section(&mut details, "POLICY", self.policy_summary());
        let mut notes = Vec::new();
        if let Some((program, missing)) = self.missing() {
            notes.push(if missing.contains(crate::lang::NOT_THERE) {
                shown_text(&self.home, missing)
            } else if missing.contains(crate::lang::PASSED_OVER) {
                format!(
                    "{program} is not on this host as a program the box can run: {}.",
                    shown_text(&self.home, missing)
                )
            } else {
                format!("{program} is not on this host. Install it before running.")
            });
        }
        if !self.discovery.tools.skipped.is_empty() {
            let skipped = self.discovery.tools.skipped.iter();
            let names: Vec<&str> = skipped.map(|(name, _)| name.as_str()).collect();
            notes.push(format!("Skipped tools: {}.", names.join(", ")));
        }
        for (pack, _) in &self.shadowing {
            notes.push(format!(
                "Using your local {pack} pack instead of {}{pack}.",
                crate::lang::VENDORED
            ));
        }
        notes.extend(credential_steps(&self.routes, &self.sources));
        if !notes.is_empty() {
            let notes = notes.iter().map(|note| Paragraph::bullet(note));
            section(&mut details, "BEFORE RUNNING", notes);
        }
        let show = format!("box profile show {}", self.name);
        let show = Paragraph::command("Details, from a project folder:", &show);
        details.extend([Paragraph::blank(), show]);
        terminal.page(Question::new("Profile saved").with(details), actions)
    }

    fn short_packs(&self) -> String {
        self.profile
            .packs()
            .iter()
            .map(|pack| pack.strip_prefix(crate::lang::VENDORED).unwrap_or(pack))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// What was found and where the profile is, in ANSI color when `color`.
    pub fn summary(&self, color: bool) -> String {
        let paint = Report::new(false, color);
        let mut out = paint.heading(&format!("Profile {}", self.name));
        let resolutions = self.resolutions();
        if let Some((program, missing)) = self.missing() {
            // A path a pack explains is a step to take, not a program to install.
            let (section, text) = if missing.contains(crate::lang::NOT_THERE) {
                (
                    "Before running",
                    format!(
                        "{} `box run` looks again each time.",
                        shown_text(&self.home, missing)
                    ),
                )
            } else {
                (
                    "Programs",
                    format!(
                        "{program} is not on this host now: {}. `box run` looks again each time.",
                        shown_text(&self.home, missing)
                    ),
                )
            };
            let _ = writeln!(out, "{}", paint.section(section));
            for line in wrap(&text, WIDTH - 4) {
                let _ = writeln!(out, "  {}", paint.yellow(&line));
            }
            out.push('\n');
        }
        if let Some(agent) = &self.discovery.agent {
            Found {
                home: &self.home,
                agent_label: &self.label(),
                agent,
                agent_pack: &self.agent_pack,
                resolutions: &resolutions,
                skipped: &self.discovery.tools.skipped,
            }
            .write(paint, &mut out);
        }
        if !self.detected.is_empty() {
            let _ = writeln!(out, "{}", paint.section("Detected"));
            let width = paint.columns().min(WIDTH);
            for line in &self.detected {
                let answer = match &line.answer {
                    Some(value) => format!("{}: {value}", line.label),
                    None => line.label.clone(),
                };
                for text in crate::prompt::wrap(&answer, 2, width) {
                    let _ = writeln!(out, "{text}");
                }
                for text in crate::prompt::wrap(&line.text, 4, width) {
                    let _ = writeln!(out, "{}", paint.dim(&text));
                }
            }
            out.push('\n');
        }
        if let (Some(policy), Some(copy)) = (&self.policy, self.policy_path()) {
            let _ = writeln!(out, "{}", paint.section("Policy"));
            let from = match &self.policy_from {
                Some(starter) => format!(", from the {starter} starter"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  {} ({}){from}, copied to {}\n",
                policy.label,
                policy.name,
                shown(&self.home, &copy)
            );
        }
        let _ = writeln!(out, "{}", paint.section("Files"));
        let _ = writeln!(
            out,
            "  {} {}",
            paint.dim(&format!("{:<LABEL$}", "profile")),
            shown(&self.home, &self.path())
        );
        if let Some(copy) = self.policy_path() {
            let _ = writeln!(
                out,
                "  {} {}",
                paint.dim(&format!("{:<LABEL$}", "policy")),
                shown(&self.home, &copy)
            );
        }
        for (pack, path) in &self.shadowing {
            let _ = writeln!(
                out,
                "  {} {}, used instead of {}{pack}",
                paint.dim(&format!("{:<LABEL$}", "pack")),
                shown(&self.home, path),
                crate::lang::VENDORED
            );
        }
        out.push('\n');
        out
    }

    /// The commands that start the profile, in ANSI color when `color`.
    pub fn next_steps(&self, color: bool) -> String {
        let paint = Report::new(false, color);
        let mut out = String::new();
        let _ = writeln!(out, "{} Wrote profile {}.\n", paint.green("✓"), self.name);
        let _ = writeln!(out, "{}", paint.section("Next"));
        let mut number = 0;
        for text in credential_steps(&self.routes, &self.sources) {
            number += 1;
            step(&mut out, number, &text);
        }
        let label = self.label();
        step(
            &mut out,
            number + 1,
            &format!("Start {label} in the box, from the project directory:"),
        );
        let run = format!("box run {}", self.name);
        let _ = writeln!(out, "     {}", paint.accent(&run));
        let _ = writeln!(
            out,
            "     {}",
            paint.dim(&format!(
                "Arguments after -- go to {label}: {run} -- <args>"
            ))
        );
        let _ = writeln!(
            out,
            "\n{}",
            paint.dim(&format!(
                "Full configuration: box profile show {} --full",
                self.name
            ))
        );
        let _ = writeln!(
            out,
            "{}",
            paint.dim(&format!(
                "To change it with a coding agent, tell the agent: Run box help agent and follow it to update profile {}.",
                self.name
            ))
        );
        out
    }

    fn policy_summary(&self) -> Vec<Paragraph> {
        if let Some(policy) = &self.policy {
            return vec![
                Paragraph::text(&policy.label),
                Paragraph::text(&policy.description),
            ];
        }
        let mut summary = vec![Paragraph::text("Rules from the selected packs.")];
        let files = self.profile.policies();
        if !files.is_empty() {
            let kept = format!("Keep current rules in {}.", files.join(", "));
            summary.push(Paragraph::text(&kept));
        }
        summary
    }

    /// Let the operator save the profile, which then runs in `workspace` if there is one, go back to
    /// the setup, or cancel.
    pub(crate) fn review(
        &self,
        terminal: &mut Terminal<'_>,
        workspace: Option<&Path>,
        kept: &mut Kept,
    ) -> Result<(), Error> {
        terminal.stage(Stage::Review, &self.name, self.editing.is_some());
        let mut details = vec![
            Paragraph::heading("PROFILE"),
            Paragraph::blank(),
            Paragraph::row("Name", 10, &self.name),
            Paragraph::row("Agent", 10, &self.label()),
        ];
        if let Some(workspace) = workspace {
            details.push(Paragraph::row(
                "Workspace",
                10,
                &shown(&self.home, workspace),
            ));
        }
        section(&mut details, "POLICY", self.policy_summary());
        let mut files = vec![
            Paragraph::row("Packs", 10, &self.short_packs()),
            Paragraph::row("Folder", 10, &shown(&self.home, &self.folder)),
            Paragraph::row("Settings", 10, &shown(&self.home, &self.path())),
        ];
        for file in self.profile.policies() {
            let file = shown(&self.home, &self.folder.join(file));
            files.push(Paragraph::row("Policy", 10, &file));
        }
        section(&mut details, "FILES", files);
        if !self.detected.is_empty() {
            let labels = self.detected.iter().map(|line| line.label.len());
            let width = labels.max().unwrap_or(0);
            let rows = self.detected.iter().map(|line| {
                let text = match &line.answer {
                    Some(answer) if kept.review => format!("{answer}  your answer"),
                    Some(answer) => format!("{answer}  from {}", line.text),
                    None => line.text.clone(),
                };
                Paragraph::row(&line.label, width, &text)
            });
            let heading = if kept.review {
                "REVIEWED OPTIONS"
            } else {
                "DETECTED OPTIONS"
            };
            section(&mut details, heading, rows);
        }
        if let Some(options) = self.profile.table.get("options") {
            let mut values = BTreeMap::new();
            crate::lang::collect_values(options, &mut Vec::new(), &mut values)
                .expect("validated profile options");
            let width = values.keys().map(String::len).max().unwrap_or(0);
            let rows = values
                .iter()
                .map(|(name, value)| Paragraph::row(name, width, value));
            section(&mut details, "SELECTED OPTIONS", rows);
        }
        details.extend([
            Paragraph::blank(),
            Paragraph::text("Other inputs use their pack or environment defaults."),
        ]);
        let start = format!("Save these settings, then start {} here.", self.label());
        let (title, save, saves) = match (workspace, &self.editing) {
            (Some(_), _) => (
                "Save this profile and run it?",
                "Save and run",
                start.as_str(),
            ),
            (None, Some(_)) => (
                "Save changes to this profile?",
                "Save profile",
                "Save these settings.",
            ),
            (None, None) => ("Save this profile?", "Save profile", "Save these settings."),
        };
        let actions = vec![
            Entry::new(save).about(saves),
            Entry::new("Review or change settings")
                .about("Review all settings, including detected values."),
            Entry::new("Cancel").about("Leave without writing a profile."),
        ];
        match terminal.choose(Question::new(title).with(details), actions, Start::First)? {
            0 => return Ok(()),
            1 => {
                kept.review = true;
                if let Some(guide) = terminal.guide() {
                    guide.review_setup();
                }
            }
            _ => {}
        }
        Err(Error::StarterAborted {
            question: title.to_string(),
        })
    }

    /// The program that the host lacks, as `(its name, why)`: the agent, or the program of a
    /// declared secret source.
    fn missing(&self) -> Option<(String, &str)> {
        match (
            &self.discovery.missing_agent,
            &self.discovery.missing_source,
        ) {
            (Some(reason), _) => Some((self.label(), reason)),
            (None, Some((program, reason))) => Some((program.clone(), reason)),
            (None, None) => None,
        }
    }

    /// The agent's name as a person reads it.
    pub(crate) fn label(&self) -> String {
        self.agent_label.clone()
    }
}
