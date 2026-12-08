//! PROTOTYPE: the agent VM's image manifest, which names the program files `[tool]` and stdio
//! `[mcp]` tables run in the agent VM.
//!
//! | Piece | Role |
//! |---|---|
//! | [`configured`] | Reads `STRANDS_BOX_AGENT_IMAGE_MANIFEST` (a JSON file) once |
//! | [`Manifest::find`] | Resolves a `command[0]` to its spelling and file in the image, never this VM's |
//! | [`Manifest::refusal`] | The startup refusal for a table whose program the image lacks |
//!
//! Under the switch, a tool's or a stdio MCP server's identity is the image digest, the program's
//! canonical path in the image, and that file's sha256. This VM's own filesystem is not consulted
//! for those programs, so it needs no copy of them. Every decision still happens here.
//!
//! Manifest: `{"image": "sha256:...", "reference": "...", "files": {"/usr/bin/git":
//! {"real": "/usr/bin/git", "sha256": "..."}}}`. Each key is a spelling a lookup can reach (an
//! absolute `command[0]`, or a search-path directory joined with a bare name); `real` is its
//! canonical path inside the image, with every link resolved there.

// PROTOTYPE: the switch reports to stderr instead of through telemetry.
#![allow(clippy::print_stderr)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The variable that names the manifest.
const SWITCH: &str = "STRANDS_BOX_AGENT_IMAGE_MANIFEST";

/// One program file in the image.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct Entry {
    /// The canonical path inside the image.
    pub(crate) real: PathBuf,
    /// The sha256 of that file, as hex.
    pub(crate) sha256: String,
}

/// The agent image's program files.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct Manifest {
    /// The image's content digest.
    pub(crate) image: String,
    /// The image as the operator named it, for messages.
    #[serde(default)]
    pub(crate) reference: String,
    /// Each reachable spelling and the file it names.
    pub(crate) files: BTreeMap<PathBuf, Entry>,
    /// Where the manifest was read from, for messages.
    #[serde(skip)]
    pub(crate) source: PathBuf,
}

/// The manifest this run uses, or `None` when tools run against this VM's own files.
pub(crate) fn configured() -> Result<Option<&'static Manifest>, String> {
    static CONFIGURED: OnceLock<Result<Option<Manifest>, String>> = OnceLock::new();
    CONFIGURED
        .get_or_init(|| {
            let Some(path) = std::env::var_os(SWITCH) else {
                return Ok(None);
            };
            let manifest = Manifest::read(Path::new(&path))?;
            // The Shell binds every host program it decides on through the image, not this VM.
            let image = manifest.clone();
            box_shell::bind_programs_to_image(std::sync::Arc::new(move |path: &Path| {
                image.identity(path).map(|entry| entry.real.clone())
            }));
            eprintln!(
                "strands-box: [agent-image] tools and stdio MCP servers resolve in image {} ({}, {} files)",
                manifest.image,
                manifest.reference,
                manifest.files.len()
            );
            Ok(Some(manifest))
        })
        .as_ref()
        .map(Option::as_ref)
        .map_err(Clone::clone)
}

/// The manifest, or `None`, treating an unreadable one as `None` for callers that cannot refuse.
pub(crate) fn active() -> Option<&'static Manifest> {
    configured().ok().flatten()
}

impl Manifest {
    fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{SWITCH}: cannot read {}: {error}", path.display()))?;
        let mut manifest: Self = serde_json::from_str(&text)
            .map_err(|error| format!("{SWITCH}: {} is not a manifest: {error}", path.display()))?;
        for (spelling, entry) in &manifest.files {
            if !spelling.is_absolute() || !entry.real.is_absolute() {
                return Err(format!(
                    "{SWITCH}: {} names a relative path ({})",
                    path.display(),
                    spelling.display()
                ));
            }
        }
        manifest.source = path.to_path_buf();
        Ok(manifest)
    }

    /// The spelling and the file `program` names in the image: an absolute path as written, or the
    /// first absolute `search_path` directory that holds a bare name.
    pub(crate) fn find(&self, program: &str, search_path: &OsStr) -> Option<(PathBuf, &Entry)> {
        let spelled = Path::new(program);
        if spelled.is_absolute() {
            return self
                .files
                .get(spelled)
                .map(|entry| (spelled.to_path_buf(), entry));
        }
        if spelled.components().count() != 1 {
            return None;
        }
        std::env::split_paths(search_path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join(spelled))
            .find_map(|candidate| {
                let entry = self.files.get(&candidate)?;
                Some((candidate, entry))
            })
    }

    /// The image file a spelling or a canonical path names.
    pub(crate) fn identity(&self, path: &Path) -> Option<&Entry> {
        self.files
            .get(path)
            .or_else(|| self.files.values().find(|entry| entry.real == path))
    }

    /// Why `table` cannot run `program` from this image.
    pub(crate) fn refusal(&self, program: &str, search_path: &OsStr) -> String {
        let looked = if Path::new(program).is_absolute() {
            program.to_string()
        } else {
            format!("{program} on PATH {}", search_path.to_string_lossy())
        };
        format!(
            "runs in the agent VM, but its program {looked} is not in the agent image {} ({}; \
             manifest {}). Add the program to the image, or remove this table",
            self.reference,
            self.image,
            self.source.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        serde_json::from_str(
            r#"{"image": "sha256:abc", "reference": "workload",
                "files": {
                  "/usr/bin/node": {"real": "/usr/bin/node-22", "sha256": "11"},
                  "/usr/bin/node-22": {"real": "/usr/bin/node-22", "sha256": "11"},
                  "/opt/venv/bin/mcp-server-fetch": {"real": "/opt/venv/bin/mcp-server-fetch", "sha256": "22"}
                }}"#,
        )
        .expect("the manifest parses")
    }

    #[test]
    fn a_bare_name_resolves_on_the_search_path_inside_the_image() {
        let manifest = manifest();
        let (spelled, entry) = manifest
            .find(
                "mcp-server-fetch",
                OsStr::new("relative:/usr/bin:/opt/venv/bin"),
            )
            .expect("found in the image");
        assert_eq!(spelled, Path::new("/opt/venv/bin/mcp-server-fetch"));
        assert_eq!(entry.sha256, "22");
        let (spelled, entry) = manifest
            .find("node", OsStr::new("/usr/bin"))
            .expect("found in the image");
        assert_eq!(spelled, Path::new("/usr/bin/node"));
        assert_eq!(entry.real, Path::new("/usr/bin/node-22"));
    }

    #[test]
    fn a_program_the_image_lacks_is_not_found_whatever_this_vm_holds() {
        let manifest = manifest();
        // `/bin/sh` exists on every test host; the image manifest does not list it.
        assert!(manifest.find("/bin/sh", OsStr::new("")).is_none());
        assert!(manifest.find("sh", OsStr::new("/bin:/usr/bin")).is_none());
        assert!(manifest.find("bin/node", OsStr::new("/usr")).is_none());
        let reason = manifest.refusal("gitx", OsStr::new("/usr/bin"));
        assert!(reason.contains("gitx on PATH /usr/bin is not in the agent image workload"));
    }

    #[test]
    fn an_identity_is_found_by_its_spelling_or_its_canonical_path() {
        let manifest = manifest();
        assert_eq!(
            manifest
                .identity(Path::new("/usr/bin/node"))
                .map(|e| &e.sha256),
            Some(&"11".to_string())
        );
        assert!(manifest.identity(Path::new("/usr/bin/node-22")).is_some());
        assert!(manifest.identity(Path::new("/usr/bin/git")).is_none());
    }
}
