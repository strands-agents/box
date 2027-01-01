//! Refuse a declared home that would open Box's own state.

use std::path::{Path, PathBuf};

use crate::error::{BoxError, ConfigError};
use crate::paths::{
    canonical, lies_within, operator_home_directory, resolved_to_its_deepest_existing_ancestor,
};

/// The daemon's own directory, under the operator's state directory.
const MACHINE_DIRECTORY: &str = "strands-box";

/// Where the state directory sits when `XDG_STATE_HOME` is unset.
const STATE_HOME_FALLBACK: [&str; 2] = [".local", "state"];

/// The operator's state directory, which sites the daemon and grants nothing.
fn state_home() -> Result<PathBuf, BoxError> {
    if let Some(declared) = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        && declared.is_absolute()
    {
        return Ok(declared);
    }
    let mut state = operator_home_directory()?;
    for component in STATE_HOME_FALLBACK {
        state.push(component);
    }
    Ok(state)
}

/// Trusted machine-level Box state, in every spelling it has.
pub(crate) fn reserved_host_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |path: PathBuf| {
        if !roots.contains(&path) {
            roots.push(path);
        }
    };

    if let Ok(state) = state_home() {
        push(state.join(MACHINE_DIRECTORY));
        if let Ok(canonical) = state.canonicalize() {
            push(canonical.join(MACHINE_DIRECTORY));
        }
    }
    roots
}

/// Refuse a declared `env.HOME` that lies in trusted Box state, or that encloses it.
pub(crate) fn refuse_home_in_box_state(
    home: &Path,
    box_directory: &Path,
    table: &str,
) -> Result<(), BoxError> {
    let mut roots = reserved_host_roots();
    let box_spellings = [box_directory.to_path_buf(), canonical(box_directory)];
    for spelling in &box_spellings {
        if !roots.contains(spelling) {
            roots.push(spelling.clone());
        }
    }
    // Both spellings, because a link laundering an authored path resolves only through its deepest
    // existing ancestor: a home whose leaf is absent still hides one.
    for spelling in [
        home.to_path_buf(),
        resolved_to_its_deepest_existing_ancestor(home),
    ] {
        if roots.iter().any(|root| lies_within(&spelling, root)) {
            return Err(home_in_box_state(home, table));
        }
        // The other direction: a home ABOVE the box directory. `Reach` makes a declared home one of
        // its roots and forbids this box's own directory alone, so a home enclosing `box_dir` puts
        // every sibling box's stored policy inside the reachable set.
        if box_spellings
            .iter()
            .any(|box_spelling| lies_within(box_spelling, &spelling))
        {
            return Err(ConfigError::Process {
                table: table.to_string(),
                reason: format!(
                    "`env.HOME` is {}, which encloses the box directory {}. A declared home is \
                     reachable, so a home above the box directory would put this box's own state, \
                     and any sibling box's, inside the reachable set. Name a home beside the box \
                     directory rather than above it, or omit `env.HOME` for the operator's own home",
                    home.display(),
                    box_directory.display()
                ),
            }
            .into());
        }
    }
    Ok(())
}

/// The refusal a home inside trusted Box state carries.
fn home_in_box_state(home: &Path, table: &str) -> BoxError {
    ConfigError::Process {
        table: table.to_string(),
        reason: format!(
            "`env.HOME` is {}, which lies in trusted Box state. The box directory holds \
             `bin`, `run`, `trust`, and `private`, and none of them is a home. Name a \
             directory outside it, or omit `env.HOME` for the operator's own home",
            home.display()
        ),
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::with_operator_home;

    /// **A declared home in trusted Box state is refused in every spelling that reaches it**,
    /// including one whose own leaf does not exist yet: resolution walks to the deepest existing
    /// ancestor, so a link on an interior component cannot launder the path.
    #[test]
    fn a_declared_home_in_box_state_is_refused_in_every_spelling() {
        let guard = tempfile::tempdir().expect("an operator home");
        let operator = guard.path().canonicalize().expect("the home resolves");
        // A caller-selected box directory, which is the only shape there is now.
        let box_directory = operator.join("boxes/codex");
        std::fs::create_dir_all(&box_directory).expect("the box directory");
        let link = operator.join("shortcut");
        std::os::unix::fs::symlink(&box_directory, &link).expect("a link to the box directory");

        with_operator_home(&operator, || {
            for refused in [
                box_directory.join("home"),
                // The laundered spelling: the leaf does not exist, so only the ancestor resolves.
                link.join("home"),
                link.join("absent/deeper"),
            ] {
                let error = refuse_home_in_box_state(&refused, &box_directory, "[agent]")
                    .err()
                    .unwrap_or_else(|| panic!("{} must be refused", refused.display()));
                assert!(
                    error.to_string().contains("trusted Box state"),
                    "{}: {error}",
                    refused.display()
                );
            }
            // An ordinary directory beside the box directory stays acceptable.
            refuse_home_in_box_state(&operator.join("agent-home"), &box_directory, "[agent]")
                .expect(
                    "a home outside trusted Box state is accepted: \
                     docs/design/decisions.md#home-is-the-operators-and-the-workspace-is-entered",
                );
        });
    }

    /// **A declared home ABOVE the box directory is refused too**, because `Reach` makes a declared
    /// home one of its roots and forbids this box's own directory alone — so an enclosing home puts
    /// this box's state, and every sibling box's, inside the reachable set.
    ///
    /// A caller-selected `box_dir` has no reserved parent, so `~/boxes` with `box_dir = ~/boxes/a`
    /// was accepted.
    #[test]
    fn a_declared_home_enclosing_the_box_directory_is_refused() {
        let guard = tempfile::tempdir().expect("an operator home");
        let operator = guard.path().canonicalize().expect("the home resolves");
        let box_directory = operator.join("boxes/codex");
        std::fs::create_dir_all(&box_directory).expect("the box directory");
        let link = operator.join("to-boxes");
        std::os::unix::fs::symlink(operator.join("boxes"), &link).expect("a link to the parent");

        with_operator_home(&operator, || {
            for refused in [
                // The immediate parent, which is where a sibling box sits.
                operator.join("boxes"),
                // The operator home, which encloses every box the caller sited under it.
                operator.clone(),
                // The same parent reached through a link, which resolves to it.
                link.clone(),
            ] {
                let error = refuse_home_in_box_state(&refused, &box_directory, "[agent]")
                    .err()
                    .unwrap_or_else(|| panic!("{} must be refused", refused.display()));
                assert!(
                    error.to_string().contains("encloses the box directory"),
                    "the refusal must name why: {}: {error}",
                    refused.display()
                );
            }

            // Two paired positives, or the refusals above would pass on a check that refuses every
            // home under the operator's own.
            refuse_home_in_box_state(&operator.join("boxes-elsewhere"), &box_directory, "[agent]")
                .expect("a sibling of the box directory's parent encloses nothing");
            refuse_home_in_box_state(
                &operator.join("boxes/codex-notes"),
                &box_directory,
                "[agent]",
            )
            .expect(
                "a directory sharing the box directory's prefix is neither inside nor above it",
            );
        });
    }

    /// **A declared home in the macOS data-volume spelling is refused** inside or above a box
    /// directory written in the ordinary spelling.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_data_volume_home_is_refused_inside_or_above_the_box_directory() {
        let guard = tempfile::tempdir().expect("an operator home");
        let operator = guard.path().canonicalize().expect("the home resolves");
        let box_directory = operator.join("boxes/codex");
        std::fs::create_dir_all(&box_directory).expect("the box directory");
        let data_volume =
            |path: &Path| Path::new("/System/Volumes/Data").join(path.strip_prefix("/").unwrap());

        with_operator_home(&operator, || {
            for (home, reason) in [
                (
                    data_volume(&box_directory).join("home"),
                    "trusted Box state",
                ),
                (
                    data_volume(&operator.join("boxes")),
                    "encloses the box directory",
                ),
            ] {
                let error = refuse_home_in_box_state(&home, &box_directory, "[agent]")
                    .err()
                    .unwrap_or_else(|| panic!("{} must be refused", home.display()));
                assert!(
                    error.to_string().contains(reason),
                    "{}: {error}",
                    home.display()
                );
            }
        });
    }
}
