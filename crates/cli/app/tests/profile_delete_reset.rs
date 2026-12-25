#![cfg(unix)]

mod support;

use support::Home;

const CLAUDE_A: &str = "b-0123456789abcdef";
const CLAUDE_B: &str = "b-fedcba9876543210";
const CODEX_A: &str = "b-00112233445566aa";

#[test]
fn a_delete_removes_the_profile_its_boxes_and_its_storage() {
    let home = Home::new();
    let claude = home.profile("claude");
    let storage = home.storage("claude");
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let codex = home.profile("codex");
    let codex_storage = home.storage("codex");
    home.saved(CODEX_A, "codex");

    home.check(
        &["delete", "claude", "--no-ask"],
        0,
        "box: deleted profile claude, with 2 boxes and its storage",
    );
    assert!(!claude.exists() && !storage.exists());
    assert!(!home.exists(CLAUDE_A) && !home.exists(CLAUDE_B));
    assert!(codex.exists() && codex_storage.exists() && home.exists(CODEX_A));
}

#[test]
fn a_delete_also_removes_the_record_of_the_profile_file_that_owned_the_name() {
    let home = Home::new();
    let storage = home.storage("claude");
    std::fs::write(storage.join(".profile-source"), "/work/profile.toml\n").expect("a record");

    home.check(
        &["delete", "claude", "--no-ask"],
        0,
        "box: deleted what is left of profile claude, with its storage",
    );
    assert!(!storage.exists());
}

#[test]
fn a_delete_of_all_removes_every_profile_box_and_storage() {
    let home = Home::new();
    home.profile("claude");
    home.storage("claude");
    home.storage("orphan");
    home.saved(CLAUDE_A, "claude");
    home.saved("b-1111111111111111", "gone");

    home.check(
        &["delete", "--all", "--no-ask"],
        0,
        "box: deleted every profile, with 2 boxes and all storage",
    );
    for folder in ["profiles/claude", "storage/claude", "storage/orphan"] {
        assert!(!home.box_home().join(folder).exists(), "{folder}");
    }
    assert!(std::fs::read_dir(home.runs()).unwrap().next().is_none());
}

#[test]
fn a_delete_with_nothing_to_delete_says_so() {
    let home = Home::new();
    home.check(
        &["delete", "nosuch", "--no-ask"],
        0,
        "box: no profile nosuch found",
    );
    home.check(
        &["delete", "--all", "--no-ask"],
        0,
        "box: no profiles found",
    );
}

#[test]
fn a_running_box_stops_a_delete_and_nothing_is_deleted() {
    let home = Home::new();
    let claude = home.profile("claude");
    let storage = home.storage("claude");
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let _held = home.running(CLAUDE_B);

    let message = format!("{CLAUDE_B} is still running, so nothing was removed");
    let said = home.check(&["delete", "claude", "--no-ask"], 1, &message);
    assert!(said.contains("box profile delete again"), "{said}");
    assert!(claude.exists() && storage.exists());
    assert!(home.exists(CLAUDE_A) && home.exists(CLAUDE_B));
}

#[test]
fn a_reset_removes_only_the_storage_and_keeps_the_name_record() {
    let home = Home::new();
    let claude = home.profile("claude");
    let storage = home.storage("claude");
    std::fs::write(storage.join(".profile-source"), "/work/profile.toml\n").expect("a record");
    home.saved(CLAUDE_A, "claude");
    let codex_storage = home.storage("codex");

    home.check(
        &["reset", "claude", "--no-ask"],
        0,
        "box: deleted the storage of profile claude",
    );
    assert!(
        !storage.join("default").exists(),
        "the agent's storage is gone"
    );
    assert!(
        storage.join(".profile-source").exists(),
        "the name stays bound to its profile file"
    );
    assert!(
        claude.exists() && home.exists(CLAUDE_A),
        "the profile and its box stay"
    );
    assert!(codex_storage.join("default").exists());
}

#[test]
fn a_reset_of_all_removes_the_storage_of_every_profile() {
    let home = Home::new();
    let claude = home.storage("claude");
    let codex = home.storage("codex");

    home.check(
        &["reset", "--all", "--no-ask"],
        0,
        "box: deleted the storage of every profile",
    );
    assert!(!claude.join("default").exists() && !codex.join("default").exists());
}

#[test]
fn a_reset_with_no_storage_says_so() {
    let home = Home::new();
    home.profile("claude");
    home.check(
        &["reset", "claude", "--no-ask"],
        0,
        "box: no storage found for profile claude",
    );
    home.check(&["reset", "--all", "--no-ask"], 0, "box: no storage found");
}

#[test]
fn a_running_box_stops_a_reset_and_its_storage_stays() {
    let home = Home::new();
    let storage = home.storage("claude");
    home.saved(CLAUDE_A, "claude");
    let _held = home.running(CLAUDE_A);

    let message = "is still running, so nothing was removed";
    let said = home.check(&["reset", "claude", "--no-ask"], 1, message);
    assert!(said.contains("box profile reset again"), "{said}");
    assert!(storage.join("default/config/settings.json").exists());
}

#[test]
fn delete_and_reset_need_names_or_all_but_not_both() {
    let home = Home::new();
    let claude = home.profile("claude");
    let storage = home.storage("claude");
    for command in ["delete", "reset"] {
        for (args, message) in [
            (vec![command, "--no-ask"], "<NAMES|--all>"),
            (
                vec![command, "claude", "--all", "--no-ask"],
                "cannot be used with '--all'",
            ),
        ] {
            home.check(&args, 2, message);
        }
    }
    assert!(claude.exists() && storage.join("default").exists());
}

#[test]
fn delete_and_reset_refuse_a_name_that_no_profile_can_have() {
    let home = Home::new();
    for command in ["delete", "reset"] {
        for name in ["base", "../claude", ".hidden"] {
            home.check(&[command, name, "--no-ask"], 1, "invalid profile name");
        }
    }
}

#[test]
fn delete_and_reset_without_a_terminal_ask_and_change_nothing() {
    let home = Home::new();
    let claude = home.profile("claude");
    let storage = home.storage("claude");
    for command in ["delete", "reset"] {
        home.check(&[command, "claude"], 1, "pass --no-ask");
    }
    assert!(claude.exists() && storage.join("default").exists());
}

#[test]
fn a_running_box_of_another_profile_does_not_stop_a_delete_or_reset() {
    let home = Home::new();
    home.profile("claude");
    home.storage("claude");
    home.saved(CLAUDE_A, "claude");
    home.saved(CODEX_A, "codex");
    let _codex = home.running(CODEX_A);

    home.check(&["reset", "claude", "--no-ask"], 0, "");
    home.check(&["delete", "claude", "--no-ask"], 0, "");
    assert!(!home.exists(CLAUDE_A));
    assert!(home.exists(CODEX_A), "the running box of codex stays");
}

#[test]
fn a_delete_removes_the_boxes_left_by_a_profile_that_is_already_gone() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");

    home.check(
        &["delete", "claude", "--no-ask"],
        0,
        "box: deleted what is left of profile claude, with 2 boxes",
    );
    assert!(!home.exists(CLAUDE_A) && !home.exists(CLAUDE_B));
}

#[test]
fn a_reset_of_a_storage_folder_that_holds_only_the_name_record_finds_no_storage() {
    let home = Home::new();
    let folder = home.box_home().join("storage/claude");
    std::fs::create_dir_all(&folder).expect("a storage folder");
    std::fs::write(folder.join(".profile-source"), "/work/profile.toml\n").expect("a record");

    home.check(
        &["reset", "claude", "--no-ask"],
        0,
        "box: no storage found for profile claude",
    );
    assert!(folder.join(".profile-source").exists());
}

#[test]
fn several_running_boxes_are_named_and_stop_a_delete_or_reset() {
    for command in ["delete", "reset"] {
        let home = Home::new();
        let claude = home.profile("claude");
        let storage = home.storage("claude");
        home.saved(CLAUDE_A, "claude");
        home.saved(CLAUDE_B, "claude");
        let _a = home.running(CLAUDE_A);
        let _b = home.running(CLAUDE_B);

        let message = "these boxes are still running, so nothing was removed";
        let said = home.check(&[command, "claude", "--no-ask"], 1, message);
        for part in [CLAUDE_A, CLAUDE_B, &format!("box profile {command} again")] {
            assert!(said.contains(part), "{part} is not in {said}");
        }
        assert!(
            claude.exists() && storage.join("default").exists(),
            "{command}"
        );
    }
}

#[test]
fn a_stray_storage_folder_does_not_stop_delete_or_reset_of_all() {
    for command in ["reset", "delete"] {
        let home = Home::new();
        let claude = home.storage("claude");
        let stray = home.box_home().join("storage/My Stuff");
        std::fs::create_dir_all(&stray).expect("a stray folder");

        home.check(&[command, "--all", "--no-ask"], 0, "");
        assert!(!claude.join("default").exists(), "{command}");
        assert!(
            stray.exists(),
            "{command}: box leaves a folder that names no profile"
        );
    }
}

#[test]
fn a_name_with_nothing_to_remove_is_named_beside_the_others() {
    let home = Home::new();
    home.profile("claude");
    home.storage("claude");
    let delete = ["delete", "claude", "nosuch", "--no-ask"];
    home.check(&delete, 0, "box: no profile nosuch found");

    home.storage("codex");
    let reset = ["reset", "codex", "nosuch", "--no-ask"];
    home.check(&reset, 0, "box: no storage found for profile nosuch");
}

#[test]
fn a_delete_of_all_removes_a_profile_folder_that_lost_its_profile_file() {
    let home = Home::new();
    let broken = home.box_home().join("profiles/claude");
    std::fs::create_dir_all(&broken).expect("a profile folder");
    std::fs::write(broken.join("policy.dw"), "x\n").expect("a policy");

    home.check(
        &["delete", "--all", "--no-ask"],
        0,
        "box: deleted every profile",
    );
    assert!(
        !broken.exists(),
        "nothing is left for box profile create to refuse"
    );
}
