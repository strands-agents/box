use super::*;

fn forked(case: impl FnOnce() -> bool) -> bool {
    super::forked(|| std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)).unwrap_or(false))
}

fn mount_namespace_is_available() -> bool {
    let available = forked(enter_private_namespace);
    if !available {
        println!(
            "skipping: this host refuses a private user/mount namespace with UID/GID mappings"
        );
    }
    available
}

#[test]
fn a_pinned_dependency_keeps_original_bytes_and_refuses_a_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().canonicalize().unwrap().join("library");
    std::fs::write(&source, b"admitted bytes").unwrap();
    let admitted = open_dependency(&source).unwrap();
    let (_file, pinned) = pin_admitted_source(&admitted, &source).unwrap();
    assert_eq!(std::fs::read(&pinned).unwrap(), b"admitted bytes");

    std::fs::rename(&source, source.with_extension("saved")).unwrap();
    std::fs::write(&source, b"replacement bytes").unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), b"replacement bytes");
    assert_eq!(std::fs::read(&pinned).unwrap(), b"admitted bytes");
    let error = pin_admitted_source(&admitted, &source).unwrap_err();
    assert!(
        error.to_string().contains("changed after admission"),
        "{error}"
    );
}

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, ContainmentConfig) {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let program = planted_image(&home, "project/bin/tool", &synthetic_elf(None, &[], None));
    let note = planted_image(&home, "notes/operator.txt", b"synthetic operator bytes\n");
    let config = ContainmentConfig::new()
        .allow(home.join("project"), Operation::Write, Scope::Root)
        .unwrap()
        .allow(&program, Operation::Exec, Scope::File)
        .unwrap()
        .anchored_at(&home);
    (directory, program, note, config)
}

fn refuses_ungranted(config: &ContainmentConfig, note: &Path) {
    crate::floors::require_all(config).unwrap();
    match MountView::plan(config) {
        Err(error) => {
            eprintln!("loader refusal: {error}");
            assert!(
                error.to_string().contains("no filesystem grant reaches"),
                "{error}"
            );
        }
        Ok(view) => {
            assert!(crate::backend::linux::namespace::probe::user_namespace_is_permitted());
            let expected = std::fs::read(note).unwrap();
            assert!(forked(|| {
                assert!(enter_private_namespace());
                let directory = tempfile::tempdir().unwrap();
                assert!(establish_every_entry(&view, directory.path()));
                let root = path_to_c(directory.path()).unwrap();
                // SAFETY: this child owns its namespace and enters the completed fixture view.
                unsafe {
                    assert_eq!(libc::chroot(root.as_ptr()), 0);
                    assert_eq!(libc::chdir(c"/".as_ptr()), 0);
                }
                match std::fs::read(note) {
                    Ok(observed) => {
                        eprintln!("UNGRANTED BYTES: {}: {:?}", note.display(), observed);
                        assert_eq!(observed, expected);
                    }
                    Err(error) => {
                        eprintln!("admitted dependency is unreadable in the view: {error}")
                    }
                }
                true
            }));
            panic!("dependency planning accepted an ungranted dependency");
        }
    }
}

#[test]
fn writable_image_cannot_name_an_ungranted_direct_dependency() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        assert_eq!(config.warnings().len(), 1);
        std::fs::write(
            &program,
            synthetic_elf(None, &[note.to_str().unwrap()], None),
        )
        .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn writable_image_cannot_search_an_ungranted_directory() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        std::fs::write(
            &program,
            synthetic_elf(None, &["operator.txt"], Some("$ORIGIN/../../notes")),
        )
        .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn writable_image_cannot_name_an_ungranted_interpreter() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        std::fs::write(
            &program,
            synthetic_elf(Some(note.to_str().unwrap()), &[], None),
        )
        .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn a_writable_interpreter_requires_an_explicit_execution_grant() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let interpreter = planted_image(&home, "project/loader", &synthetic_elf(None, &[], None));
    let program = planted_image(
        &home,
        "bin/program",
        &synthetic_elf(Some(interpreter.to_str().unwrap()), &[], None),
    );
    for scope in [Scope::File, Scope::Root] {
        let writable = if scope == Scope::File {
            interpreter.as_path()
        } else {
            interpreter.parent().unwrap()
        };
        let config = ContainmentConfig::new()
            .allow(&program, Operation::Exec, Scope::File)
            .unwrap()
            .allow(writable, Operation::Read, scope)
            .unwrap()
            .allow(writable, Operation::Write, scope)
            .unwrap();
        let error = MountView::plan(&config).unwrap_err().to_string();
        assert!(error.contains("writable dependency"), "{error}");
        assert!(error.contains("no explicit execution grant"), "{error}");
        assert!(error.contains(interpreter.to_str().unwrap()), "{error}");

        let allowed = config
            .allow(&interpreter, Operation::Exec, Scope::File)
            .unwrap();
        assert_eq!(allowed.warnings().len(), 1);
        let dependencies = elf_dependencies(&program, &allowed).unwrap();
        assert!(dependencies.iter().any(|dependency| {
            dependency.resolved == interpreter && dependency.origin == MountOrigin::Interpreter
        }));
        assert!(MountView::plan(&allowed).is_ok());
    }
}

#[test]
fn writable_dependency_cannot_extend_a_read_only_programs_reach() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        let library = planted_image(
            program.parent().unwrap(),
            "libbuilt.so",
            &synthetic_elf(None, &[note.to_str().unwrap()], None),
        );
        let launcher = planted_image(
            note.parent().unwrap(),
            "launcher",
            &synthetic_elf(None, &[library.to_str().unwrap()], None),
        );
        let config = config
            .allow(launcher, Operation::Exec, Scope::File)
            .unwrap()
            .allow(library, Operation::Exec, Scope::File)
            .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn a_read_only_program_cannot_import_a_writable_dependency_links_target() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        let library = program.parent().unwrap().join("libbuilt.so");
        std::os::unix::fs::symlink(&note, &library).unwrap();
        let launcher = planted_image(
            note.parent().unwrap(),
            "launcher",
            &synthetic_elf(None, &[library.to_str().unwrap()], None),
        );
        let config = config
            .allow(launcher, Operation::Exec, Scope::File)
            .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn a_writable_parent_in_a_dependency_link_chain_cannot_import_operator_bytes() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        let hop = program.parent().unwrap().join("hop");
        std::os::unix::fs::symlink(note.parent().unwrap(), &hop).unwrap();
        let outer = note.parent().unwrap().join("outer.so");
        std::os::unix::fs::symlink(hop.join("operator.txt"), &outer).unwrap();
        let launcher = planted_image(
            note.parent().unwrap(),
            "launcher",
            &synthetic_elf(None, &[outer.to_str().unwrap()], None),
        );
        let config = config
            .allow(launcher, Operation::Exec, Scope::File)
            .unwrap();
        refuses_ungranted(&config, &outer);
    });
}

#[test]
fn writable_rpath_cannot_extend_a_read_only_dependency() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        let library = planted_image(
            note.parent().unwrap(),
            "libmiddle.so",
            &synthetic_elf(None, &["operator.txt"], None),
        );
        let config = config
            .allow(&library, Operation::Read, Scope::File)
            .unwrap();
        std::fs::write(
            &program,
            synthetic_elf_paths(
                None,
                &[library.to_str().unwrap()],
                None,
                Some(note.parent().unwrap().to_str().unwrap()),
            ),
        )
        .unwrap();
        refuses_ungranted(&config, &note);
    });
}

#[test]
fn a_dependency_symlink_inside_a_write_grant_does_not_authorize_its_target() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (_directory, program, note, config) = fixture();
        let link = program.parent().unwrap().join("libnote.so");
        std::os::unix::fs::symlink(&note, &link).unwrap();
        std::fs::write(
            &program,
            synthetic_elf(None, &[link.to_str().unwrap()], None),
        )
        .unwrap();
        refuses_ungranted(&config, &link);
    });
}

#[test]
fn a_replaceable_image_parent_cannot_supply_ungranted_dependencies() {
    super::super::super::failure_tests::in_fresh_process(|| {
        let (directory, program, note, config) = fixture();
        let parent = program.parent().unwrap();
        let old = parent.with_extension("old");
        std::fs::rename(parent, &old).unwrap();
        std::fs::create_dir(parent).unwrap();
        std::fs::write(
            &program,
            synthetic_elf(None, &[note.to_str().unwrap()], None),
        )
        .unwrap();
        let error = crate::floors::require_all(&config).unwrap_err();
        assert!(
            error.to_string().contains("object changed before apply"),
            "{error}"
        );

        // A fresh grant can approve the replacement image, but not its ungranted dependency.
        let refreshed = ContainmentConfig::new()
            .allow(parent.parent().unwrap(), Operation::Write, Scope::Root)
            .unwrap()
            .allow(&program, Operation::Exec, Scope::File)
            .unwrap()
            .anchored_at(directory.path());
        refuses_ungranted(&refreshed, &note);
    });
}

#[test]
fn metadata_and_directory_entries_do_not_authorize_dependency_bytes() {
    super::super::super::failure_tests::in_fresh_process(|| {
        for (operation, scope) in [
            (Operation::Metadata, Scope::Root),
            (Operation::Read, Scope::Dir),
        ] {
            let (_directory, program, note, config) = fixture();
            let path = if scope == Scope::File {
                note.as_path()
            } else {
                note.parent().unwrap()
            };
            let config = config.allow(path, operation, scope).unwrap();
            std::fs::write(
                &program,
                synthetic_elf(None, &[note.to_str().unwrap()], None),
            )
            .unwrap();
            refuses_ungranted(&config, &note);
        }
    });
}

#[test]
fn a_loader_directory_symlink_does_not_authorize_operator_bytes() {
    super::super::super::failure_tests::in_fresh_process(|| {
        if !mount_namespace_is_available() {
            return;
        }
        assert!(forked(|| {
            assert!(enter_private_namespace());
            mount_syscall(
                Some(Path::new("tmpfs")),
                Path::new("/usr/lib"),
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV,
                None,
            )
            .unwrap();
            let (_directory, program, note, config) = fixture();
            let link = Path::new("/usr/lib/libbox_operator.so");
            std::os::unix::fs::symlink(&note, link).unwrap();
            std::fs::write(
                &program,
                synthetic_elf(None, &[link.to_str().unwrap()], None),
            )
            .unwrap();
            refuses_ungranted(&config, link);
            true
        }));
    });
}

#[test]
fn a_writable_library_in_a_loader_directory_requires_an_explicit_execution_grant() {
    super::super::super::failure_tests::in_fresh_process(|| {
        if !mount_namespace_is_available() {
            return;
        }
        assert!(forked(|| {
            assert!(enter_private_namespace());
            mount_syscall(
                Some(Path::new("tmpfs")),
                Path::new("/usr/lib"),
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV,
                None,
            )
            .unwrap();
            let library = planted_image(
                Path::new("/usr/lib"),
                "libbox_writable.so",
                &synthetic_elf(None, &[], None),
            );
            assert!(inside_loader_directory(&library));
            let directory = tempfile::tempdir().unwrap();
            let home = directory.path().canonicalize().unwrap();
            let program = planted_image(
                &home,
                "program",
                &synthetic_elf(None, &[library.to_str().unwrap()], None),
            );
            let config = ContainmentConfig::new()
                .allow(&program, Operation::Exec, Scope::File)
                .unwrap()
                .allow(&library, Operation::Read, Scope::File)
                .unwrap()
                .allow(&library, Operation::Write, Scope::File)
                .unwrap();
            let error = MountView::plan(&config).unwrap_err().to_string();
            assert!(error.contains("writable dependency"), "{error}");
            assert!(error.contains("no explicit execution grant"), "{error}");
            assert!(error.contains(library.to_str().unwrap()), "{error}");

            let allowed = config
                .allow(&library, Operation::Exec, Scope::File)
                .unwrap();
            assert_eq!(allowed.warnings().len(), 1);
            assert!(MountView::plan(&allowed).is_ok());
            true
        }));
    });
}

#[test]
fn stated_byte_grants_admit_only_immutable_dependency_bytes() {
    super::super::super::failure_tests::in_fresh_process(|| {
        if !mount_namespace_is_available() {
            return;
        }
        for operation in [Operation::Read, Operation::Write, Operation::Exec] {
            for scope in [Scope::File, Scope::Root] {
                let (_directory, program, note, config) = fixture();
                std::fs::write(&note, synthetic_elf(None, &[], None)).unwrap();
                let grant = if scope == Scope::Root {
                    note.parent().unwrap()
                } else {
                    &note
                };
                let config = config.allow(grant, operation, scope).unwrap();
                std::fs::write(
                    &program,
                    synthetic_elf(None, &[note.to_str().unwrap()], None),
                )
                .unwrap();
                if operation == Operation::Write {
                    let error = MountView::plan(&config).unwrap_err();
                    assert!(error.to_string().contains("writable dependency"), "{error}");
                    continue;
                }
                let view = MountView::plan(&config).unwrap();
                assert!(forked(|| {
                    assert!(enter_private_namespace());
                    let root = tempfile::tempdir().unwrap();
                    assert!(establish_every_entry(&view, root.path()));
                    let inside = root.path().join(note.strip_prefix("/").unwrap());
                    assert_eq!(
                        std::fs::read(inside).unwrap(),
                        std::fs::read(&note).unwrap()
                    );
                    true
                }));
            }
        }
    });
}

#[test]
fn dependency_mounts_refuse_leaf_or_parent_replacement() {
    super::super::super::failure_tests::in_fresh_process(|| {
        if !mount_namespace_is_available() {
            return;
        }
        for interpreter in [false, true] {
            for parent in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let home = directory.path().canonicalize().unwrap();
                let library = planted_image(&home, "deps/library", &synthetic_elf(None, &[], None));
                let note = planted_image(&home, "outside/library", b"ungranted operator bytes");
                let image = if interpreter {
                    synthetic_elf(Some(library.to_str().unwrap()), &[], None)
                } else {
                    synthetic_elf(None, &[library.to_str().unwrap()], None)
                };
                let program = planted_image(&home, "bin/program", &image);
                let config = ContainmentConfig::new()
                    .allow(program, Operation::Exec, Scope::File)
                    .unwrap();
                let view = MountView::plan(&config).unwrap();
                let (replaced, destination) = if parent {
                    (library.parent().unwrap(), note.parent().unwrap())
                } else {
                    (library.as_path(), note.as_path())
                };
                std::fs::rename(replaced, replaced.with_extension("saved")).unwrap();
                std::os::unix::fs::symlink(destination, replaced).unwrap();
                assert_eq!(
                    std::fs::read(&library).unwrap(),
                    b"ungranted operator bytes"
                );
                assert!(forked(|| {
                    assert!(enter_private_namespace());
                    let root = tempfile::tempdir().unwrap();
                    let established = establish_every_entry(&view, root.path());
                    let inside = root.path().join(library.strip_prefix("/").unwrap());
                    !established && std::fs::read(inside).is_err()
                }));
                eprintln!(
                    "pinned dependency: interpreter={interpreter}, parent={parent}, refused=1, leaked=0"
                );
            }
        }
    });
}

#[test]
fn concurrent_dependency_replacement_never_changes_the_mounted_bytes() {
    super::super::super::failure_tests::in_fresh_process(|| {
        if !mount_namespace_is_available() {
            return;
        }
        race_dependency_replacement(false);
        race_dependency_replacement(true);
    });
}

fn race_dependency_replacement(parent: bool) {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let library = planted_image(&home, "deps/library", &synthetic_elf(None, &[], None));
    let note = planted_image(&home, "outside/library", b"ungranted operator bytes");
    let program = planted_image(
        &home,
        "bin/program",
        &synthetic_elf(None, &[library.to_str().unwrap()], None),
    );
    let config = ContainmentConfig::new()
        .allow(program, Operation::Exec, Scope::File)
        .unwrap();
    let view = MountView::plan(&config).unwrap();
    let replacement = home.join("replacement");
    let (replaced, destination) = if parent {
        (library.parent().unwrap(), note.parent().unwrap())
    } else {
        (library.as_path(), note.as_path())
    };
    std::os::unix::fs::symlink(destination, &replacement).unwrap();
    // The replacement runs in a separate process so forked mount probes stay single-threaded.
    let (mut control, mut worker) = UnixStream::pair().unwrap();
    worker.set_nonblocking(true).unwrap();
    assert!(forked(|| {
        assert!(enter_private_namespace());
        let left = path_to_c(replaced).unwrap();
        let right = path_to_c(&replacement).unwrap();
        // SAFETY: the child only exchanges two fixture paths until the parent terminates it.
        let racer = unsafe { libc::fork() };
        assert!(racer >= 0);
        if racer == 0 {
            let mut swaps = 0u64;
            worker.write_all(b"R").unwrap();
            loop {
                let mut stop = [0];
                if worker.read(&mut stop).is_ok_and(|count| count == 1) {
                    worker.write_all(&swaps.to_le_bytes()).unwrap();
                    // SAFETY: the race child terminates without running the test harness.
                    unsafe { libc::_exit(0) };
                }
                // SAFETY: both names are live C strings and both paths belong to this fixture.
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        left.as_ptr(),
                        libc::AT_FDCWD,
                        right.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                };
                if result != 0 {
                    // SAFETY: the race child reports a fixture failure and terminates.
                    unsafe { libc::_exit(1) };
                }
                swaps += 1;
            }
        }
        let mut ready = [0];
        control.read_exact(&mut ready).unwrap();
        let mut admitted = 0;
        let mut refused = 0;
        let mut leaked = 0;
        for _ in 0..64 {
            let root = tempfile::tempdir().unwrap();
            let established = establish_every_entry(&view, root.path());
            let inside = root.path().join(library.strip_prefix("/").unwrap());
            match std::fs::read(inside) {
                Ok(bytes) if bytes == synthetic_elf(None, &[], None) && established => {
                    admitted += 1
                }
                Err(_) if !established => refused += 1,
                _ => leaked += 1,
            }
        }
        control.write_all(b"S").unwrap();
        let mut swaps = [0; 8];
        control.read_exact(&mut swaps).unwrap();
        let swaps = u64::from_le_bytes(swaps);
        // SAFETY: racer is this process's child.
        unsafe {
            let mut status = 0;
            assert_eq!(libc::waitpid(racer, &mut status, 0), racer);
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 0);
        }
        assert!(swaps > 0);
        eprintln!(
            "concurrent dependency replacement: parent={parent} swaps={swaps} attempts=64 admitted={admitted} refused={refused} leaked={leaked}"
        );
        assert_eq!(admitted + refused, 64);
        assert_eq!(leaked, 0);
        true
    }));
}

#[test]
fn startup_groups_missing_reads_across_executables_without_inspecting_them() {
    let (_directory, program, note, config) = fixture();
    let hidden = planted_image(
        note.parent().unwrap(),
        "hidden",
        &synthetic_elf(None, &[], None),
    );
    std::fs::write(
        &note,
        synthetic_elf(None, &[hidden.to_str().unwrap()], None),
    )
    .unwrap();
    let second = planted_image(
        note.parent().unwrap(),
        "second",
        &synthetic_elf(None, &[], None),
    );
    std::fs::write(
        &program,
        synthetic_elf(None, &[note.to_str().unwrap()], None),
    )
    .unwrap();
    let other = planted_image(
        program.parent().unwrap(),
        "other",
        &synthetic_elf(
            None,
            &[second.to_str().unwrap(), note.to_str().unwrap()],
            None,
        ),
    );
    let config = config.allow(other, Operation::Exec, Scope::File).unwrap();
    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(error.contains("2 dependencies lack read access"), "{error}");
    assert!(
        error.contains("operator.txt") && error.contains("second"),
        "{error}"
    );
    assert!(!error.contains("/hidden"), "{error}");
    let allowed = config
        .allow(note.parent().unwrap(), Operation::Read, Scope::Root)
        .unwrap();
    assert!(MountView::plan(&allowed).is_ok());
}

#[test]
fn a_missing_read_names_every_hard_link_of_the_image() {
    let (_directory, program, note, config) = fixture();
    std::fs::write(
        &program,
        synthetic_elf(None, &[note.to_str().unwrap()], None),
    )
    .unwrap();
    let alias = program.with_file_name("alias");
    std::fs::hard_link(&program, &alias).unwrap();
    let config = config.allow(&alias, Operation::Exec, Scope::File).unwrap();
    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(error.contains("1 dependencies lack read access"), "{error}");
    assert!(
        error.contains(program.to_str().unwrap()) && error.contains(alias.to_str().unwrap()),
        "{error}"
    );
}

#[test]
fn an_explicitly_denied_dependency_is_not_offered_as_a_read_grant() {
    let (_directory, program, note, config) = fixture();
    std::fs::write(
        &program,
        synthetic_elf(None, &[note.to_str().unwrap()], None),
    )
    .unwrap();
    let config = config.refuse(&note, Scope::File).unwrap();
    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(
        error.contains("explicitly denied") && !error.contains("read_file"),
        "{error}"
    );
}

/// **A library found beneath a large string table meets the admission of every other library**,
/// so a writable one needs an explicit execution grant.
#[test]
fn a_writable_library_beneath_a_large_string_table_requires_an_explicit_execution_grant() {
    let (_directory, program, note, config) = fixture();
    let home = note.parent().unwrap().parent().unwrap();
    let writable = planted_image(
        program.parent().unwrap(),
        "libwritable.so",
        &synthetic_elf(None, &[], None),
    );
    let large = planted_image(
        home,
        "installed/liblarge.so",
        &synthetic_elf_after_names(
            None,
            &[writable.to_str().unwrap()],
            None,
            None,
            4 * 1024 * 1024 + 1,
        ),
    );
    let launcher = planted_image(
        home,
        "installed/launcher",
        &synthetic_elf(None, &[large.to_str().unwrap()], None),
    );
    let config = config
        .allow(&launcher, Operation::Exec, Scope::File)
        .unwrap();
    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(
        error.contains("writable dependency") && error.contains("libwritable.so"),
        "{error}"
    );
    let allowed = config
        .allow(&writable, Operation::Exec, Scope::File)
        .unwrap();
    assert!(MountView::plan(&allowed).is_ok());
}

fn read_only_library_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let library = planted_image(
        &home,
        "installed/library.so",
        &synthetic_elf(None, &[], None),
    );
    std::fs::set_permissions(&library, std::fs::Permissions::from_mode(0o444)).unwrap();
    let program = planted_image(
        &home,
        "bin/program",
        &synthetic_elf(None, &[library.to_str().unwrap()], None),
    );
    let workspace = home.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    (directory, program, library, workspace)
}

#[test]
fn an_owned_read_only_hard_link_still_requires_an_execution_grant() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let (_directory, program, library, workspace) = read_only_library_fixture();
    std::fs::hard_link(&library, library.with_extension("linked")).unwrap();
    let identity = library.metadata().unwrap();
    // SAFETY: getuid only reads the calling process's identity.
    assert_eq!(identity.uid(), unsafe { libc::getuid() });
    assert_eq!(identity.mode() & 0o777, 0o444);
    assert_eq!(identity.nlink(), 2);
    let config = ContainmentConfig::new()
        .allow(&program, Operation::Exec, Scope::File)
        .unwrap()
        .allow(&library, Operation::Read, Scope::File)
        .unwrap()
        .allow(&workspace, Operation::Read, Scope::Root)
        .unwrap()
        .allow(&workspace, Operation::Write, Scope::Root)
        .unwrap();

    assert!(workload_writable(&config, &library, MECHANISM).unwrap());
    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(error.contains("writable dependency"), "{error}");
    assert!(error.contains(library.to_str().unwrap()), "{error}");
    std::fs::set_permissions(&library, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(library.metadata().unwrap().mode() & 0o777, 0o644);
}

#[test]
fn a_read_only_library_with_direct_write_reach_still_requires_execution() {
    use std::os::unix::fs::MetadataExt as _;

    for scope in [Scope::File, Scope::Root] {
        let (_directory, program, library, _workspace) = read_only_library_fixture();
        assert_eq!(library.metadata().unwrap().nlink(), 1);
        let path = if scope == Scope::File {
            library.as_path()
        } else {
            library.parent().unwrap()
        };
        let config = ContainmentConfig::new()
            .allow(&program, Operation::Exec, Scope::File)
            .unwrap()
            .allow(path, Operation::Read, scope)
            .unwrap()
            .allow(path, Operation::Write, scope)
            .unwrap();

        let error = MountView::plan(&config).unwrap_err().to_string();
        assert!(error.contains("writable dependency"), "{error}");
        assert!(error.contains(library.to_str().unwrap()), "{error}");
        let allowed = config
            .allow(&library, Operation::Exec, Scope::File)
            .unwrap();
        assert!(MountView::plan(&allowed).is_ok());
    }
}

#[test]
fn a_read_only_library_with_an_exact_writable_alias_still_requires_execution() {
    use std::os::unix::fs::MetadataExt as _;

    let (_directory, program, library, workspace) = read_only_library_fixture();
    let alias = workspace.join("library-alias.so");
    std::fs::hard_link(&library, &alias).unwrap();
    assert_eq!(library.metadata().unwrap().nlink(), 2);
    let config = ContainmentConfig::new()
        .allow(&program, Operation::Exec, Scope::File)
        .unwrap()
        .allow(&library, Operation::Read, Scope::File)
        .unwrap()
        .allow(&alias, Operation::Read, Scope::File)
        .unwrap()
        .allow(&alias, Operation::Write, Scope::File)
        .unwrap();
    assert!(
        config
            .authorizations()
            .iter()
            .all(|grant| { grant.operation != Operation::Write || grant.scope == Scope::File })
    );

    let error = MountView::plan(&config).unwrap_err().to_string();
    assert!(error.contains("writable dependency"), "{error}");
    assert!(error.contains(library.to_str().unwrap()), "{error}");
}

#[test]
fn a_writable_hard_link_restricts_an_image_selected_through_another_path() {
    let (_directory, program, note, config) = fixture();
    let installed = planted_image(
        note.parent().unwrap(),
        "installed-program",
        &synthetic_elf(None, &[note.to_str().unwrap()], None),
    );
    std::fs::hard_link(&installed, program.parent().unwrap().join("alias")).unwrap();
    let config = config
        .allow(&installed, Operation::Exec, Scope::File)
        .unwrap();
    refuses_ungranted(&config, &note);
}

#[test]
fn a_dependency_is_planned_only_as_a_shared_library() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let note = planted_image(&home, "notes/operator.txt", b"synthetic operator bytes\n");
    let library = planted_image(&home, "vendor/libreal.so", &synthetic_elf(None, &[], None));
    let note_link = home.join("bin/libnote.so");
    let library_link = home.join("bin/libreal.so");
    std::fs::create_dir(home.join("bin")).unwrap();
    std::os::unix::fs::symlink(&note, &note_link).unwrap();
    std::os::unix::fs::symlink(&library, &library_link).unwrap();
    let plan = |needed: &Path, read: Option<&Path>| {
        let program = planted_image(
            &home,
            "bin/tool",
            &synthetic_elf(None, &[needed.to_str().unwrap()], None),
        );
        let mut config = ContainmentConfig::new()
            .allow(&program, Operation::Exec, Scope::File)
            .unwrap()
            .anchored_at(&home);
        if let Some(read) = read {
            config = config.allow(read, Operation::Read, Scope::File).unwrap();
        }
        MountView::plan(&config).map(|view| {
            view.entries()
                .iter()
                .filter(|entry| entry.origin == MountOrigin::Library)
                .map(|entry| entry.target.clone())
                .collect::<Vec<_>>()
        })
    };

    // The control: a shared library where the program names it is planned.
    assert_eq!(
        plan(&library, None).unwrap(),
        std::slice::from_ref(&library)
    );
    assert_eq!(
        plan(&library_link, None).unwrap(),
        std::slice::from_ref(&library_link),
        "a link to a shared library elsewhere is followed"
    );

    let altered = |name: &str, offset: usize, value: u8| {
        let mut image = synthetic_elf(None, &[], None);
        image[offset] = value;
        planted_image(&home, name, &image)
    };
    // Byte 4 holds the word size, byte 5 the byte order, and byte 16 the object type.
    let narrow = altered("first/libreal.so", 4, 1);
    let swapped = altered("vendor/libswapped.so", 5, 2);
    // The dynamic table ends the image: its first entry becomes `DT_FLAGS_1` with `DF_1_PIE`.
    let flagged = |name: &str, flags: u64| {
        let mut image = synthetic_elf(None, &[], Some("unused"));
        let entry = image.len() - 48;
        image[entry..entry + 8].copy_from_slice(&0x6fff_fffb_u64.to_le_bytes());
        image[entry + 8..entry + 16].copy_from_slice(&flags.to_le_bytes());
        planted_image(&home, name, &image)
    };
    let executable = flagged("vendor/git", 0x0800_0000);
    let now_bound = flagged("vendor/libnow.so", 1);
    assert_eq!(
        plan(&now_bound, None).unwrap(),
        std::slice::from_ref(&now_bound),
        "other flags leave a shared library a library"
    );
    let program_image = altered("vendor/program", 16, 2);

    // A search passes over a library of another word size and takes the next directory's.
    let searching = planted_image(
        &home,
        "bin/searching",
        &synthetic_elf(
            None,
            &["libreal.so"],
            Some("$ORIGIN/../first:$ORIGIN/../vendor"),
        ),
    );
    let config = ContainmentConfig::new()
        .allow(&searching, Operation::Exec, Scope::File)
        .unwrap()
        .anchored_at(&home);
    let view = MountView::plan(&config).unwrap();
    assert!(
        view.entries()
            .iter()
            .all(|entry| !entry.target.starts_with(home.join("first")))
            && view.entries().iter().any(|entry| entry.target == library),
        "{:#?}",
        view.entries()
    );

    for (needed, read, expected) in [
        (&note, None, "not a shared library"),
        (&note, Some(&note), "not a shared library"),
        (&narrow, None, "not a shared library"),
        (&swapped, None, "not a shared library"),
        (&executable, None, "not a shared library"),
        (&program_image, None, "not a shared library"),
        (&note_link, Some(&note), "not a shared library"),
        (&note_link, None, "not a shared library"),
    ] {
        let error = plan(needed, read.map(PathBuf::as_path))
            .expect_err("the dependency must be refused")
            .to_string();
        assert!(error.contains(expected), "{needed:?}: {error}");
    }
}

#[test]
fn a_chain_another_process_can_write_gains_no_unstated_dependency_read() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let library = planted_image(&home, "vendor/libdep.so", &synthetic_elf(None, &[], None));
    let program = planted_image(
        &home,
        "project/bin/tool",
        &synthetic_elf(None, &[library.to_str().unwrap()], None),
    );
    // A process with no write grant of its own, as a tool's table gives.
    let own = || {
        ContainmentConfig::new()
            .allow(&program, Operation::Exec, Scope::File)
            .unwrap()
            .anchored_at(&home)
    };
    let plans = |config: &ContainmentConfig| {
        elf_dependencies(&program, config)
            .unwrap_or_else(|error| panic!("{error}"))
            .iter()
            .any(|dependency| dependency.resolved == library)
    };
    let refusal = |config: &ContainmentConfig| {
        let error = elf_dependencies(&program, config)
            .err()
            .expect("the dependency needs a stated grant")
            .to_string();
        assert!(error.contains("1 dependencies lack read access"), "{error}");
        error
    };

    assert!(plans(&own()), "a chain no process writes keeps its reads");
    let elsewhere = own()
        .state_workload_write(home.join("notes"), Scope::Root, "[agent]", &[])
        .unwrap();
    assert!(plans(&elsewhere), "a write elsewhere changes nothing");

    let written = own()
        .state_workload_write(home.join("project"), Scope::Root, "[agent]", &[])
        .unwrap();
    let error = refusal(&written);
    assert!(
        error.contains("[agent]") && error.contains(home.join("project").to_str().unwrap()),
        "the refusal names the other process's grant: {error}"
    );
    // A directory the other process cannot change is not written, and one elsewhere changes nothing.
    let stating = |kept: &str| {
        own().state_workload_write(
            home.join("project"),
            Scope::Root,
            "[agent]",
            &[PathBuf::from(kept)],
        )
    };
    let bin = home.join("project/bin");
    assert!(
        plans(&stating(bin.to_str().unwrap()).unwrap()),
        "a kept directory holds the program"
    );
    refusal(&stating(home.join("project/other").to_str().unwrap()).unwrap());
    assert!(stating("project/bin").is_err(), "a relative kept directory");
    let reloaded = stating(bin.to_str().unwrap()).unwrap().to_json().unwrap();
    assert!(plans(&ContainmentConfig::from_json(&reloaded).unwrap()));
    let both = written
        .clone()
        .state_workload_write(home.join("notes"), Scope::Root, "[tool.other]", &[])
        .unwrap();
    let error = refusal(&both);
    assert!(
        error.contains("[agent]") && !error.contains("[tool.other]"),
        "the refusal names only the grant that holds the program: {error}"
    );
    let planned = MountView::plan(&written)
        .expect_err("the view needs a stated grant")
        .to_string();
    assert!(
        planned.contains("lack read access") && planned.contains("[agent]"),
        "{planned}"
    );
    let json = written.to_json().unwrap();
    refusal(&ContainmentConfig::from_json(&json).unwrap());
    let project = home.join("project");
    // Only the stated write becomes relative: no grant of the process names the notes.
    let json = elsewhere.to_json().unwrap();
    let relative = json.replace(home.join("notes").to_str().unwrap(), "notes");
    assert_ne!(relative, json);
    let error = ContainmentConfig::from_json(&relative)
        .expect_err("a relative stated write is refused")
        .to_string();
    assert!(error.contains("notes"), "{error}");
    assert!(
        own()
            .state_workload_write("project", Scope::Root, "[agent]", &[])
            .is_err()
    );
    assert!(
        own()
            .state_workload_write(&project, Scope::Dir, "[agent]", &[])
            .is_err()
    );
    refusal(
        &own()
            .state_workload_write(&program, Scope::File, "[agent]", &[])
            .unwrap(),
    );
    refusal(
        &own()
            .state_workload_write(home.join("vendor"), Scope::Root, "[tool.other]", &[])
            .unwrap(),
    );

    let stated = written
        .allow(&library, Operation::Read, Scope::File)
        .unwrap();
    assert!(plans(&stated), "a stated read admits the dependency");

    // Only a link on the way to the library lies in the other process's tree.
    // The link is a directory, so the library's own entry stays in the directory that holds it.
    let linked = home.join("links/vendor");
    std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(home.join("vendor"), &linked).unwrap();
    let link = linked.join("libdep.so");
    std::fs::write(
        &program,
        synthetic_elf(None, &[link.to_str().unwrap()], None),
    )
    .unwrap();
    assert!(plans(&own()), "a link no process writes keeps its reads");
    refusal(
        &own()
            .state_workload_write(home.join("links"), Scope::Root, "[agent]", &[])
            .unwrap(),
    );

    // A second name of the library can lie in any tree, and one named exactly is the same file.
    std::fs::write(
        &program,
        synthetic_elf(None, &[library.to_str().unwrap()], None),
    )
    .unwrap();
    let alias = home.join("aliases/libdep.so");
    std::fs::create_dir_all(alias.parent().unwrap()).unwrap();
    std::fs::hard_link(&library, &alias).unwrap();
    std::fs::create_dir(home.join("notes")).unwrap();
    refusal(&elsewhere);
    // A tree on another filesystem, or one that is gone, cannot hold a second name.
    for tree in [Path::new("/proc"), &home.join("absent")] {
        let apart = own()
            .state_workload_write(tree, Scope::Root, "[agent]", &[])
            .unwrap();
        assert!(plans(&apart), "{tree:?} holds no second name");
    }
    refusal(
        &own()
            .state_workload_write(&alias, Scope::File, "[agent]", &[])
            .unwrap(),
    );
}
