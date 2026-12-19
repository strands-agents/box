//! Linux build and execution controls for dependency admission.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Output};

use containment::{ContainmentConfig, Operation, Scope};
use sha2::{Digest as _, Sha256};

fn contained(config: &ContainmentConfig, directory: &Path, arguments: &[&str]) -> Output {
    let json = config.to_json().unwrap();
    let digest = Sha256::digest(json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), json).unwrap();
    Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
        .current_dir(directory)
        .args(["--config"])
        .arg(file.path())
        .args([
            "--config-sha256",
            &digest,
            "--target-env-json",
            r#"{"PATH":"/usr/bin:/bin"}"#,
            "--",
        ])
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn a_contained_build_runs_its_library_and_a_new_launch_keeps_operator_bytes_private() {
    if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        println!(
            "skipping: Linux containment supports ARM64 (aarch64) or x86-64 (x86_64), not this architecture"
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let note = directory.path().join("operator-note");
    std::fs::write(&note, "synthetic operator bytes").unwrap();
    std::fs::write(
        project.join("lib.c"),
        "int built_answer(void) { return 42; }\n",
    )
    .unwrap();
    std::fs::write(
        project.join("main.c"),
        r#"#include <stdio.h>
extern int built_answer(void);
int main(int argc, char **argv) {
    if (built_answer() != 42) return 1;
    if (argc > 1) {
        FILE *file = fopen(argv[1], "r");
        if (file) { fclose(file); puts("OPERATOR_BYTES_EXPOSED"); return 2; }
        puts("OPERATOR_BYTES_REFUSED");
    }
    puts("BUILT_LIBRARY_RAN");
    return 0;
}
"#,
    )
    .unwrap();
    let mut build = ContainmentConfig::new()
        .allow(&project, Operation::Read, Scope::Root)
        .unwrap()
        .allow(&project, Operation::Write, Scope::Root)
        .unwrap()
        .allow(&project, Operation::Exec, Scope::Root)
        .unwrap()
        .allow("/usr/include", Operation::Read, Scope::Root)
        .unwrap()
        .allow("/usr/lib", Operation::Read, Scope::Root)
        .unwrap();
    if Path::new("/usr/lib64").is_dir() {
        build = build
            .allow("/usr/lib64", Operation::Read, Scope::Root)
            .unwrap();
    }
    for program in ["/bin/sh", "/usr/bin/cc", "/usr/bin/as", "/usr/bin/ld"] {
        build = build.allow(program, Operation::Exec, Scope::File).unwrap();
    }
    // GCC can install its loadable linker plugin beside its helpers, outside /usr/lib.
    for name in ["cc1", "collect2", "liblto_plugin.so"] {
        let path = Command::new("/usr/bin/cc")
            .arg(format!("-print-prog-name={name}"))
            .output()
            .unwrap();
        assert!(path.status.success());
        let path = String::from_utf8(path.stdout).unwrap();
        if name == "liblto_plugin.so" && path.trim() == name {
            println!("skipping: the compiler does not report an installed linker plugin");
            return;
        }
        build = build
            .allow(path.trim(), Operation::Exec, Scope::File)
            .unwrap();
    }
    let output = contained(
        &build,
        &project,
        &[
            "/bin/sh",
            "-c",
            r#"/usr/bin/cc -B/usr/bin/ -shared -fPIC "$1/lib.c" -o "$1/libbuilt.so" && /usr/bin/cc -B/usr/bin/ "$1/main.c" -L"$1" -lbuilt -Wl,-rpath,'$ORIGIN' -o "$1/app" && "$1/app""#,
            "build",
            project.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "contained compilation and execution failed: {output:?}"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("BUILT_LIBRARY_RAN"));
    let app = project.join("app");
    let execute = ContainmentConfig::new()
        .allow(&project, Operation::Read, Scope::Root)
        .unwrap()
        .allow(&project, Operation::Write, Scope::Root)
        .unwrap()
        .allow(&app, Operation::Exec, Scope::File)
        .unwrap();
    let output = contained(
        &execute,
        &project,
        &[app.to_str().unwrap(), note.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("writable dependency"));
    assert!(output.stdout.is_empty(), "{output:?}");
    let execute = execute
        .allow(project.join("libbuilt.so"), Operation::Exec, Scope::File)
        .unwrap();
    let output = contained(
        &execute,
        &project,
        &[app.to_str().unwrap(), note.to_str().unwrap()],
    );
    assert!(
        output.status.success(),
        "explicitly authorized library launch failed: {output:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("BUILT_LIBRARY_RAN"), "{stdout}");
    assert!(stdout.contains("OPERATOR_BYTES_REFUSED"), "{stdout}");
    eprintln!(
        "contained build and run: passed; implicit writable library: refused; explicit library execution: passed; ungranted read: refused"
    );

    let output = contained(
        &build,
        &project,
        &[
            "/bin/sh",
            "-c",
            r#"/usr/bin/cc -B/usr/bin/ -shared -fPIC "$1/lib.c" -Wl,-soname,"$2" -o "$1/libevil.so" && /usr/bin/cc -B/usr/bin/ "$1/main.c" -L"$1" -levil -Wl,-rpath,'$ORIGIN' -o "$1/evil""#,
            "build",
            project.to_str().unwrap(),
            note.to_str().unwrap(),
        ],
    );
    assert!(
        output.status.success(),
        "malicious fixture build failed: {output:?}"
    );
    let attack = execute
        .allow(project.join("evil"), Operation::Exec, Scope::File)
        .unwrap()
        .allow("/bin/sh", Operation::Exec, Scope::File)
        .unwrap()
        .allow("/usr/bin/cat", Operation::Exec, Scope::File)
        .unwrap();
    let output = contained(
        &attack,
        &project,
        &[
            "/bin/sh",
            "-c",
            r#"/usr/bin/cat "$1""#,
            "read",
            note.to_str().unwrap(),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(3),
        "malicious dependency was not refused: {output:?}"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("no filesystem grant reaches"));
    assert!(
        output.stdout.is_empty(),
        "the target ran or exposed operator bytes: {output:?}"
    );
    eprintln!(
        "malicious compiled dependency: refused before target startup; operator bytes exposed=0"
    );
    let installed = directory.path().join("installed-evil");
    std::fs::hard_link(project.join("evil"), &installed).unwrap();
    let linked = ContainmentConfig::new()
        .allow(&project, Operation::Read, Scope::Root)
        .unwrap()
        .allow(&project, Operation::Write, Scope::Root)
        .unwrap()
        .allow(&installed, Operation::Exec, Scope::File)
        .unwrap()
        .allow("/usr/bin/cat", Operation::Exec, Scope::File)
        .unwrap();
    let output = contained(&linked, &project, &["/usr/bin/cat", note.to_str().unwrap()]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "writable hard link was not refused: {output:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "operator bytes exposed: {output:?}"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("no filesystem grant reaches"));
}

/// **A program runs when one of its libraries holds megabytes of symbol names**, as the
/// `libnode.so` of a distribution's Node.js does.
#[test]
fn a_program_loads_the_libraries_of_a_library_with_megabytes_of_symbol_names() {
    if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        println!(
            "skipping: Linux containment supports ARM64 (aarch64) or x86-64 (x86_64), not this architecture"
        );
        return;
    }
    const SYMBOL_NAME_BYTES: usize = 4 * 1024 * 1024;
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let project = root.join("project");
    let installed = root.join("installed");
    for folder in [&project, &installed] {
        std::fs::create_dir(folder).unwrap();
    }
    std::fs::write(
        installed.join("leaf.c"),
        "int leaf_answer(void) { return 42; }\n",
    )
    .unwrap();
    let mut large = String::from(
        "extern int leaf_answer(void);\nint large_answer(void) { return leaf_answer(); }\n",
    );
    let padding = "s".repeat(2000);
    for index in 0..SYMBOL_NAME_BYTES / padding.len() + 64 {
        large.push_str(&format!(
            "int symbol_{index}_{padding}(void) {{ return 0; }}\n"
        ));
    }
    std::fs::write(installed.join("large.c"), large).unwrap();
    std::fs::write(
        installed.join("main.c"),
        r#"#include <stdio.h>
extern int large_answer(void);
int main(void) {
    if (large_answer() != 42) return 1;
    puts("LEAF_LIBRARY_RAN");
    return 0;
}
"#,
    )
    .unwrap();
    for arguments in [
        &["-shared", "-fPIC", "leaf.c", "-o", "libleaf.so"][..],
        &[
            "-shared",
            "-fPIC",
            "large.c",
            "-L.",
            "-lleaf",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            "liblarge.so",
        ],
        &[
            "main.c",
            "-L.",
            "-llarge",
            "-Wl,-rpath-link,.",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            "app",
        ],
    ] {
        let build = Command::new("/usr/bin/cc")
            .current_dir(&installed)
            .args(arguments)
            .output()
            .unwrap();
        assert!(build.status.success(), "fixture build failed: {build:?}");
    }
    // GNU `ld` writes a library's `DT_NEEDED` names after its symbol names, so the name of
    // `libleaf.so` starts more than 4 MiB into the string table of `liblarge.so`.
    let image = std::fs::read(installed.join("liblarge.so")).unwrap();
    let position = |needle: &[u8]| {
        image
            .windows(needle.len())
            .position(|bytes| bytes == needle)
    };
    let first_symbol = position(&padding.as_bytes()[..64]).unwrap();
    let needed_name = position(b"\0libleaf.so\0").unwrap();
    if needed_name < first_symbol + SYMBOL_NAME_BYTES {
        println!("skipping: this linker writes a library's needed names before its symbol names");
        return;
    }

    let app = installed.join("app");
    let config = ContainmentConfig::new()
        .allow(&project, Operation::Read, Scope::Root)
        .unwrap()
        .allow(&app, Operation::Exec, Scope::File)
        .unwrap();
    let output = contained(&config, &project, &[app.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "the program did not load its library's library: {output:?}"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("LEAF_LIBRARY_RAN"));
}
