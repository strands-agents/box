//! Records the Core checkout identity and embeds signing metadata in macOS binaries.

mod build_metadata;

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let metadata = build_metadata::git_metadata(&dir);
    println!("cargo:rerun-if-changed=build_metadata.rs");
    for path in metadata.watched_paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!(
        "cargo:rustc-env=STRANDS_BOX_GIT_COMMIT={}",
        metadata.commit.as_deref().unwrap_or_default()
    );
    println!("cargo::rustc-check-cfg=cfg(box_native_test_faults)");
    println!("cargo::rustc-check-cfg=cfg(box_native_kernel_tests)");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-changed=src/run/macos_enforcement/bridge.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var_os("CARGO_FEATURE_NATIVE_FILESYSTEM_POLICY").is_some()
    {
        compile_linux_guard();
        if matches!(
            std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            Ok("aarch64" | "x86_64")
        ) && std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() == Ok("64")
            && std::env::var_os("CARGO_FEATURE_TEST_SUPPORT").is_some()
        {
            compile_linux_test_workloads();
        }
    }
    // Only macOS binaries carry the section; Linux links unchanged.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("set by cargo"));
    embed(&dir, &out, "strands-box", "Info.plist");
    embed(
        &dir,
        &out,
        "strands-box-sock-alias",
        "Info-sock-alias.plist",
    );
    if std::env::var_os("CARGO_FEATURE_NATIVE_FILESYSTEM_POLICY").is_some() {
        compile_bridge();
    }
}

/// Attach `template` to the `bin` binary via the darwin `-sectcreate` link args,
/// with the crate's own version substituted so a stamped release cannot ship a
/// plist that disagrees with `--version`.
fn embed(dir: &Path, out: &Path, bin: &str, template: &str) {
    let source = dir.join(template);
    println!("cargo:rerun-if-changed={}", source.display());

    let version = std::env::var("CARGO_PKG_VERSION").expect("set by cargo");
    let body = std::fs::read_to_string(&source)
        .unwrap_or_else(|error| panic!("read {}: {error}", source.display()))
        .replace("__VERSION__", &version);
    let rendered = out.join(template);
    std::fs::write(&rendered, body)
        .unwrap_or_else(|error| panic!("write {}: {error}", rendered.display()));

    println!("cargo:rustc-link-arg-bin={bin}=-sectcreate");
    println!("cargo:rustc-link-arg-bin={bin}=__TEXT");
    println!("cargo:rustc-link-arg-bin={bin}=__info_plist");
    println!("cargo:rustc-link-arg-bin={bin}={}", rendered.display());
}

fn compile_bridge() {
    let target = std::env::var("TARGET").expect("target");
    let deployment = Command::new(std::env::var_os("RUSTC").expect("Rust compiler"))
        .args(["--print", "deployment-target", "--target", &target])
        .output()
        .expect("read Rust deployment target");
    assert!(
        deployment.status.success(),
        "Rust deployment target query failed"
    );
    let deployment = String::from_utf8(deployment.stdout).expect("UTF-8 deployment target");
    let deployment = deployment
        .trim()
        .strip_prefix("MACOSX_DEPLOYMENT_TARGET=")
        .expect("macOS deployment target");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("build output"));
    let object = output.join("box_endpoint_security.o");
    let archive = output.join("libbox_endpoint_security.a");
    let status = Command::new("/usr/bin/xcrun")
        .args(["clang", "-target"])
        .arg(&target)
        .arg(format!("-mmacosx-version-min={deployment}"))
        .args(["-fblocks", "-std=c11", "-Wall", "-Wextra", "-Werror", "-c"])
        .arg("src/run/macos_enforcement/bridge.c")
        .arg("-o")
        .arg(&object)
        .status()
        .expect("compile Endpoint Security bridge");
    assert!(
        status.success(),
        "Endpoint Security bridge compilation failed"
    );
    let status = Command::new("/usr/bin/xcrun")
        .args(["ar", "crs"])
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("archive Endpoint Security bridge");
    assert!(status.success(), "Endpoint Security bridge archive failed");
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=box_endpoint_security");
    println!("cargo:rustc-link-lib=EndpointSecurity");
    println!("cargo:rustc-link-lib=bsm");
}

fn compile_linux_guard() {
    let source = "src/run/linux_enforcement/guard/api.c";
    println!("cargo:rerun-if-changed={source}");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("build output"));
    let object = output.join("box_entry_guard.o");
    let archive = output.join("libbox_entry_guard.a");
    let status = Command::new("cc")
        .args([
            "-std=c11",
            "-fPIC",
            "-D_GNU_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            source,
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("compile entry guard");
    assert!(status.success(), "entry guard compilation failed");
    let status = Command::new("ar")
        .args(["crs"])
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("archive entry guard");
    assert!(status.success(), "entry guard archive failed");
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=box_entry_guard");
}

fn compile_linux_test_workloads() {
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("build output"));
    for (source, name, variable) in [
        (
            "tests/support/linux_native_workload.c",
            "native-workload",
            "NATIVE_WORKLOAD",
        ),
        (
            "tests/support/linux_native_failure_workload.c",
            "native-failure-workload",
            "NATIVE_FAILURE_WORKLOAD",
        ),
        (
            "tests/support/linux_native_late_file_workload.c",
            "native-late-file-workload",
            "NATIVE_LATE_FILE_WORKLOAD",
        ),
    ] {
        println!("cargo:rerun-if-changed={source}");
        let binary = output.join(name);
        let status = Command::new("cc")
            .args([
                "-D_GNU_SOURCE",
                "-std=c11",
                "-O2",
                "-nostdlib",
                "-static",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-pie",
                "-no-pie",
                source,
                "-o",
            ])
            .arg(&binary)
            .status()
            .expect("compile native filesystem test workload");
        assert!(
            status.success(),
            "native filesystem test workload compilation failed"
        );
        println!("cargo:rustc-env={variable}={}", binary.display());
    }
}
