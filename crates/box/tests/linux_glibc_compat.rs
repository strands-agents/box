//! Linux binary compatibility with hosts whose glibc predates kernel syscall wrappers.

#![cfg(target_os = "linux")]

use object::{Object as _, ObjectSymbol as _};

#[test]
fn the_linux_binary_does_not_require_glibc_statx_or_renameat2_wrappers() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_strands-box"))
        .expect("the built strands-box binary is readable");
    let binary = object::File::parse(binary.as_slice()).expect("strands-box is an ELF object");
    let required_wrappers: Vec<_> = binary
        .dynamic_symbols()
        .filter(|symbol| symbol.is_undefined() && !symbol.is_weak())
        .filter_map(|symbol| symbol.name().ok())
        .filter(|name| matches!(*name, "statx" | "renameat2"))
        .collect();

    assert!(
        required_wrappers.is_empty(),
        "strands-box requires glibc wrappers unavailable before glibc 2.28: {required_wrappers:?}"
    );
}
