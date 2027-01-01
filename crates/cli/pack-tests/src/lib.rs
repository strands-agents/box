//! Tests of the packs that `box` ships. Each module tests one pack in `resources/packs`.
#![cfg(all(test, any(target_os = "macos", target_os = "linux")))]

mod support;

mod bedrock;
mod bunx;
mod cargo;
mod claude;
mod claude_subscription;
mod codex;
mod git;
mod go;
mod kiro;
mod node;
mod npm;
mod opencode;
mod pi;
mod playwright;
mod pnpm;
mod pnpx;
mod rg;
mod stash;
mod uvx;
