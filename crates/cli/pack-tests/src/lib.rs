//! Tests of the packs that `box` ships: a module named for a pack tests that pack, and `catalog`
//! checks all of them.
#![cfg(all(test, any(target_os = "macos", target_os = "linux")))]

mod support;

mod bedrock;
mod cargo;
mod catalog;
mod claude;
mod claude_subscription;
mod codex;
mod git;
mod go;
mod kiro;
mod node;
mod npm;
mod pi;
mod playwright;
mod pnpm;
mod pnpx;
mod rg;
mod stash;
mod uvx;
