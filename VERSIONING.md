# Box versioning and compatibility

Box uses one `major.minor.patch` version for Box Core and the `box` command-line interface (CLI).
In `1.2.3`, the major number is `1`, the minor number is `2`, and the patch number is `3`.
Compare all changes in both products with the latest stable release. Choose the highest increment any change requires.
Increase that number by one and reset each number to its right to zero.
The preview rules apply to all `0.x.y` versions, including releases without a prerelease suffix.

During preview, Box keeps the major number at zero until maintainers adopt the 1.0 compatibility promise.
A new minor number warns users that an upgrade can require changes to their scripts or profiles.
From `1.0.0` onward, users can take minor and patch releases within a major version and keep using the documented interfaces.
A breaking change therefore requires a new major number.

| Change | During preview (`0.x.y`) | From `1.0.0` onward |
|---|---|---|
| End preview and adopt the 1.0 compatibility promise | Major: `0.4.2` → `1.0.0` | Applies once, at the end of preview. |
| Break a supported use | Minor: `0.4.2` → `0.5.0` | Major: `1.2.3` → `2.0.0` |
| Add a compatible feature, or deprecate an interface that still works | Patch: `0.4.2` → `0.4.3` | Minor: `1.2.3` → `1.3.0` |
| Fix a bug or change an internal interface while preserving supported uses | Patch: `0.4.2` → `0.4.3` | Patch: `1.2.3` → `1.2.4` |

For example, suppose a release fixes a typo in Core and removes `--policy` from `box profile create`.
Scripts that select a policy with that flag would stop working. The flag removal sets the shared version
for both products. Choose `0.5.0` if the previous release was `0.4.2`, or `2.0.0` if it was `1.2.3`.

## What counts as a breaking change?

Box covers its documented CLI commands and flags, profile settings, policy behavior, and client requests.
A change breaks compatibility when an upgrade stops a supported use from working or changes a documented result.
For example, removing a documented profile setting can require users to edit their profiles before `box run` can start an agent.
Changing what a documented policy rule allows or requiring an existing client to take a new step before Box accepts a documented request also counts.

The CLI reads a profile and generates `box.toml`, the run configuration it passes to Core.
Core can also read this file directly. Its format is internal and can change between releases.
For example, the CLI and Core can rename a generated key together in a patch if the same profile still starts the same workload with the same access.
The long-term plan is for both the Box CLI and the Box software development kit (SDK) to consume profiles directly.

A security fix can ship in a patch when it closes unintended access and preserves supported uses.
This includes an operation that used to succeed when Box never promised to allow it.
Name the operation Box now refuses in the release notes. If the fix withdraws documented access or breaks another supported use, use the breaking-change increment in the table.

During preview, the CLI can change its commands, profiles, packs, and files in `~/.strands/box` without providing a migration tool.
If users must edit a documented profile key or change a command to keep using Box, choose a minor release and explain the upgrade.
An internal file layout change qualifies for a patch when documented uses still work. See the [CLI development guidance](crates/cli/AGENTS.md#the-cli-is-not-interface-frozen).

Today, Rust applications can [embed Core from source](crates/box/README.md#use-box-as-a-rust-library).
When Box publishes `strands-box` on crates.io, this policy will also cover its documented Rust functions and types, including types it re-exports.
For example, adding a required argument to `strands_box::run` would then count as a breaking change for library callers.
The [Core approval rules](AGENTS.md#strands-box-is-interface-frozen) already govern changes to Core interfaces, including `box.toml` and the component crates.
