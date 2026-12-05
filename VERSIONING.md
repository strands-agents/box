# Box versioning and compatibility

Box uses one `major.minor.patch` version for Box Core and the `box` command-line interface (CLI).
In `1.2.3`, the major number is `1`, the minor number is `2`, and the patch number is `3`.
Compare all changes in both products with the latest stable release. Choose the highest increment any change requires.
Increase that number by one and reset each number to its right to zero.
The preview rules apply to all `0.x.y` versions, including releases without a prerelease suffix.

| Increment | During preview (`0.x.y`) | From `1.0.0` onward |
|---|---|---|
| **Major** | **`0.4.2` → `1.0.0`** when maintainers decide to end preview and adopt the 1.0 compatibility rules. | **`1.2.3` → `2.0.0`** for a breaking change, such as removing a documented CLI flag that scripts use. |
| **Minor** | **`0.4.2` → `0.5.0`** for a breaking change, such as removing a documented CLI flag that scripts use. | **`1.2.3` → `1.3.0`** for a compatible feature, such as an optional flag, or for deprecating an interface that still works. |
| **Patch** | **`0.4.2` → `0.4.3`** for compatible changes, including fixes, internal changes, new features such as an optional flag, and deprecations. | **`1.2.3` → `1.2.4`** for a fix or an internal change that preserves supported use, such as correcting the help text for a flag. |

A deprecation tells users to migrate while the existing interface still works.

A preview release that fixes a typo in Box Core and removes a documented CLI flag needs a minor increment for both products.

## What counts as a breaking change?

Box supports the documented behavior of its commands, configuration, policies, and client requests.
A change breaks compatibility when an upgrade stops a supported use from working or changes a documented result.
For example, removing a key from the Box Core configuration file, `box.toml`, can force operators to edit their configuration before Box starts.
Changing what a documented policy rule allows or requiring an existing client to take a new step before Box accepts a documented request also counts.

A fix that restores documented behavior can ship in a patch if it preserves other supported uses.
For example, enforcing a documented denial qualifies for a patch. Withdrawing access that Box documents as allowed is a breaking change.

For Rust applications, Box covers the public interface of the
[`strands-box` library](crates/box/README.md#use-box-as-a-rust-library), including types it re-exports.
Adding a required argument to `strands_box::run`, for example, would force callers to edit their code.
Rust interfaces available only through other workspace crates fall outside this versioning policy.
Contributors still follow the [review rules for changes to component interfaces](CONTRIBUTING.md#strands-box-is-interface-frozen).
