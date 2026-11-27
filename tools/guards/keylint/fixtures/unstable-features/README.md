<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Planted crates of the unstable-gate holder (PS-845)

The `build` stage (`lib-stages.sh`) copies this folder to a temporary one (`@HOST@` becomes the host triple of the pinned
nightly) and runs each crate listed in `cases.tsv` under `held_cargo`, as `cargo build`, as `cargo-clippy clippy
--all-targets`, or both: every way to enable an unstable feature outside the one allowed row (`rustc_private`) must
be refused with the exact text of the last column (build scripts and procedural macros under
`target-applies-to-host = false`, with and without `[host] rustflags`, or under a build target; wrappers; every
rustflags source; an `[alias]` and a `CARGO` that would replace cargo-clippy), and the `ok` crate must build.
Nothing here is compiled by a product build, and nothing is written in the repository.
