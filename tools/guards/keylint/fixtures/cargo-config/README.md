<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Planted cargo configurations of the `cargo-config` stage (PS-845)

The `cargo-config` stage (`lib-stages.sh`) copies this folder to a temporary one and runs its own `check_cargo_config` on the root named by each
row of `cases.tsv`: every planted configuration (an `[alias]`, an `include` of a forced crate-scoped
`[env] RUSTC_BOOTSTRAP`, an `@argfile` in `build.rustflags`, per-target rustflags, a wrapper, `build.rustc`, an
escaped key, the legacy file name, a configuration in the parent of the root, a `CARGO_HOME` configuration) must
fail the stage, name its key, and print no value (every value carries the text `PLANTED_VALUE_MARKER`, which must
not appear in the output). The `clean` root must pass. Nothing here is read by a product build, and nothing is
written in the repository.
