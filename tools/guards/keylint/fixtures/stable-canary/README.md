<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Canary of the stable clippy runs (PS-845)

The `release-clippy` stage (`lib-stages.sh`) copies this folder to a temporary one and runs every cell of `cells.tsv`: a
planted crate (`canary-feature`: `#![feature(macro_attr)]`; `canary-macro-attr`: a `macro_rules!` attribute with no
feature line; `canary-build-script`: the feature in `build.rs`), for the host and for `wasm32-unknown-unknown`, in the
release profile, under one hostile condition (a crate-scoped or plain `RUSTC_BOOTSTRAP`; `-Zcrate-attr` in
`RUSTFLAGS` (every `canary-macro-attr` cell, which needs it) or in `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`; a `RUSTC_WRAPPER`
script that opens the channel; an `[alias]`; a `CARGO` no-op; a toolchain switch; a target dir primed by an unpinned
compile; a forced configuration in the directory the run starts from). There is no `rustflags` row for the two crates
that carry their own feature line (the flag would enable the feature twice and the plain run would fail, which is no
proof) and no `RUSTC=<script>` row (clippy-driver compiles in its own process and never runs the script).
Each cell is refused with the exact
text of its row by `held_stable_clippy`, and its proof column shows the same condition compiling (or the no-op exiting 0)
through the plain stable clippy of the run. The column layout is documented above `check_stable_canary` in `lib-stable.sh`.
Nothing here is compiled by a product build, and nothing is written in the repository.
