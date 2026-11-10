// SPDX-License-Identifier: AGPL-3.0-only
//! The place of the `kdf_slots` helper in this binary. The helper itself stays at
//! `tests/kdf_slots/mod.rs`, because `src/profile.rs` includes that file with
//! `#[path]`, so there is one copy of it. Declaring the file here, once, keeps
//! the module under `tests/it/`, where `.config/nextest.toml` names it
//! (`test(/^kdf_slots::/)`: it holds no test, and the checker lists a heavy
//! helper module that way), and no file is loaded as a module twice.

#[path = "../kdf_slots/mod.rs"]
mod shared;

pub use shared::*;
