// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-node`: one test binary with one module per
//! former test file (PS-678).
//!
//! Why: every file of `tests/` used to be its own test binary, and each one
//! statically linked `libp2p`, `libsignal` and `SQLite` again (one link per file
//! after every `src/` edit). One binary links once. A test keeps its name behind the module of its former file:
//! `limits::a_test` was `a_test` in the binary `limits`, so a filter such as
//! `-E 'test(/^limits::/)'` selects what `-E 'binary(limits)'` did. Under
//! nextest every test is still its own process.
//!
//! Own binaries, with the reason:
//! - `tests/linking_gate_ui.rs` is the compile-fail test of the linking gate,
//!   and the compile-fail runner starts a nested compiler run.
//!   `.config/nextest.toml` limits those runs by binary (group `nested-cargo`),
//!   and `tools/dev/nextest-groups-check.py` puts a whole binary in a group when
//!   any module of it holds a marker (the word is not written here on purpose),
//!   so that one test must not drag every other test into a group of one
//!   thread.
//!
//! A new file in this directory is a module only once it is declared below; the
//! test `every_rust_file_next_to_main_is_a_declared_module` fails otherwise, so
//! a test file cannot sit here unrun. Shared helpers are the modules `common`
//! and `intro_common`, declared once and used by the test modules through
//! `use crate::<helper>`; the linking tests are the module tree `linking/`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
mod connection_gate;
mod constant_work;
mod data_dir;
mod debug_hygiene;
mod directory;
mod directory_publish_share;
mod half_open;
mod health;
mod intro_common;
mod intro_linking;
mod intro_node;
mod intro_process;
mod intro_storage;
mod intro_tickets;
mod intro_wire;
mod limits;
mod linking;
mod linking_a4;
mod log_hygiene;
mod mailbox_confirm;
mod mailbox_corrupt_quota;
mod mailbox_v0_retired;
mod mailbox_v1;
mod mailbox_v1_process;
mod mailbox_v1_put;
mod memory_budget;
mod memory_rss;
mod node_build_refusal;
mod node_surface;
mod process_guards;
mod registration;
mod registry_lookup_work;
mod request_log;
mod startup;
mod store_failure;
mod stream_cap;
mod surface_guards;
mod transport_limits;
mod write_cost;

mod registry {
    use std::{fs, path::Path};

    /// Modules that `directory` holds (`<name>.rs` and `<name>/mod.rs`, without
    /// its root file `<root>.rs`, `main` or `mod`) and `root_source` does not
    /// declare with `mod <name>;`.
    pub fn undeclared_modules(directory: &Path, root: &str, root_source: &str) -> Vec<String> {
        let declared = |name: &str| {
            root_source
                .lines()
                .map(str::trim)
                .any(|line| line == format!("mod {name};") || line == format!("pub mod {name};"))
        };
        let mut missing = Vec::new();
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = if path.is_dir() && path.join("mod.rs").is_file() {
                path.file_name()
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                path.file_stem()
            } else {
                None
            };
            let name = name.unwrap_or_default().to_string_lossy().into_owned();
            if !name.is_empty() && name != root && !declared(&name) {
                missing.push(name);
            }
        }
        missing.sort();
        missing
    }
}

#[test]
fn every_rust_file_next_to_main_is_a_declared_module() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let missing = registry::undeclared_modules(&directory, "main", include_str!("main.rs"));
    assert!(
        missing.is_empty(),
        "declare these in tests/integration/main.rs or they never run: {missing:?}"
    );
    // The linking tests are a module tree of their own: a file there that
    // `linking/mod.rs` does not declare compiles to nothing.
    let linking = directory.join("linking");
    let missing = registry::undeclared_modules(&linking, "mod", include_str!("linking/mod.rs"));
    assert!(
        missing.is_empty(),
        "declare these in tests/integration/linking/mod.rs or they never run: {missing:?}"
    );
}

#[test]
fn an_undeclared_module_file_or_directory_is_reported() {
    let planted = tempfile::tempdir().unwrap();
    std::fs::write(planted.path().join("declared.rs"), "").unwrap();
    std::fs::write(planted.path().join("commented_out.rs"), "").unwrap();
    std::fs::write(planted.path().join("main.rs"), "").unwrap();
    std::fs::write(planted.path().join("mod.rs"), "").unwrap();
    std::fs::write(planted.path().join("data.txt"), "").unwrap();
    std::fs::create_dir(planted.path().join("helper")).unwrap();
    std::fs::write(planted.path().join("helper/mod.rs"), "").unwrap();
    let source = "mod declared;\n// mod commented_out;\n";
    assert_eq!(
        registry::undeclared_modules(planted.path(), "main", source),
        ["commented_out", "helper", "mod"]
    );
    // With `mod.rs` as the root file (a module tree), it is skipped and `main.rs`
    // is an ordinary sibling.
    assert_eq!(
        registry::undeclared_modules(planted.path(), "mod", source),
        ["commented_out", "helper", "main"]
    );
}
