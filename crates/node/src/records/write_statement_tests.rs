// SPDX-License-Identifier: AGPL-3.0-only
//! PS-390 review, PS-381, PS-398: no record store replaces a row by deleting it
//! first.
//!
//! The `AFTER DELETE` trigger on `identity_docs` frees the admitted place of its
//! account (`identity_doc::admitted`). `INSERT OR REPLACE` and `REPLACE INTO`
//! remove the old row as part of the statement, and SQLite runs delete triggers
//! for that only when `recursive_triggers` is on, which it is not. A write of
//! the records of this module that used them would skip the trigger and leave
//! the counter and the table disagreeing. The stores write with
//! `INSERT ... ON CONFLICT DO UPDATE` (`versioned::write`), which is an update
//! of the row and not a delete.
//!
//! The scan reads every non-test source file under `records/`, found from the
//! directory, so a new store is covered without a list to update. It is split
//! by responsibility (PS-428), one file each under `write_statement_tests/`:
//!
//! - `rust_lexer_tests` and `stringify_tests` read Rust source into tokens.
//!   Comments are dropped (nested block comments too); every string literal
//!   (plain, raw, byte, C) becomes one text with its escapes and line
//!   continuations resolved, so a `/*` or `//` inside a string opens no
//!   comment. The bare tokens inside `stringify!( ... )` become one text too,
//!   written the way the macro writes them, because they are a string at run
//!   time. A text cannot be told from a comment by a text search, which is why
//!   this is a lexer.
//! - `sql_tokenizer_tests` reads SQL text the way SQLite does, and
//!   `sql_reading_tests` reads one text from every start that a run of
//!   adjacent literals can make.
//! - `statement_scan_tests` is the rule: the literals of one Rust statement
//!   (`concat!`, `format!`, `.join(...)`, a plain split over several literals)
//!   are read as SQL, joined with nothing and with a space, and searched for
//!   the replacing statements. It finds what trying every run of adjacent
//!   literals finds (`exhaustive_oracle_tests`), in time linear in the size of
//!   the statement (`sql_reading_tests` says where it is not).
//! - `include_walk_tests` follows `include_str!`, `include_bytes!` and
//!   `include!`: the path is resolved from the file that holds the call, a path
//!   that is not one literal, that does not exist, or that leaves the crate is
//!   an error, and the file is scanned (as SQL text, or as Rust for
//!   `include!`). Each file is read once however many files include it.
//! - `module_declarations_tests` and `module_resolver_tests` check that the
//!   files exempt by name (`*_tests.rs`, `fixtures.rs`, `test_support.rs`) are
//!   each declared under `#[cfg(test)]`: by every `mod` declaration that
//!   resolves to them, found from all the module files under `records/`, with
//!   `#[path = "..."]` followed.
//! - `planted_tests` and `exhaustive_oracle_tests` hold the regression net:
//!   source that must be found, source that must not, and `KNOWN_LIMITS`.
//!
//! What it does not do (it needs a compiler to evaluate it), each with a
//! fixture in `KNOWN_LIMITS` that fails when the limit is lifted:
//!
//! - a statement split over two Rust statements, such as two `const` strings
//!   that a function joins;
//! - bare tokens a user-defined macro turns into a string;
//! - an include macro under another name (`use std::include_str as inc;`).
//!
//! The unit-of-work rule in the module docs of `versioned` keeps every write
//! behind one helper; this scan is the net under it.

use std::fs;
use std::path::{Path, PathBuf};

// Each file is declared under `#[cfg(test)]` on its own line, although this file
// is test-only already: the check at the bottom of this file asks for it of every
// file exempt by name.
#[cfg(test)]
mod exhaustive_oracle_tests;
#[cfg(test)]
mod include_walk_tests;
#[cfg(test)]
mod module_declarations_tests;
#[cfg(test)]
mod module_resolver_tests;
#[cfg(test)]
mod planted_tests;
#[cfg(test)]
mod rust_lexer_tests;
#[cfg(test)]
mod scan_error_tests;
#[cfg(test)]
mod sql_reading_tests;
#[cfg(test)]
mod sql_tokenizer_tests;
#[cfg(test)]
mod statement_scan_tests;
#[cfg(test)]
mod stringify_tests;
#[cfg(test)]
mod test_support;

use include_walk_tests::replacing_statements_of_file;
use module_resolver_tests::declarations_of_file;

/// Whether a file is test code: the scan is about what the node runs.
fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with("_tests.rs") || name == "fixtures.rs" || name == "test_support.rs"
}

fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The file that declares the modules of `records/`: `records.rs` or
/// `records/mod.rs`.
fn records_root_file() -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let sibling = source.join("records.rs");
    if sibling.exists() {
        sibling
    } else {
        source.join("records/mod.rs")
    }
}

fn record_sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/records");
    let mut sources = Vec::new();
    rust_sources(&root, &mut sources);
    sources
}

#[test]
fn every_test_file_exempt_by_name_is_declared_under_cfg_test() {
    let exempt: Vec<PathBuf> = record_sources()
        .into_iter()
        .filter(|path| is_test_file(path))
        .collect();
    // The scan must have found the test files, or it passes on nothing.
    assert!(exempt.len() > 20, "{exempt:?}");
    let mut module_files = record_sources();
    module_files.push(records_root_file());
    for path in exempt {
        assert_eq!(
            declarations_of_file(&module_files, &fs::canonicalize(&path).unwrap()),
            Ok(vec![true]),
            "{}",
            path.display()
        );
    }
}

#[test]
fn no_record_store_replaces_a_row_by_deleting_it() {
    let sources: Vec<PathBuf> = record_sources()
        .into_iter()
        .filter(|path| !is_test_file(path))
        .collect();
    // The scan must have found the stores' own files, or it passes on nothing.
    assert!(
        sources
            .iter()
            .any(|path| path.ends_with("versioned.rs") || path.ends_with("identity_doc/sqlite.rs")),
        "{sources:?}"
    );
    for path in sources {
        assert_eq!(
            replacing_statements_of_file(&path, Path::new(env!("CARGO_MANIFEST_DIR"))),
            Ok(Vec::new()),
            "{}",
            path.display()
        );
    }
}
