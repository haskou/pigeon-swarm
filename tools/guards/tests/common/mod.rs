// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the fixture-driven test files: the fixture list of a
//! test is derived from the directory and compared with its expectations in
//! both directions, so a fixture can neither be forgotten nor be listed
//! without existing (handbook, "Fixture lists in tests are derived from the
//! directory").

use std::collections::BTreeSet;
use std::path::Path;

/// The names of the entries of `directory`.
///
/// # Panics
///
/// Panics when the directory cannot be read, when it is empty (an empty
/// listing would make every comparison pass vacuously), or when it holds
/// anything but sub-directories (a stray file is a mistake worth a loud
/// failure, not a silent skip).
pub fn directory_names(directory: &Path) -> BTreeSet<String> {
    let names: BTreeSet<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|e| panic!("read {}: {e}", directory.display()))
        .map(|entry| {
            let entry = entry.unwrap_or_else(|e| panic!("entry of {}: {e}", directory.display()));
            let file_type = entry
                .file_type()
                .unwrap_or_else(|e| panic!("type of {}: {e}", entry.path().display()));
            assert!(
                file_type.is_dir(),
                "{} is not a directory: {} holds fixture directories only",
                entry.path().display(),
                directory.display()
            );
            entry.file_name().to_string_lossy().into_owned()
        })
        .collect();
    assert!(
        !names.is_empty(),
        "{} lists no fixtures: the comparison would pass vacuously",
        directory.display()
    );
    names
}

/// Checks `on_disk` against `listed` in both directions.
///
/// # Errors
///
/// Returns a message naming every fixture that is on disk but missing from
/// `listed` and every entry of `listed` that is missing on disk; `what`
/// names the list in the message.
pub fn compare_in_both_directions(
    what: &str,
    on_disk: &BTreeSet<String>,
    listed: &BTreeSet<String>,
) -> Result<(), String> {
    let unlisted: Vec<&str> = on_disk.difference(listed).map(String::as_str).collect();
    let absent: Vec<&str> = listed.difference(on_disk).map(String::as_str).collect();
    let mut problems = Vec::new();
    if !unlisted.is_empty() {
        problems.push(format!(
            "fixture directories missing from {what}: {}",
            unlisted.join(", ")
        ));
    }
    if !absent.is_empty() {
        problems.push(format!(
            "entries of {what} with no fixture directory: {}",
            absent.join(", ")
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Collects the names of a list of `&str` entries, failing on a duplicate.
///
/// # Panics
///
/// Panics when a name appears twice.
pub fn unique_names<'a>(what: &str, names: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for name in names {
        assert!(set.insert(name.to_owned()), "{what} lists {name} twice");
    }
    set
}
