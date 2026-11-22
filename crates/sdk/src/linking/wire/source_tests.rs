// SPDX-License-Identifier: AGPL-3.0-only
//! A word scan over the files of the linking module (ADR 0025 section 2.1: the
//! invitation code takes no path, profile or store). It checks one thing: none of
//! the words of `DISK_ACCESS` appears in a code line of a file listed in
//! `SOURCES`. Nothing else follows from a pass: `Profile` and other wrapper types
//! are not in the word list, so the scan cannot see a write that goes through one.
//!
//! It does not hold the invariant that matters, that the new device keeps the
//! account secrets in memory only until it is activated (ADR 0025 section 2.8.5,
//! spec 3.2). The crate boundary of `pigeon-new-device` holds that half: the crate
//! cannot name `pigeon-store` or `pigeon-platform` (ADR 0004 section 12). The
//! existing device writes the store through `Profile` (`existing_side/existing/step_four.rs`),
//! so this scan makes no claim about it. The scan has a control: it must flag a
//! planted use of each pattern.

/// The sources of the module, each with its file name relative to
/// `src/linking`.
const SOURCES: [(&str, &str); 43] = [
    ("../linking.rs", include_str!("../../linking.rs")),
    ("existing_side.rs", include_str!("../existing_side.rs")),
    (
        "existing_side/existing.rs",
        include_str!("../existing_side/existing.rs"),
    ),
    (
        "existing_side/existing/accept.rs",
        include_str!("../existing_side/existing/accept.rs"),
    ),
    (
        "existing_side/existing/put_retry.rs",
        include_str!("../existing_side/existing/put_retry.rs"),
    ),
    (
        "existing_side/existing/route.rs",
        include_str!("../existing_side/existing/route.rs"),
    ),
    (
        "existing_side/existing/send.rs",
        include_str!("../existing_side/existing/send.rs"),
    ),
    (
        "existing_side/existing/step_four.rs",
        include_str!("../existing_side/existing/step_four.rs"),
    ),
    (
        "existing_side/existing/step_four/error.rs",
        include_str!("../existing_side/existing/step_four/error.rs"),
    ),
    (
        "existing_side/existing/step_four/listing.rs",
        include_str!("../existing_side/existing/step_four/listing.rs"),
    ),
    (
        "existing_side/offer.rs",
        include_str!("../existing_side/offer.rs"),
    ),
    (
        "existing_side/own.rs",
        include_str!("../existing_side/own.rs"),
    ),
    (
        "existing_side/pending.rs",
        include_str!("../existing_side/pending.rs"),
    ),
    (
        "existing_side/sent_accounts.rs",
        include_str!("../existing_side/sent_accounts.rs"),
    ),
    ("new_device_side.rs", include_str!("../new_device_side.rs")),
    (
        "new_device_side/invitation.rs",
        include_str!("../new_device_side/invitation.rs"),
    ),
    (
        "new_device_side/new_device.rs",
        include_str!("../new_device_side/new_device.rs"),
    ),
    (
        "new_device_side/new_device/draft.rs",
        include_str!("../new_device_side/new_device/draft.rs"),
    ),
    (
        "new_device_side/new_device/listing.rs",
        include_str!("../new_device_side/new_device/listing.rs"),
    ),
    (
        "new_device_side/new_device/ports.rs",
        include_str!("../new_device_side/new_device/ports.rs"),
    ),
    (
        "new_device_side/new_device/ports/error_map.rs",
        include_str!("../new_device_side/new_device/ports/error_map.rs"),
    ),
    (
        "new_device_side/new_device/ports/invitation.rs",
        include_str!("../new_device_side/new_device/ports/invitation.rs"),
    ),
    (
        "new_device_side/new_device/ports/outcome.rs",
        include_str!("../new_device_side/new_device/ports/outcome.rs"),
    ),
    (
        "new_device_side/new_device/ports/provisioning.rs",
        include_str!("../new_device_side/new_device/ports/provisioning.rs"),
    ),
    (
        "new_device_side/new_device/ports/registrar.rs",
        include_str!("../new_device_side/new_device/ports/registrar.rs"),
    ),
    (
        "new_device_side/new_device/ports/reply.rs",
        include_str!("../new_device_side/new_device/ports/reply.rs"),
    ),
    (
        "new_device_side/new_device/refusal.rs",
        include_str!("../new_device_side/new_device/refusal.rs"),
    ),
    (
        "new_device_side/new_device/reply_step.rs",
        include_str!("../new_device_side/new_device/reply_step.rs"),
    ),
    (
        "new_device_side/new_device/safety_number.rs",
        include_str!("../new_device_side/new_device/safety_number.rs"),
    ),
    (
        "new_device_side/new_device/wait.rs",
        include_str!("../new_device_side/new_device/wait.rs"),
    ),
    (
        "new_device_side/publish.rs",
        include_str!("../new_device_side/publish.rs"),
    ),
    (
        "new_device_side/read_answer.rs",
        include_str!("../new_device_side/read_answer.rs"),
    ),
    (
        "new_device_side/receive.rs",
        include_str!("../new_device_side/receive.rs"),
    ),
    (
        "new_device_side/receive/seal.rs",
        include_str!("../new_device_side/receive/seal.rs"),
    ),
    ("wire.rs", include_str!("../wire.rs")),
    ("wire/connect.rs", include_str!("connect.rs")),
    ("wire/error.rs", include_str!("error.rs")),
    ("wire/grants.rs", include_str!("grants.rs")),
    ("wire/payload.rs", include_str!("payload.rs")),
    (
        "wire/payload/correspondents.rs",
        include_str!("payload/correspondents.rs"),
    ),
    ("wire/provisioning.rs", include_str!("provisioning.rs")),
    ("wire/reply.rs", include_str!("reply.rs")),
    ("wire/send_error.rs", include_str!("send_error.rs")),
];

/// Names that read or write files, open the store, or make temporary files.
const DISK_ACCESS: [&str; 9] = [
    "std::fs",
    "tokio::fs",
    "File::",
    "OpenOptions",
    "pigeon_store",
    "pigeon_platform::key_files",
    "tempfile",
    "temp_dir",
    "Database",
];

/// The patterns of `DISK_ACCESS` found in the code lines of `source` (comment
/// lines are skipped: the module documents what it does not do).
fn disk_access_in(source: &str) -> Vec<&'static str> {
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    DISK_ACCESS
        .iter()
        .copied()
        .filter(|pattern| code.contains(pattern))
        .collect()
}

/// File names that are test code and so are not scanned.
const TEST_FILES: [&str; 3] = ["tests.rs", "test_support.rs", "source_tests.rs"];

/// Every non-test `.rs` file under `dir`, as a path relative to `root` with
/// forward slashes.
fn production_files(root: &std::path::Path, dir: &std::path::Path, found: &mut Vec<String>) {
    let entries = std::fs::read_dir(dir).expect("the module folder is readable");
    for entry in entries {
        let path = entry.expect("a folder entry").path();
        if path.is_dir() {
            // Folders of test code (`new_device/tests/`) are not scanned.
            if path.file_name().is_some_and(|name| name == "tests") {
                continue;
            }
            production_files(root, &path, found);
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let is_rust = path.extension().is_some_and(|extension| extension == "rs");
        if is_rust && !TEST_FILES.contains(&name) {
            let relative = path.strip_prefix(root).expect("under the root");
            found.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// The files of `on_disk` that `listed` lacks, and the entries of `listed`
/// that are not in `on_disk`.
fn list_differences(on_disk: &[String], listed: &[&str]) -> (Vec<String>, Vec<String>) {
    let unlisted = on_disk
        .iter()
        .filter(|file| !listed.contains(&file.as_str()))
        .cloned()
        .collect();
    let missing = listed
        .iter()
        .filter(|name| !on_disk.iter().any(|file| file == *name))
        .map(|name| (*name).to_owned())
        .collect();
    (unlisted, missing)
}

/// A file added to the module and forgotten in `SOURCES` escapes the scan
/// (review SL-PS024 F1), so the list is compared with the folder, both ways.
#[test]
fn the_scanned_sources_are_exactly_the_non_test_files_of_the_module() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/linking");
    let mut on_disk = Vec::new();
    production_files(&root, &root, &mut on_disk);
    on_disk.push("../linking.rs".to_owned());
    let names: Vec<&str> = SOURCES.iter().map(|(name, _)| *name).collect();
    let (unlisted, missing) = list_differences(&on_disk, &names);
    assert_eq!(unlisted, Vec::<String>::new(), "files not scanned");
    assert_eq!(missing, Vec::<String>::new(), "entries without a file");
}

#[test]
fn the_list_comparison_flags_a_file_missing_from_either_side() {
    let on_disk = vec!["a.rs".to_owned(), "b.rs".to_owned()];
    let (unlisted, missing) = list_differences(&on_disk, &["a.rs", "c.rs"]);
    assert_eq!(unlisted, vec!["b.rs".to_owned()]);
    assert_eq!(missing, vec!["c.rs".to_owned()]);
}

/// Only the words of `DISK_ACCESS` in the files of `SOURCES`: see the module
/// documentation for what a pass does not show.
#[test]
fn the_listed_files_hold_none_of_the_listed_disk_words() {
    for (name, source) in SOURCES {
        assert_eq!(disk_access_in(source), Vec::<&str>::new(), "{name}");
    }
}

#[test]
fn the_scan_flags_every_pattern_it_names() {
    for pattern in DISK_ACCESS {
        let planted = format!("fn leak() {{ let _ = {pattern}; }}");
        assert_eq!(disk_access_in(&planted), vec![pattern], "{pattern}");
    }
}
