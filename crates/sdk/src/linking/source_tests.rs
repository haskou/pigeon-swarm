// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary values of a linking are in memory only (ADR 0025 section 2.1):
//! the invitation code takes no path, profile or store, and this scan keeps the
//! sources of the module from reaching for the disk. The scan has a control: it
//! must flag a planted use of each pattern.

/// The sources of the module, each with its file name.
const SOURCES: [(&str, &str); 11] = [
    ("connect.rs", include_str!("connect.rs")),
    ("error.rs", include_str!("error.rs")),
    ("existing.rs", include_str!("existing.rs")),
    ("grants.rs", include_str!("grants.rs")),
    ("invitation.rs", include_str!("invitation.rs")),
    ("offer.rs", include_str!("offer.rs")),
    ("payload.rs", include_str!("payload.rs")),
    ("pending.rs", include_str!("pending.rs")),
    ("provisioning.rs", include_str!("provisioning.rs")),
    ("publish.rs", include_str!("publish.rs")),
    ("sent_accounts.rs", include_str!("sent_accounts.rs")),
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

#[test]
fn the_linking_module_reaches_for_no_file_and_no_store() {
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

/// The code lines of the declaration of `Invitation`: no derive above it.
#[test]
fn the_invitation_derives_nothing_so_its_keys_cannot_be_copied_or_printed() {
    let source = include_str!("invitation.rs");
    let lines: Vec<&str> = source.lines().collect();
    let declaration = lines
        .iter()
        .position(|line| line.starts_with("pub struct Invitation<"))
        .unwrap();
    let above = lines[..declaration]
        .iter()
        .rev()
        .take_while(|line| line.starts_with("///") || line.starts_with("#["));
    assert!(above.clone().all(|line| !line.contains("derive")));
    for forbidden in [
        "Clone for Invitation",
        "Debug for Invitation",
        "Serialize for Invitation",
    ] {
        assert!(!source.contains(forbidden), "{forbidden}");
    }
}
