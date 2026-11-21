// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary values of a linking are in memory only (ADR 0025 section 2.1):
//! the invitation code takes no path, profile or store, and this scan keeps the
//! sources of the module from reaching for the disk. The scan has a control: it
//! must flag a planted use of each pattern.

/// The sources of the module, each with its file name.
const SOURCES: [(&str, &str); 41] = [
    ("../linking.rs", include_str!("../linking.rs")),
    ("connect.rs", include_str!("connect.rs")),
    ("error.rs", include_str!("error.rs")),
    ("existing/accept.rs", include_str!("existing/accept.rs")),
    ("existing.rs", include_str!("existing.rs")),
    (
        "existing/put_retry.rs",
        include_str!("existing/put_retry.rs"),
    ),
    ("existing/route.rs", include_str!("existing/route.rs")),
    (
        "existing/step_four.rs",
        include_str!("existing/step_four.rs"),
    ),
    (
        "existing/step_four/error.rs",
        include_str!("existing/step_four/error.rs"),
    ),
    (
        "existing/step_four/listing.rs",
        include_str!("existing/step_four/listing.rs"),
    ),
    ("grants.rs", include_str!("grants.rs")),
    ("invitation.rs", include_str!("invitation.rs")),
    ("new_device.rs", include_str!("new_device.rs")),
    ("new_device/draft.rs", include_str!("new_device/draft.rs")),
    (
        "new_device/listing.rs",
        include_str!("new_device/listing.rs"),
    ),
    ("new_device/ports.rs", include_str!("new_device/ports.rs")),
    (
        "new_device/ports/error_map.rs",
        include_str!("new_device/ports/error_map.rs"),
    ),
    (
        "new_device/ports/invitation.rs",
        include_str!("new_device/ports/invitation.rs"),
    ),
    (
        "new_device/ports/provisioning.rs",
        include_str!("new_device/ports/provisioning.rs"),
    ),
    (
        "new_device/ports/registrar.rs",
        include_str!("new_device/ports/registrar.rs"),
    ),
    (
        "new_device/ports/reply.rs",
        include_str!("new_device/ports/reply.rs"),
    ),
    (
        "new_device/refusal.rs",
        include_str!("new_device/refusal.rs"),
    ),
    (
        "new_device/reply_context.rs",
        include_str!("new_device/reply_context.rs"),
    ),
    (
        "new_device/reply_step.rs",
        include_str!("new_device/reply_step.rs"),
    ),
    (
        "new_device/reply_step/register_retry.rs",
        include_str!("new_device/reply_step/register_retry.rs"),
    ),
    (
        "new_device/rotation.rs",
        include_str!("new_device/rotation.rs"),
    ),
    (
        "new_device/safety_number.rs",
        include_str!("new_device/safety_number.rs"),
    ),
    ("new_device/wait.rs", include_str!("new_device/wait.rs")),
    ("new_device/wipe.rs", include_str!("new_device/wipe.rs")),
    ("offer.rs", include_str!("offer.rs")),
    ("own.rs", include_str!("own.rs")),
    ("payload.rs", include_str!("payload.rs")),
    (
        "payload/correspondents.rs",
        include_str!("payload/correspondents.rs"),
    ),
    ("pending.rs", include_str!("pending.rs")),
    ("provisioning.rs", include_str!("provisioning.rs")),
    ("publish.rs", include_str!("publish.rs")),
    ("read_answer.rs", include_str!("read_answer.rs")),
    ("receive.rs", include_str!("receive.rs")),
    ("receive/seal.rs", include_str!("receive/seal.rs")),
    ("reply.rs", include_str!("reply.rs")),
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

/// The holders of the new device's seed, grants, session and keys derive
/// nothing and implement no `Clone`, `Debug`, `Display` or `Serialize`, so none
/// can be copied, printed or stored (ADR 0025 section 2.8.5; card PS-696).
#[test]
fn the_new_device_secret_holders_derive_and_implement_nothing_that_copies_or_prints() {
    let holders = [
        (
            "new_device.rs",
            include_str!("new_device.rs"),
            "pub struct NewDeviceLinking<",
        ),
        (
            "new_device.rs",
            include_str!("new_device.rs"),
            "struct Held",
        ),
        (
            "new_device.rs",
            include_str!("new_device.rs"),
            "enum Stage<",
        ),
        (
            "new_device/wait.rs",
            include_str!("new_device/wait.rs"),
            "pub struct Linked",
        ),
        (
            "new_device/wait.rs",
            include_str!("new_device/wait.rs"),
            "pub(super) struct Waiting",
        ),
        (
            "new_device/wait.rs",
            include_str!("new_device/wait.rs"),
            "pub enum WaitEnd",
        ),
    ];
    for (file, source, declaration) in holders {
        let lines: Vec<&str> = source.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.starts_with(declaration))
            .unwrap_or_else(|| panic!("{file}: {declaration}"));
        let above = lines[..at]
            .iter()
            .rev()
            .take_while(|line| line.starts_with("///") || line.starts_with("#["));
        assert!(
            above.clone().all(|line| !line.contains("derive")),
            "{file}: {declaration}"
        );
        let name = declaration
            .rsplit(' ')
            .next()
            .unwrap_or_default()
            .trim_end_matches('<');
        for forbidden in ["Clone", "Debug", "Display", "Serialize"] {
            let implementation = format!("{forbidden} for {name}");
            assert!(
                !source.contains(&implementation),
                "{file}: {implementation}"
            );
        }
    }
}

/// The one way the provisioning writer may reach the seed: borrowed from the
/// `Account` of its `OwnDevice` (`Account::seed`, PS-690).
const SEED_MARKER: &str = "own.account.seed()";

/// `source` with its comments removed and the inside of its string and
/// character literals blanked, newlines kept. A `//` or `/*` inside a string
/// does not start a comment, and a word inside a comment or a string is not
/// code, so neither can hide or fake a use of the seed.
fn code_of(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut code = String::with_capacity(source.len());
    let mut at = 0;
    while at < chars.len() {
        let next = chars.get(at + 1).copied();
        match (chars[at], next) {
            ('/', Some('/')) => {
                while at < chars.len() && chars[at] != '\n' {
                    at += 1;
                }
            }
            ('/', Some('*')) => at = skip_block_comment(&chars, at, &mut code),
            ('"', _) => at = blank_string(&chars, at, &mut code),
            ('r', Some('"' | '#')) if starts_raw_string(&chars, at) => {
                at = blank_raw_string(&chars, at, &mut code);
            }
            ('\'', _) => at = blank_char_literal(&chars, at, &mut code),
            (other, _) => {
                code.push(other);
                at += 1;
            }
        }
    }
    code
}

/// Skips the (nested) block comment that starts at `at`; returns the index
/// after it and leaves a space and its newlines in `code`.
fn skip_block_comment(chars: &[char], mut at: usize, code: &mut String) -> usize {
    let mut depth = 0_usize;
    while at < chars.len() {
        match (chars[at], chars.get(at + 1).copied()) {
            ('/', Some('*')) => {
                depth += 1;
                at += 2;
            }
            ('*', Some('/')) => {
                depth -= 1;
                at += 2;
                if depth == 0 {
                    break;
                }
            }
            (character, _) => {
                if character == '\n' {
                    code.push('\n');
                }
                at += 1;
            }
        }
    }
    code.push(' ');
    at
}

/// Blanks the string literal whose opening quote is at `at`.
fn blank_string(chars: &[char], mut at: usize, code: &mut String) -> usize {
    code.push('"');
    at += 1;
    while at < chars.len() && chars[at] != '"' {
        let width = if chars[at] == '\\' { 2 } else { 1 };
        for character in chars.iter().skip(at).take(width) {
            code.push(if *character == '\n' { '\n' } else { ' ' });
        }
        at += width;
    }
    code.push('"');
    at + 1
}

/// Whether the `r` at `at` opens a raw string (`r"`, `r#"`, `br"`, and the C
/// string `cr"` of Rust 2024), not the end of an identifier such as `bar"`.
fn starts_raw_string(chars: &[char], at: usize) -> bool {
    let is_identifier = |character: char| character.is_alphanumeric() || character == '_';
    let before = at.checked_sub(1).map(|index| chars[index]);
    let before_is_identifier = match before {
        Some('b' | 'c') => at
            .checked_sub(2)
            .is_some_and(|index| is_identifier(chars[index])),
        Some(character) => is_identifier(character),
        None => false,
    };
    let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
    !before_is_identifier && chars.get(at + 1 + hashes) == Some(&'"')
}

/// Blanks the raw string that starts at `at`.
fn blank_raw_string(chars: &[char], at: usize, code: &mut String) -> usize {
    let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
    code.push_str("r\"");
    let mut index = at + 2 + hashes;
    while index < chars.len() {
        let closes = chars[index] == '"'
            && chars[index + 1..].iter().take_while(|c| **c == '#').count() >= hashes;
        if closes {
            code.push('"');
            return index + 1 + hashes;
        }
        code.push(if chars[index] == '\n' { '\n' } else { ' ' });
        index += 1;
    }
    index
}

/// Blanks a character literal (`'"'`, `'\n'`); a lifetime (`'a`) stays.
fn blank_char_literal(chars: &[char], at: usize, code: &mut String) -> usize {
    let closing = if chars.get(at + 1) == Some(&'\\') {
        chars[at + 2..]
            .iter()
            .position(|c| *c == '\'')
            .map(|offset| at + 2 + offset)
    } else {
        (chars.get(at + 2) == Some(&'\'')).then_some(at + 2)
    };
    if let Some(end) = closing {
        code.push_str("' '");
        return end + 1;
    }
    code.push('\'');
    at + 1
}

/// Why `source` takes the seed some way other than the one marker. An
/// allowlist: the only mention of a seed in code is [`SEED_MARKER`], once; any
/// other word `seed` in code (a type, a path, a `use` glob or rename, a
/// parameter, a method) fails, whatever the shape.
fn seed_escapes_in(source: &str) -> Vec<&'static str> {
    let code = code_of(source);
    let mut found = Vec::new();
    if code.matches(SEED_MARKER).count() != 1 {
        found.push("the seed is not read exactly once through own.account.seed()");
    }
    if code
        .replace(SEED_MARKER, "")
        .to_ascii_lowercase()
        .contains("seed")
    {
        found.push("code names a seed other than through own.account.seed()");
    }
    found
}

/// The writer as it should be, for the planted cases to change.
const CLEAN_WRITER: &str = "fn seal(own: &OwnDevice) { let _ = own.account.seed(); }";

#[test]
fn the_provisioning_writer_takes_the_seed_only_from_the_borrowed_account() {
    assert_eq!(
        seed_escapes_in(include_str!("provisioning.rs")),
        Vec::<&str>::new()
    );
}

#[test]
fn the_seed_scan_passes_the_clean_writer_and_ignores_words_in_comments_and_strings() {
    assert_eq!(seed_escapes_in(CLEAN_WRITER), Vec::<&str>::new());
    for harmless in [
        "// Seed::from_provisioning and the seed: &Seed\nfn a() {}",
        "/** the Seed /* nested Seed */ still a comment */ fn a() {}",
        "fn a() { let _ = \"Seed::parse_typed\"; let _ = r#\"the seed\"#; }",
        "fn a() { let _ = cr#\"seed\"#; let _ = br#\"seed\"#; }",
        "fn a() { let _ = '\"'; let _ = b\"seed\"; }",
    ] {
        let source = format!("{CLEAN_WRITER}\n{harmless}");
        assert_eq!(seed_escapes_in(&source), Vec::<&str>::new(), "{harmless}");
    }
}

/// Every way the review found, or the guide lists, to name or build a seed
/// without borrowing it from the account.
#[test]
fn the_seed_scan_flags_every_known_escape() {
    for escape in [
        "fn a() { let _ = Seed::from_provisioning(b\"x\"); }",
        "fn a() { let _ = <Seed>::parse_typed(\"x\"); }",
        "use pigeon_crypto::seed::Seed as S;\nfn a() { let _ = S::from_provisioning(b\"x\"); }",
        "use pigeon_crypto::seed::*;",
        "use pigeon_crypto::{seed};",
        "fn seal_provisioning(secret: &Seed) {}",
        "fn a(secret: &pigeon_crypto::seed::Seed) {}",
        "type Alias = pigeon_crypto::seed::Seed;",
        "fn a(own: &OwnDevice) { let _ = own.account.seed().clone(); let _ = own.seed; }",
        "fn a(account: &Account) { let _ = account.seed(); }",
        // `//` and `/*` in a string do not start a comment that hides the rest.
        "fn a() { let _ = \"//\"; let _ = Seed::from_provisioning(b\"x\"); }",
        "fn a() { let _ = \"/*\"; let _ = Seed::from_provisioning(b\"x\"); }",
        "fn a() { let _ = r#\"//\"#; let _ = Seed::from_provisioning(b\"x\"); }",
        // C raw strings (Rust 2024): the `c` prefix must not hide the opening.
        "fn a() { let _ = cr\"\\\"; let _ = Seed::from_provisioning(b\"x\"); }",
        "fn a() { let _ = cr#\"a\"b\"#; let _ = Seed::from_provisioning(b\"x\"); }",
        "fn a() { let _ = '\"'; let _ = Seed::from_provisioning(b\"x\"); }",
        "/* closed */ fn a() { let _ = Seed::from_provisioning(b\"x\"); }",
    ] {
        let source = format!("{CLEAN_WRITER}\n{escape}");
        assert!(!seed_escapes_in(&source).is_empty(), "{escape}");
    }
}

/// A marker that is only in a comment or a string is not a read of the seed.
#[test]
fn the_seed_scan_does_not_take_a_marker_in_a_comment_or_a_string_for_the_read() {
    for fake in [
        "// own.account.seed()\nfn seal() {}",
        "/* own.account.seed() */ fn seal() {}",
        "fn seal() { let _ = \"own.account.seed()\"; }",
        "fn seal() {}",
        "",
    ] {
        assert!(!seed_escapes_in(fake).is_empty(), "{fake}");
    }
    let twice = format!("{CLEAN_WRITER}\n{CLEAN_WRITER}");
    assert!(!seed_escapes_in(&twice).is_empty(), "two reads");
}
