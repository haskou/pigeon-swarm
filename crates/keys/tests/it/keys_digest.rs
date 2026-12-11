// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter's library is reviewed code (ADR 0004 section 3): every file
//! rustc reads to build it is pinned by the SHA-256 in `tests/keys.digest`.
//!
//! The file set comes from rustc, not from a folder walk alone: each row of
//! [`ROWS`] runs `cargo` on the library and its unit tests with JSON messages,
//! and the dep-info (`.d`) file of every library artifact lists the sources
//! rustc read, files reached through `include!`, `include_str!` and `#[path]`
//! included. Red: a listed file outside this crate's folder (the workspace
//! manifest, which clippy-driver lists for its lint table, aside), a file below
//! `src/` that no `.d` lists, a missing `.d`, a symbolic link below `src/`, and
//! a digest that differs. After a reviewed change, print the new digest with:
//!
//! ```text
//! KEYS_DIGEST_PRINT=1 ./dev cargo nextest run -p pigeon-keys \
//!     -E 'binary(it) & test(/^keys_digest::/)' --no-capture
//! ```
//!
//! Under cargo-mutants (`INSIDE_MUTANTS` set) the two tests of the real crate
//! return at once. The digest test would kill every mutant, since each one
//! changes a pinned byte, and so hide a missing behaviour test. The file-set
//! test reads which files rustc compiles, never their bytes, so it kills no
//! mutant and would only add its five nested cargo rows to each one.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// The library under test, loaded so that every path of `clippy.toml` resolves
// in this unit as in the other test units of the crate.
use pigeon_keys as _;
use signal_crypto::CryptographicHash;

/// The `cargo` rows whose library artifacts give the file set: both feature
/// sets in both profiles through `clippy-driver` (the driver of the product
/// builds), and the plain-rustc build of the tests.
const ROWS: &[&[&str]] = &[
    &["clippy", "--lib", "--tests"],
    &["clippy", "--lib", "--tests", "--all-features"],
    &["clippy", "--lib", "--tests", "--release"],
    &["clippy", "--lib", "--tests", "--all-features", "--release"],
    &["check", "--lib", "--tests", "--all-features"],
];

/// One reason the file set or the digest is refused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Finding {
    /// rustc read this file, and it lies outside the crate's folder.
    OutsideCrate(PathBuf),
    /// This file below `src/` is in no `.d`: code that no row compiles.
    NotCompiled(String),
    /// cargo named this `.d`, and it cannot be read.
    MissingDepInfo(PathBuf),
    /// A symbolic link below `src/`: rustc would read its target.
    Symlink(PathBuf),
    /// A row built no library artifact of the package.
    NoArtifact(String),
}

/// What [`judge`] found for one crate.
struct Judgement {
    findings: Vec<Finding>,
    /// Every pinned file, relative to the crate folder, sorted.
    files: Vec<String>,
}

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn inside_mutants() -> bool {
    std::env::var_os("INSIDE_MUTANTS").is_some()
}

/// The workspace root of `manifest`, where cargo runs rustc, so where the
/// relative paths of a `.d` start.
fn workspace_root(manifest: &Path) -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .arg("--manifest-path")
        .arg(manifest)
        .output()
        .expect("cargo locate-project can be started");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).expect("a UTF-8 path");
    PathBuf::from(text.trim())
        .parent()
        .expect("a manifest in a folder")
        .to_path_buf()
}

/// Runs one `cargo` row on `package` of `manifest` and returns the `.d` path
/// of each library artifact it reports, fresh or rebuilt.
fn library_dep_infos(manifest: &Path, package: &str, row: &[&str]) -> Vec<PathBuf> {
    let output = Command::new(env!("CARGO"))
        .args(row)
        .args([
            "--locked",
            "--offline",
            "--message-format",
            "json",
            "-p",
            package,
        ])
        .arg("--manifest-path")
        .arg(manifest)
        // One of the nested clippy runs that ADR 0004 section 13.3 lists
        // ("The clippy ban list", item 4).
        .env_remove("CLIPPY_CONF_DIR")
        .output()
        .expect("cargo can be started");
    assert!(
        output.status.success(),
        "cargo {row:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 messages");
    dep_infos_of_messages(&stdout, package)
}

/// The `.d` path of each library artifact of `package` in cargo's JSON
/// messages: rustc writes `<name>-<hash>.d` beside `lib<name>-<hash>.rmeta`.
fn dep_infos_of_messages(messages: &str, package: &str) -> Vec<PathBuf> {
    messages
        .lines()
        .filter_map(|line| library_artifact(line, package))
        .map(|artifact| {
            let stem = artifact
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("a file stem");
            let name = stem.strip_prefix("lib").unwrap_or(stem);
            artifact.with_file_name(format!("{name}.d"))
        })
        .collect()
}

/// The first file of `line` when it is the `compiler-artifact` message of the
/// library of `package`. Cargo writes each message as one compact JSON object
/// in a fixed field order; a field this reads that holds an escape is refused,
/// so a message it cannot read is never taken for another one.
fn library_artifact(line: &str, package: &str) -> Option<PathBuf> {
    if !line.starts_with(r#"{"reason":"compiler-artifact","#) {
        return None;
    }
    let ours = string_after(line, r#""package_id":""#).contains(&format!("#{package}@"));
    let is_library = line.contains(r#","target":{"kind":["lib"],"#);
    (ours && is_library).then(|| PathBuf::from(string_after(line, r#""filenames":[""#)))
}

/// The JSON string that starts right after `marker` in `line`.
fn string_after<'a>(line: &'a str, marker: &str) -> &'a str {
    let start = line
        .find(marker)
        .unwrap_or_else(|| panic!("no `{marker}` in {line}"))
        + marker.len();
    let length = line[start..]
        .find('"')
        .unwrap_or_else(|| panic!("an unterminated string in {line}"));
    let value = &line[start..start + length];
    assert!(
        !value.contains('\\'),
        "an escape after `{marker}` in {line}"
    );
    value
}

/// The files a `.d` lists, as absolute paths: the prerequisites of its rules,
/// relative ones joined to `root`. Comment lines (`# env-dep:`) carry no file.
fn read_dep_info(path: &Path, root: &Path) -> Result<BTreeSet<PathBuf>, Finding> {
    let text = fs::read_to_string(path).map_err(|_| Finding::MissingDepInfo(path.to_path_buf()))?;
    let mut files = BTreeSet::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let Some((_, prerequisites)) = line.split_once(": ") else {
            continue;
        };
        for token in split_unescaped(prerequisites) {
            files.insert(root.join(token));
        }
    }
    Ok(files)
}

/// The space-separated words of a make rule; rustc writes a space inside a
/// path as `\ `.
fn split_unescaped(text: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut escaped = false;
    for character in text.chars() {
        match (escaped, character) {
            (false, '\\') => escaped = true,
            (false, ' ') => words.push(String::new()),
            (_, other) => {
                escaped = false;
                words.last_mut().expect("one word at least").push(other);
            }
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Every file below `directory` as sorted paths relative to `base` with `/`;
/// a symbolic link anywhere, `directory` included, is a finding.
fn files_below(base: &Path, directory: &Path, findings: &mut Vec<Finding>) -> Vec<String> {
    let mut found = Vec::new();
    walk(base, directory, &mut found, findings);
    found.sort();
    found
}

fn walk(base: &Path, path: &Path, found: &mut Vec<String>, findings: &mut Vec<Finding>) {
    let kind = fs::symlink_metadata(path)
        .expect("a readable entry")
        .file_type();
    if kind.is_symlink() {
        findings.push(Finding::Symlink(path.to_path_buf()));
    } else if kind.is_dir() {
        for entry in fs::read_dir(path).expect("a readable folder") {
            walk(base, &entry.expect("an entry").path(), found, findings);
        }
    } else {
        let relative = path.strip_prefix(base).expect("below the base");
        found.push(relative.to_str().expect("a UTF-8 path").replace('\\', "/"));
    }
}

/// Judges the crate at `crate_dir` against the `.d` files of its library
/// artifacts, whose relative paths start at `root`.
fn judge(crate_dir: &Path, dep_infos: &[PathBuf], root: &Path) -> Judgement {
    let crate_dir = crate_dir.canonicalize().expect("the crate folder");
    // The one file outside the crate a row reads: clippy-driver lists the
    // workspace manifest, whose `[workspace.lints]` it applies.
    let workspace_manifest = root
        .join("Cargo.toml")
        .canonicalize()
        .expect("the workspace manifest");
    let mut findings = Vec::new();
    let sources = files_below(&crate_dir, &crate_dir.join("src"), &mut findings);
    let mut files: BTreeSet<String> = BTreeSet::new();
    for dep_info in dep_infos {
        match read_dep_info(dep_info, root) {
            Err(finding) => findings.push(finding),
            Ok(listed) => {
                for file in listed {
                    let canonical = file.canonicalize().unwrap_or(file);
                    if canonical == workspace_manifest {
                        continue;
                    }
                    match canonical.strip_prefix(&crate_dir) {
                        Ok(relative) => {
                            files.insert(relative.to_str().expect("a UTF-8 path").to_owned());
                        }
                        Err(_) => findings.push(Finding::OutsideCrate(canonical)),
                    }
                }
            }
        }
    }
    for source in &sources {
        if !files.contains(source) {
            findings.push(Finding::NotCompiled(source.clone()));
        }
    }
    files.extend(sources);
    findings.sort();
    findings.dedup();
    Judgement {
        findings,
        files: files.into_iter().collect(),
    }
}

/// The digest of `files` below `crate_dir`: for each file in path order its
/// relative path, a zero byte, its length as 8 big-endian bytes and its bytes,
/// so two layouts cannot give the same stream.
fn digest(crate_dir: &Path, files: &[String]) -> String {
    let mut hash = CryptographicHash::new("SHA-256").expect("SHA-256");
    for file in files {
        let bytes = fs::read(crate_dir.join(file)).expect("a pinned file is readable");
        hash.update(file.as_bytes());
        hash.update(&[0]);
        hash.update(&u64::try_from(bytes.len()).expect("a length").to_be_bytes());
        hash.update(&bytes);
    }
    let mut hex = String::new();
    for byte in hash.finalize() {
        write!(hex, "{byte:02x}").expect("writing to a string");
    }
    hex
}

/// The committed digest: the one line of `tests/keys.digest` that is not a
/// comment.
fn committed_digest() -> String {
    let text = fs::read_to_string(crate_directory().join("tests/keys.digest"))
        .expect("tests/keys.digest is readable");
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 1, "keys.digest holds exactly one digest line");
    lines[0].to_owned()
}

/// The judgement of this crate over every row.
fn judge_this_crate() -> Judgement {
    let manifest = crate_directory().join("Cargo.toml");
    let root = workspace_root(&manifest);
    let mut dep_infos = Vec::new();
    let mut empty_rows = Vec::new();
    for row in ROWS {
        let found = library_dep_infos(&manifest, "pigeon-keys", row);
        if found.is_empty() {
            empty_rows.push(Finding::NoArtifact(row.join(" ")));
        }
        dep_infos.extend(found);
    }
    let mut judgement = judge(&crate_directory(), &dep_infos, &root);
    judgement.findings.extend(empty_rows);
    judgement
}

#[test]
fn every_file_rustc_reads_for_the_library_lies_in_the_crate_and_every_source_is_compiled() {
    if inside_mutants() {
        return;
    }
    let judgement = judge_this_crate();
    assert_eq!(judgement.findings, Vec::new(), "{:?}", judgement.files);
    for expected in [
        "src/lib.rs",
        "src/curve.rs",
        "src/kem.rs",
        "src/test_support.rs",
    ] {
        assert!(
            judgement.files.iter().any(|file| file == expected),
            "{expected}"
        );
    }
}

#[test]
fn the_files_rustc_reads_for_the_library_match_the_reviewed_digest() {
    if inside_mutants() {
        return;
    }
    let judgement = judge_this_crate();
    let actual = digest(&crate_directory(), &judgement.files);
    if std::env::var_os("KEYS_DIGEST_PRINT").is_some() {
        println!("keys digest: {actual}");
    }
    assert_eq!(
        actual,
        committed_digest(),
        "the adapter's library changed: a reviewer reads the change, then \
         tests/keys.digest is updated (module documentation)"
    );
}

/// A planted crate in its own workspace below the test's temporary folder:
/// `crates/keys/src/lib.rs` holds `library`, `extra` names more files, and
/// `crates/crypto/src/x.rs` lies outside the planted crate.
struct Planted {
    root: PathBuf,
}

impl Planted {
    fn new(name: &str, library: &str, extra: &[(&str, &str)]) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("keys-digest-{name}"));
        let _ = fs::remove_dir_all(&root);
        let planted = Self { root };
        planted.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/keys\"]\nresolver = \"3\"\n",
        );
        planted.write(
            "crates/keys/Cargo.toml",
            "[package]\nname = \"planted-keys\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        planted.write("crates/keys/src/lib.rs", library);
        planted.write("crates/crypto/src/x.rs", "pub fn outside() {}\n");
        for (path, text) in extra {
            planted.write(path, text);
        }
        let lock = Command::new(env!("CARGO"))
            .args(["generate-lockfile", "--offline", "--manifest-path"])
            .arg(planted.root.join("Cargo.toml"))
            .output()
            .expect("cargo generate-lockfile can be started");
        assert!(lock.status.success(), "{lock:?}");
        planted
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the parent");
        fs::write(path, text).expect("write");
    }

    fn crate_dir(&self) -> PathBuf {
        self.root.join("crates/keys")
    }

    /// The `.d` files of the planted library, from the same cargo messages as
    /// the real rows, built into its own target folder.
    fn dep_infos(&self) -> Vec<PathBuf> {
        let manifest = self.crate_dir().join("Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .args(["check", "--lib", "--offline", "--message-format", "json"])
            .arg("--manifest-path")
            .arg(&manifest)
            .env("CARGO_TARGET_DIR", self.root.join("target"))
            .output()
            .expect("cargo check can be started");
        assert!(output.status.success(), "{output:?}");
        let found = dep_infos_of_messages(
            &String::from_utf8(output.stdout).expect("UTF-8"),
            "planted-keys",
        );
        assert_eq!(found.len(), 1, "one library artifact");
        found
    }

    fn findings(&self) -> Vec<Finding> {
        judge(&self.crate_dir(), &self.dep_infos(), &self.root).findings
    }

    fn outside(&self) -> PathBuf {
        self.root
            .join("crates/crypto/src/x.rs")
            .canonicalize()
            .expect("x.rs")
    }
}

const TWIN: &str = "mod inner;\npub use inner::value;\n";
const INNER: (&str, &str) = ("crates/keys/src/inner.rs", "pub fn value() {}\n");

#[test]
fn the_planted_green_twin_has_no_finding_and_pins_every_source() {
    let planted = Planted::new("twin", TWIN, &[INNER]);
    let judgement = judge(&planted.crate_dir(), &planted.dep_infos(), &planted.root);
    assert_eq!(judgement.findings, Vec::new());
    assert_eq!(judgement.files, ["src/inner.rs", "src/lib.rs"]);
}

#[test]
fn a_planted_extra_file_that_no_build_compiles_is_refused() {
    let planted = Planted::new(
        "extra",
        TWIN,
        &[INNER, ("crates/keys/src/extra.rs", "pub fn hidden() {}\n")],
    );
    assert_eq!(
        planted.findings(),
        [Finding::NotCompiled("src/extra.rs".to_owned())]
    );
}

#[test]
fn a_planted_include_of_a_file_outside_the_crate_is_refused() {
    let library = "include!(\"../../crypto/src/x.rs\");\n";
    let planted = Planted::new("include", library, &[]);
    assert_eq!(
        planted.findings(),
        [Finding::OutsideCrate(planted.outside())]
    );
}

#[test]
fn a_planted_path_module_outside_the_crate_is_refused() {
    let library = "#[path = \"../../crypto/src/x.rs\"]\npub mod x;\n";
    let planted = Planted::new("path", library, &[]);
    assert_eq!(
        planted.findings(),
        [Finding::OutsideCrate(planted.outside())]
    );
}

#[test]
fn a_missing_dep_info_file_is_refused() {
    let planted = Planted::new("missing", TWIN, &[INNER]);
    let dep_infos = planted.dep_infos();
    fs::remove_file(&dep_infos[0]).expect("remove the .d");
    let findings = judge(&planted.crate_dir(), &dep_infos, &planted.root).findings;
    // Without its `.d`, no source of the crate counts as compiled either.
    assert_eq!(
        findings,
        [
            Finding::NotCompiled("src/inner.rs".to_owned()),
            Finding::NotCompiled("src/lib.rs".to_owned()),
            Finding::MissingDepInfo(dep_infos[0].clone()),
        ]
    );
}

#[test]
fn a_planted_symbolic_link_below_src_is_refused() {
    let planted = Planted::new("link", TWIN, &[INNER]);
    let link = planted.crate_dir().join("src/linked.rs");
    std::os::unix::fs::symlink(planted.outside(), &link).expect("create the link");
    assert!(planted.findings().contains(&Finding::Symlink(link)));
}

#[test]
fn the_digest_frames_each_file_by_path_and_length() {
    // "a" + "bc" and "ab" + "c" in the same two files give two digests, and a
    // changed byte gives another.
    let planted = Planted::new("frame", TWIN, &[INNER]);
    let files = ["src/inner.rs".to_owned(), "src/lib.rs".to_owned()];
    let first = digest(&planted.crate_dir(), &files);
    assert_eq!(first, digest(&planted.crate_dir(), &files), "deterministic");
    assert_eq!(first.len(), 64, "a SHA-256 digest in hex");
    planted.write("crates/keys/src/inner.rs", "pub fn value() {}\n\n");
    let changed = digest(&planted.crate_dir(), &files);
    assert_ne!(changed, first, "a changed byte");
    planted.write("crates/keys/src/inner.rs", "pub fn value() {}\n");
    planted.write("crates/keys/src/lib.rs", &format!("\n{TWIN}"));
    planted.write("crates/keys/src/inner.rs", "pub fn value() {}");
    assert_ne!(
        digest(&planted.crate_dir(), &files),
        first,
        "a byte moved between files"
    );
}

#[test]
fn a_space_inside_a_dep_info_path_stays_in_the_path() {
    assert_eq!(
        split_unescaped("src/a\\ b.rs src/c.rs"),
        ["src/a b.rs", "src/c.rs"]
    );
}

/// A `compiler-artifact` message as cargo writes it, with `KIND`, `ID` and
/// `FILE` to fill in.
const ARTIFACT: &str = r#"{"reason":"compiler-artifact","package_id":"ID","manifest_path":"/w/crates/keys/Cargo.toml","target":{"kind":["KIND"],"crate_types":["KIND"],"name":"pigeon_keys","src_path":"/w/crates/keys/src/lib.rs","edition":"2024","doc":true,"doctest":false,"test":true},"profile":{"opt_level":"0","debuginfo":2,"debug_assertions":true,"overflow_checks":true,"test":false},"features":[],"filenames":["FILE"],"executable":null,"fresh":true}"#;

fn artifact(kind: &str, id: &str, file: &str) -> String {
    ARTIFACT
        .replace("KIND", kind)
        .replace("ID", id)
        .replace("FILE", file)
}

#[test]
fn only_the_library_artifact_of_the_package_gives_a_dep_info_path() {
    let ours = "path+file:///w/crates/keys#pigeon-keys@0.0.0";
    let rmeta = "/target/debug/deps/libpigeon_keys-0123abcd.rmeta";
    assert_eq!(
        dep_infos_of_messages(&artifact("lib", ours, rmeta), "pigeon-keys"),
        [PathBuf::from("/target/debug/deps/pigeon_keys-0123abcd.d")]
    );
    for (name, line) in [
        ("a test target", artifact("test", ours, rmeta)),
        (
            "another package",
            artifact(
                "lib",
                "path+file:///w/crates/crypto#pigeon-crypto@0.0.0",
                rmeta,
            ),
        ),
        (
            "a package whose name only starts the same",
            artifact("lib", "path+file:///w/x#pigeon-keys-extra@0.0.0", rmeta),
        ),
        (
            "a compiler message",
            artifact("lib", ours, rmeta).replace("compiler-artifact", "compiler-message"),
        ),
    ] {
        assert_eq!(
            dep_infos_of_messages(&line, "pigeon-keys"),
            Vec::<PathBuf>::new(),
            "{name}"
        );
    }
}

#[test]
#[should_panic(expected = "an escape after")]
fn an_escaped_artifact_path_is_refused() {
    let ours = "path+file:///w/crates/keys#pigeon-keys@0.0.0";
    dep_infos_of_messages(
        &artifact("lib", ours, r#"/target/a\"b/libpigeon_keys-0.rmeta"#),
        "pigeon-keys",
    );
}
