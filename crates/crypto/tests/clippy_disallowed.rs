// SPDX-License-Identifier: AGPL-3.0-only
//! `clippy.toml` forbids calls and types in this crate (spike S1, ADR 0002
//! section 2.4).
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself:
//!
//! - negative controls: each example in `examples/` uses the forbidden items of
//!   one lint and must make clippy fail with exactly one error per entry;
//! - coverage: the entries of the controls and the entries of `clippy.toml` are
//!   compared in both directions, so an entry without a control (or a control
//!   without an entry) fails;
//! - no positive control here: the clippy stage (`-D warnings --all-targets`)
//!   runs the same bans on the library, and the guard test
//!   `the_real_workspace_has_no_unexpected_configuration_warning` reports an
//!   unusable `clippy.toml` entry.
//!
//! # The decrypt and clock rules
//!
//! Both are `clippy.toml` entries, not a text scan: clippy resolves a name by its
//! definition, so a rename, a re-export, a macro path or a binding to a value is
//! no way past them. The entries are libsignal's `message_decrypt`,
//! `message_decrypt_prekey`, `message_decrypt_signal` and `group_decrypt` (shared list,
//! `pinned = true`) and `std::time::{Instant::now, Instant::elapsed,
//! SystemTime::elapsed}` (the crate block of `clippy.toml`); `SystemTime::now` and
//! `KyberPreKeyRecord::generate` are entries with controls of their own. The one
//! call is `session::decrypt::decrypt_wrapped` under a pinned `expect` row of
//! `tools/guards/keylint/suppression-sites.txt`. The wrap of its plaintext is held
//! by the return type `Zeroizing<Vec<u8>>` of the helper and by the digest of the
//! `expect` site, whose change `just guards` refuses
//! (`e6_a_changed_node_changes_the_digest_and_names_what_differs`,
//! `tools/guards/keylint/support/src/suppressions/tests.rs`).
//!
//! - F1, `tools/guards/fixtures/clippy-bans/workspace/bans/src/libsignal_decrypt.rs`
//!   (test `the_fixture_reports_every_entry_exactly_once` in
//!   `tools/guards/tests/clippy_bans.rs`): `message_decrypt` by its qualified path
//!   in a local macro; `message_decrypt_prekey` renamed in a multi-line group in a
//!   `pub(crate)` module; `message_decrypt_signal` bound to a value and then
//!   called; `group_decrypt` through a `pub use ... as` re-export.
//! - F2, the three clock uses of `examples/forbidden_calls.rs` (test
//!   `the_forbidden_clock_and_prekey_calls_are_refused_by_clippy`).
//! - `use ... as _` binds no callable name, so there is nothing to ban.
//! - The clean case is the real tree under `-D warnings --all-targets` (an
//!   `expect` that stops firing is itself an error).
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and, on a
//! cold target directory, compiles libsignal in check mode (a few minutes);
//! `just ci` runs `clippy` before the tests, so CI finds that cached.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

/// The paths of this test that name a libsignal crate, as
/// `<control or key-ban> <path>` rows: they live in a file that is not Rust,
/// so the libsignal scan of `tests/it/keys_boundary.rs` does not find them here.
const LIBSIGNAL_ENTRIES: &str = include_str!("fixtures/clippy_libsignal_entries.txt");

/// The row label of a key type the generated key bans must name.
const KEY_BAN_ROW: &str = "key-ban";

/// The paths of the rows labelled `label` in [`LIBSIGNAL_ENTRIES`].
fn libsignal_entries(label: &str) -> Vec<&'static str> {
    LIBSIGNAL_ENTRIES
        .lines()
        .filter(|line| !line.trim_start().starts_with('#') && !line.trim().is_empty())
        .map(|line| line.split_once(' ').expect("a label and a path"))
        .filter(|(row, _)| *row == label)
        .map(|(_, path)| path.trim())
        .collect()
}

/// Where a control lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// `examples/<name>.rs`, an `[[example]]` that requires the feature.
    Example,
    /// `tests/<name>.rs`, compiled out without the feature
    /// (`#![cfg(feature = "lint-negative-controls")]`): only for the two
    /// `from_seed` entries, a name the randomness guard refuses in every
    /// non-test file of the crate.
    Test,
}

/// One negative-control example and what clippy must say about it.
struct Control {
    /// The target's name: the file stem under `examples/` or `tests/`.
    name: &'static str,
    /// Which kind of target it is.
    target: Target,
    /// The lint the example violates, without the `clippy::` prefix.
    lint: &'static str,
    /// How clippy names the item in its message (`method` or `type`).
    noun: &'static str,
    /// The `clippy.toml` entries the example uses, one error each; those that
    /// name a libsignal crate are rows of [`LIBSIGNAL_ENTRIES`] (see
    /// [`Control::entries`]).
    entries: &'static [&'static str],
    /// The other disallowed-list lint, allowed so the example can name the
    /// types its calls need.
    allowed_lint: Option<&'static str>,
}

impl Control {
    /// Every entry of the control: the listed ones and its rows of
    /// [`LIBSIGNAL_ENTRIES`].
    fn entries(&self) -> Vec<&'static str> {
        let mut entries = self.entries.to_vec();
        entries.extend(libsignal_entries(self.name));
        entries
    }
}

/// Every control; `every_entry_of_clippy_toml_has_a_control` ties this list to
/// `clippy.toml` and to the `examples/` directory.
const CONTROLS: &[Control] = &[
    Control {
        name: "forbidden_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "std::time::SystemTime::now",
            "std::time::SystemTime::elapsed",
            "std::time::Instant::now",
            "std::time::Instant::elapsed",
        ],
        allowed_lint: None,
    },
    Control {
        name: "forbidden_argon2_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "argon2::Argon2::hash_password_into",
            "argon2::Argon2::fill_memory",
            "password_hash::PasswordHasher::hash_password",
            "password_hash::PasswordHasher::hash_password_customized",
            "password_hash::PasswordVerifier::verify_password",
        ],
        allowed_lint: Some("disallowed_types"),
    },
    Control {
        name: "forbidden_ml_dsa_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "ml_dsa::SigningKey::as_seed",
            "ml_dsa::SigningKey::to_seed",
            "ml_dsa::ExpandedSigningKey::sign_internal",
            "ml_dsa::ExpandedSigningKey::sign_deterministic",
            "ml_dsa::ExpandedSigningKey::sign_mu_deterministic",
            "ml_dsa::ExpandedSigningKey::sign_mu_randomized",
            "ml_dsa::ExpandedSigningKey::from_expanded",
            "ml_dsa::ExpandedSigningKey::to_expanded",
            "ml_dsa::VerifyingKey::verify_internal",
            "ml_dsa::VerifyingKey::verify_mu",
            "ml_dsa::VerifyingKey::compute_mu",
            "signature::Signer::sign",
            "signature::Signer::try_sign",
            "signature::MultipartSigner::multipart_sign",
            "signature::MultipartSigner::try_multipart_sign",
            "signature::DigestSigner::sign_digest",
            "signature::DigestSigner::try_sign_digest",
            "signature::RandomizedSigner::sign_with_rng",
            "signature::RandomizedSigner::try_sign_with_rng",
            "signature::RandomizedMultipartSigner::multipart_sign_with_rng",
            "signature::RandomizedMultipartSigner::try_multipart_sign_with_rng",
            "signature::RandomizedDigestSigner::sign_digest_with_rng",
            "signature::RandomizedDigestSigner::try_sign_digest_with_rng",
            "signature::RandomizedSignerMut::sign_with_rng",
            "signature::RandomizedSignerMut::try_sign_with_rng",
            "signature::AsyncSigner::sign_async",
            "signature::AsyncRandomizedSigner::sign_with_rng_async",
            "signature::AsyncRandomizedSigner::try_sign_with_rng_async",
            "signature::Verifier::verify",
            "signature::MultipartVerifier::multipart_verify",
            "signature::DigestVerifier::verify_digest",
            "signature::AsyncVerifier::verify_async",
            "signature::AsyncMultipartVerifier::multipart_verify_async",
            "crypto_common::KeyExport::to_bytes",
            "crypto_common::Generate::try_generate_from_rng",
            "crypto_common::Generate::generate_from_rng",
            "crypto_common::Generate::generate",
            "crypto_common::Generate::try_generate",
            "crypto_common::KeyInit::generate_key",
        ],
        allowed_lint: None,
    },
    Control {
        name: "forbidden_ml_dsa_seed_calls",
        target: Target::Test,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "ml_dsa::SigningKey::from_seed",
            "ml_dsa::ExpandedSigningKey::from_seed",
        ],
        allowed_lint: None,
    },
    Control {
        name: "forbidden_argon2_types",
        target: Target::Example,
        lint: "disallowed_types",
        noun: "type",
        entries: &["argon2::Argon2", "argon2::Params", "argon2::ParamsBuilder"],
        allowed_lint: None,
    },
    // The AEAD and KDF entry points with a chosen key.
    Control {
        name: "forbidden_chosen_key_types",
        target: Target::Example,
        lint: "disallowed_types",
        noun: "type",
        entries: &[
            "hkdf::Hkdf",
            "hkdf::HkdfExtract",
            "hkdf::SimpleHkdf",
            "hkdf::SimpleHkdfExtract",
            "hkdf::GenericHkdf",
            "hkdf::GenericHkdfExtract",
            "hmac::Hmac",
            "hmac::HmacReset",
            "hmac::SimpleHmac",
            "hmac::SimpleHmacReset",
        ],
        allowed_lint: None,
    },
    // AES-CBC with a chosen key.
    Control {
        name: "forbidden_chosen_key_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[],
        allowed_lint: None,
    },
    // The raw output of a factor source.
    Control {
        name: "forbidden_factor_raw_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "pigeon_platform::keystore::FactorSource::raw_output",
            "pigeon_platform::keystore::RawOutput::bytes",
        ],
        allowed_lint: None,
    },
    // The key-file minting and mutators of the platform; the promotion of the
    // staging database; the two writers of the attempt list and the reborrow of
    // the lock a recorded attempt holds; the writer of a superseded T1 name; the
    // remove-anyway writer.
    Control {
        name: "forbidden_key_file_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "pigeon_platform::profile_lock::ProfileLock::sibling_target",
            "pigeon_platform::profile_lock::ProfileLock::database_target",
            "pigeon_platform::key_files::write_atomically",
            "pigeon_platform::key_files::create_new_atomically",
            "pigeon_platform::key_files::remove",
            "pigeon_platform::key_files::create_new_private",
            "pigeon_platform::key_files::restrict_to_owner",
            "pigeon_platform::key_files::SiblingFile::suffix",
            "pigeon_platform::profile_lock::ProfileLock::staging_promotion",
            "pigeon_platform::key_files::promote_staging",
            "pigeon_platform::key_files::record_attempt",
            "pigeon_platform::key_files::retire_attempts",
            "pigeon_platform::key_files::record_superseded_name",
            "pigeon_platform::key_files::remove_attempts_anyway",
            "pigeon_platform::key_files::RecordedAttempt::lock_mut",
        ],
        allowed_lint: None,
    },
];

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a nextest
/// setup script, `NEXTEST_ENV` or the caller's shell it would point clippy at
/// another configuration file, and the controls below would judge that file
/// instead of the crate's own `clippy.toml` (ADR 0004 section 8; the build
/// file scan of `Rule::ClippyBans` is the second line).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

/// Runs `cargo clippy` for this package with `extra` arguments and the lints
/// denied, returning (success, stderr).
fn run_clippy(extra: &[&str], denied: &[&str], allowed: &[&str]) -> (bool, String) {
    let mut lint_flags = vec!["-A".to_owned(), "warnings".to_owned()];
    for lint in denied {
        lint_flags.extend(["-D".to_owned(), format!("clippy::{lint}")]);
    }
    for lint in allowed {
        lint_flags.extend(["-A".to_owned(), format!("clippy::{lint}")]);
    }
    let output = cargo_command()
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(crate_directory().join("Cargo.toml"))
        .args(extra)
        .arg("--")
        .args(lint_flags)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), stderr)
}

fn assert_control_fires(control: &Control) {
    let kind = match control.target {
        Target::Example => "--example",
        Target::Test => "--test",
    };
    let (success, stderr) = run_clippy(
        &["--features", "lint-negative-controls", kind, control.name],
        &[control.lint],
        control.allowed_lint.as_slice(),
    );
    assert!(
        !success,
        "the negative control {} compiled clean:\n{stderr}",
        control.name
    );
    let entries = control.entries();
    for entry in &entries {
        let reported = format!("disallowed {} `{entry}`", control.noun);
        assert_eq!(
            stderr.matches(&reported).count(),
            1,
            "{} must report `{entry}` exactly once:\n{stderr}",
            control.name
        );
    }
    let errors = stderr
        .matches(&format!("use of a disallowed {}", control.noun))
        .count();
    assert_eq!(
        errors,
        entries.len(),
        "one error per forbidden entry in {}:\n{stderr}",
        control.name
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_forbidden_clock_and_prekey_calls_are_refused_by_clippy() {
    assert_control_fires(&CONTROLS[0]);
}

#[test]
fn the_forbidden_argon2_calls_are_refused_by_clippy() {
    assert_control_fires(&CONTROLS[1]);
}

#[test]
fn the_forbidden_ml_dsa_calls_are_refused_by_clippy() {
    let control = CONTROLS
        .iter()
        .find(|control| control.name == "forbidden_ml_dsa_calls")
        .expect("listed");
    assert_control_fires(control);
}

#[test]
fn the_forbidden_ml_dsa_seed_constructors_are_refused_by_clippy() {
    let control = CONTROLS
        .iter()
        .find(|control| control.name == "forbidden_ml_dsa_seed_calls")
        .expect("listed");
    assert_control_fires(control);
}

#[test]
fn the_forbidden_argon2_types_are_refused_by_clippy() {
    let control = CONTROLS
        .iter()
        .find(|control| control.name == "forbidden_argon2_types")
        .expect("listed");
    assert_control_fires(control);
}

fn assert_named_control_fires(name: &str) {
    let control = CONTROLS
        .iter()
        .find(|control| control.name == name)
        .expect("listed");
    assert_control_fires(control);
}

#[test]
fn the_forbidden_chosen_key_types_are_refused_by_clippy() {
    assert_named_control_fires("forbidden_chosen_key_types");
}

#[test]
fn the_forbidden_chosen_key_calls_are_refused_by_clippy() {
    assert_named_control_fires("forbidden_chosen_key_calls");
}

#[test]
fn the_forbidden_factor_raw_calls_are_refused_by_clippy() {
    assert_named_control_fires("forbidden_factor_raw_calls");
}

#[test]
fn the_forbidden_key_file_calls_are_refused_by_clippy() {
    assert_named_control_fires("forbidden_key_file_calls");
}

/// A scratch crate outside the workspace, removed on drop: the probe of the
/// reachable-path check.
struct ProbeCrate(PathBuf);

impl ProbeCrate {
    /// A non-empty library that depends on `pigeon-crypto` by path, so every
    /// crate a `clippy.toml` path names (`ml_dsa`, `signature`,
    /// `crypto_common`, `argon2`, `password_hash`, the libsignal crates) is in
    /// its graph, linted under `clippy_toml`.
    fn new(name: &str, clippy_toml: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "pigeon-crypto-clippy-probe-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(directory.join("src")).unwrap();
        let manifest = format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[workspace]\n\n[dependencies]\npigeon-crypto = {{ path = \"{}\" }}\n",
            crate_directory().display()
        );
        std::fs::write(directory.join("Cargo.toml"), manifest).unwrap();
        // Code to lint: clippy resolves the configured paths when it lints a
        // crate with items, and an empty crate would prove nothing.
        std::fs::write(
            directory.join("src/lib.rs"),
            "//! Probe.\n/// Uses the crypto crate.\n#[must_use]\npub fn probe() -> usize {\n    pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN\n}\n",
        )
        .unwrap();
        std::fs::write(directory.join("clippy.toml"), clippy_toml).unwrap();
        std::fs::copy(
            crate_directory().join("../../Cargo.lock"),
            directory.join("Cargo.lock"),
        )
        .unwrap();
        Self(directory)
    }

    /// `cargo clippy --offline` of the probe; returns (success, stderr).
    fn run_clippy(&self) -> (bool, String) {
        let output = cargo_command()
            .args(["clippy", "--offline", "--manifest-path"])
            .arg(self.0.join("Cargo.toml"))
            .args([
                "--",
                "-D",
                "clippy::disallowed_methods",
                "-D",
                "clippy::disallowed_types",
            ])
            .env("CARGO_TERM_COLOR", "never")
            // The workspace's own target directory (`CARGO_TARGET_TMPDIR` is
            // `<target>/tmp`), so the dependencies are not built a second time.
            .env("CARGO_TARGET_DIR", target_directory())
            .output()
            .expect("cargo clippy can be started");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

impl Drop for ProbeCrate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn target_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR is <target>/tmp")
        .to_path_buf()
}

/// The entries of the shared randomness block that no crate of this crate's graph defines: `rand::make_rng`
/// exists only in `rand` 0.10, which this crate does not load, and `rustix::rand` only with the `rand`
/// feature of `rustix`, which no crate of the graph enables. The same rows are measured as `[[unreachable]]`
/// rows of `tools/guards/clippy-bans.toml` on the real run; here the list must equal the probe's warnings,
/// so an entry that becomes reachable (or a stale row) fails.
const UNREACHABLE_IN_THE_PROBE: [&str; 3] = [
    "rand::make_rng",
    "rustix::rand::getrandom",
    "rustix::rand::getrandom_uninit",
];

/// Every path of `clippy.toml` is reachable in a
/// non-empty probe crate that has all the named crates in its graph, and the
/// same probe reports a planted unreachable path (negative control), so the
/// check cannot pass because clippy had nothing to look at.
#[test]
fn every_clippy_toml_path_is_reachable_from_a_non_empty_probe_crate() {
    let clippy_toml = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let probe = ProbeCrate::new("reachable", &clippy_toml);
    let (success, stderr) = probe.run_clippy();
    assert!(success, "the probe does not lint clean:\n{stderr}");
    let mut unreachable: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("does not refer to a reachable"))
        .filter_map(|line| line.split('`').nth(1))
        .collect();
    unreachable.sort_unstable();
    assert_eq!(
        unreachable, UNREACHABLE_IN_THE_PROBE,
        "an entry is unreachable, or an entry of the list is reachable now:\n{stderr}"
    );

    let planted = clippy_toml.replacen(
        "disallowed-methods = [\n",
        "disallowed-methods = [\n  { path = \"ml_dsa::SigningKey::no_such_method_planted\", reason = \"planted\" },\n",
        1,
    );
    assert_ne!(planted, clippy_toml, "the planted entry was not inserted");
    let probe = ProbeCrate::new("unreachable", &planted);
    let (_, stderr) = probe.run_clippy();
    assert!(
        stderr.contains("no_such_method_planted") && stderr.contains("clippy.toml"),
        "a planted unreachable path is not reported:\n{stderr}"
    );
}

/// The challenge nonce entry (ADR 0013 row 12), controlled by the guard
/// fixture and by its two fulfilled `expect` sites.
const CHALLENGE_NONCE_ENTRY: &str = "pigeon_crypto::random::node_challenge_nonce";

/// The two unsigned rebuilds of a contact list, controlled by the guard
/// fixture (`workspace/bans` plants one call each) and by the fulfilled `expect`
/// at each of their reviewed sites: the helper of each test file of this crate and
/// `pigeon-sdk` `contacts::record::revoked`. The call shapes (method call, path,
/// `<T>::` form, alias, method value) are the control of `pigeon-sdk`
/// (`tests/clippy_controls/forbidden_trusted_revocations.rs`).
const UNSIGNED_REBUILD_ENTRIES: [&str; 2] = [
    "pigeon_crypto::identity_records::device_list::VerifiedDeviceList::with_trusted_revocations",
    "pigeon_crypto::identity_records::device_list::VerifiedDeviceList::restricted_to_allowed_pairs",
];

/// The crates of the shared randomness bans that this crate's `clippy.toml` holds (`tools/guards/clippy-bans.toml`;
/// `rand_pcg` is not in its graph, so its entries are not rendered here): each entry is planted once in the `bans`
/// member of the guard fixture, which is its control.
const RANDOMNESS_CRATES: [&str; 5] = ["rand", "rand_core", "getrandom", "rustix", "libc"];

/// The `path = "..."` values of `clippy.toml`, in file order.
fn all_clippy_toml_paths() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once("path = \""))
        .map(|(_, rest)| rest.split_once('"').expect("a closing quote").0.to_owned())
        .collect()
}

/// The libsignal entries of `clippy.toml`: the Kyber prekey generator (spike S1)
/// and the key bans generated by `tools/guards/key-bans/generate.py`,
/// read from the guard fixture's `planted.txt`. Each has a planted use that
/// `tools/guards/tests/clippy_bans.rs` proves fires exactly once, so the control
/// of these entries is that fixture, not an example of this crate: an example
/// cannot call them without naming a banned key type. The other entries
/// whose control is that fixture are the challenge nonce draw of ADR 0013 row 12:
/// `workspace/bans` plants its call, and the two reviewed `expect`
/// sites (the test helper of `src/random.rs` and `pigeon-node`) are fulfilled
/// only while clippy reports it; the two unsigned rebuilds of
/// [`UNSIGNED_REBUILD_ENTRIES`]; and the shared randomness bans of
/// [`RANDOMNESS_CRATES`].
fn generated_key_ban_paths() -> Vec<String> {
    let path = crate_directory().join("../../tools/guards/fixtures/clippy-bans/planted.txt");
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with("libsignal_")
                || *line == CHALLENGE_NONCE_ENTRY
                || UNSIGNED_REBUILD_ENTRIES.contains(line)
                || RANDOMNESS_CRATES.iter().any(|name| {
                    line.strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with("::"))
                })
        })
        .map(str::to_owned)
        .collect()
}

/// The entries that need a control of their own in `examples/`.
fn clippy_toml_paths() -> Vec<String> {
    let generated: BTreeSet<String> = generated_key_ban_paths().into_iter().collect();
    all_clippy_toml_paths()
        .into_iter()
        .filter(|path| !generated.contains(path))
        .collect()
}

#[test]
fn every_generated_key_ban_is_in_clippy_toml_and_planted_in_the_guard_fixture() {
    let generated = generated_key_ban_paths();
    let configured: BTreeSet<String> = all_clippy_toml_paths().into_iter().collect();
    assert!(
        generated.len() > 100,
        "the generated block is missing or empty: {} entries",
        generated.len()
    );
    let missing: Vec<_> = generated
        .iter()
        .filter(|path| !configured.contains(*path))
        .collect();
    assert!(missing.is_empty(), "not in clippy.toml: {missing:?}");
    let banned_types = libsignal_entries(KEY_BAN_ROW);
    assert_eq!(banned_types.len(), 7, "{banned_types:?}");
    for banned_type in banned_types {
        assert!(
            generated.iter().any(|path| path == banned_type),
            "{banned_type}"
        );
    }
}

#[test]
fn every_entry_of_clippy_toml_has_a_control() {
    let configured = clippy_toml_paths();
    let configured_set: BTreeSet<&str> = configured.iter().map(String::as_str).collect();
    assert_eq!(
        configured.len(),
        configured_set.len(),
        "clippy.toml lists an entry twice: {configured:?}"
    );
    assert!(
        !configured.is_empty(),
        "no entry found in clippy.toml: the comparison would pass vacuously"
    );
    let controlled: Vec<&str> = CONTROLS.iter().flat_map(Control::entries).collect();
    let controlled_set: BTreeSet<&str> = controlled.iter().copied().collect();
    assert_eq!(
        controlled.len(),
        controlled_set.len(),
        "two controls use one entry: {controlled:?}"
    );
    let without_control: Vec<_> = configured_set.difference(&controlled_set).collect();
    let without_entry: Vec<_> = controlled_set.difference(&configured_set).collect();
    assert!(
        without_control.is_empty() && without_entry.is_empty(),
        "clippy.toml entries without a control: {without_control:?}; \
         controls without a clippy.toml entry: {without_entry:?}"
    );
}

#[test]
fn every_example_is_a_listed_control() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(crate_directory().join("examples"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            assert_eq!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("rs"),
                "{} is not a Rust example",
                path.display()
            );
            path.file_stem().unwrap().to_string_lossy().into_owned()
        })
        .collect();
    let declared: BTreeSet<String> = declared_examples();
    let listed = |target: Target| -> BTreeSet<String> {
        CONTROLS
            .iter()
            .filter(|control| control.target == target)
            .map(|control| control.name.to_owned())
            .collect()
    };
    assert_eq!(
        on_disk, declared,
        "examples/ and the [[example]] targets differ"
    );
    assert_eq!(
        declared,
        listed(Target::Example),
        "[[example]] targets and CONTROLS differ"
    );
    for name in listed(Target::Test) {
        let source =
            std::fs::read_to_string(crate_directory().join(format!("tests/{name}.rs"))).unwrap();
        assert!(
            source.contains("#![cfg(feature = \"lint-negative-controls\")]"),
            "tests/{name}.rs must compile out without the feature"
        );
    }
}

/// The name of every `[[example]]` of `Cargo.toml`; each must require the
/// `lint-negative-controls` feature and live in `examples/` (no `path`).
fn declared_examples() -> BTreeSet<String> {
    let manifest: toml::Table = std::fs::read_to_string(crate_directory().join("Cargo.toml"))
        .unwrap()
        .parse()
        .unwrap();
    manifest["example"]
        .as_array()
        .expect("[[example]] targets")
        .iter()
        .map(|example| {
            let name = example["name"].as_str().expect("a name").to_owned();
            let features: Vec<&str> = example["required-features"]
                .as_array()
                .expect("required-features")
                .iter()
                .map(|feature| feature.as_str().unwrap())
                .collect();
            assert_eq!(features, ["lint-negative-controls"], "{name}");
            assert!(
                example.get("path").is_none(),
                "{name}: controls live in examples/"
            );
            name
        })
        .collect()
}

#[test]
fn the_one_shot_and_phc_features_are_enabled_only_by_the_negative_controls() {
    let cargo_toml = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    let manifest: toml::Table = cargo_toml.parse().unwrap();
    let argon2 = &manifest["dependencies"]["argon2"];
    assert!(
        argon2.get("optional").is_none(),
        "argon2 must be a normal dependency (ADR 0002 section 2.1): {argon2}"
    );
    assert!(
        argon2.get("features").is_none(),
        "argon2 takes the workspace's `zeroize`-only features, nothing more: {argon2}"
    );
    let features = manifest["features"].as_table().unwrap();
    for (name, enabled) in features {
        let enabled: Vec<&str> = enabled
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        let names_argon2 = enabled.iter().any(|item| item.starts_with("argon2"));
        if name == "lint-negative-controls" {
            assert_eq!(enabled, ["argon2/alloc", "argon2/simple"]);
        } else {
            assert!(
                !names_argon2,
                "feature `{name}` touches argon2: {enabled:?}"
            );
        }
    }
}
