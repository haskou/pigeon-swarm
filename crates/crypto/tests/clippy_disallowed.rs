// SPDX-License-Identifier: AGPL-3.0-only
//! `clippy.toml` forbids calls and types in this crate (PS-014 criterion 4,
//! spike S1; PS-098, ADR 0002 section 2.4).
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself:
//!
//! - negative controls: each example in `examples/` uses the forbidden items of
//!   one lint and must make clippy fail with exactly one error per entry;
//! - coverage: the entries of the controls and the entries of `clippy.toml` are
//!   compared in both directions, so an entry without a control (or a control
//!   without an entry) fails;
//! - positive control: the library itself must pass the same lints, with no
//!   warning about an unusable `clippy.toml` entry.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and, on a
//! cold target directory, compiles libsignal in check mode (a few minutes);
//! `just ci` runs `clippy` before the tests, so CI finds that cached.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

/// Where a control lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// `examples/<name>.rs`, an `[[example]]` that requires the feature.
    Example,
    /// `tests/<name>.rs`, compiled out without the feature
    /// (`#![cfg(feature = "lint-negative-controls")]`): only for the two
    /// `from_seed` entries, a name the randomness guard refuses in every
    /// non-test file of the crate (PS-265).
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
    /// The `clippy.toml` entries the example uses, one error each.
    entries: &'static [&'static str],
    /// The other disallowed-list lint, allowed so the example can name the
    /// types its calls need.
    allowed_lint: Option<&'static str>,
}

/// Every control; `every_entry_of_clippy_toml_has_a_control` ties this list to
/// `clippy.toml` and to the `examples/` directory.
const CONTROLS: &[Control] = &[
    Control {
        name: "forbidden_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &["std::time::SystemTime::now"],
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
    // PS-863: the AEAD and KDF entry points with a chosen key.
    Control {
        name: "forbidden_chosen_key_types",
        target: Target::Example,
        lint: "disallowed_types",
        noun: "type",
        entries: &[
            "signal_crypto::Aes256GcmEncryption",
            "signal_crypto::Aes256GcmDecryption",
            "hkdf::Hkdf",
            "hkdf::HkdfExtract",
            "hkdf::SimpleHkdf",
            "hkdf::SimpleHkdfExtract",
            "hkdf::GenericHkdf",
            "hkdf::GenericHkdfExtract",
            "signal_crypto::Aes256Ctr32",
            "signal_crypto::CryptographicMac",
            "hmac::Hmac",
            "hmac::HmacReset",
            "hmac::SimpleHmac",
            "hmac::SimpleHmacReset",
        ],
        allowed_lint: None,
    },
    // PS-863: AES-CBC with a chosen key.
    Control {
        name: "forbidden_chosen_key_calls",
        target: Target::Example,
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "signal_crypto::aes_256_cbc_encrypt",
            "signal_crypto::aes_256_cbc_decrypt",
        ],
        allowed_lint: None,
    },
    // PS-863: the raw output of a factor source.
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
    // PS-868: the key-file minting and mutators of the platform; PS-880: the
    // promotion of the staging database; PS-967: the two writers of the attempt
    // list and the reborrow of the lock a recorded attempt holds; PS-843: the
    // writer of a superseded T1 name.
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
/// instead of the crate's own `clippy.toml` (PS-789, ADR 0004 section 8; the build
/// file scan of `Rule::ClippyBans` is the second line).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

#[test]
fn every_cargo_command_of_this_file_drops_clippy_conf_dir() {
    let dropped = cargo_command()
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "CLIPPY_CONF_DIR must be removed from the child environment"
    );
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
    for entry in control.entries {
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
        control.entries.len(),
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

#[test]
fn the_library_passes_the_disallowed_lints() {
    let (success, stderr) =
        run_clippy(&["--lib"], &["disallowed_methods", "disallowed_types"], &[]);
    assert!(success, "the library uses a forbidden item:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

/// A scratch crate outside the workspace, removed on drop: the probe of the
/// reachable-path check (card PS-265 criterion 4).
struct ProbeCrate(PathBuf);

impl ProbeCrate {
    /// A non-empty library that depends on `pigeon-crypto` by path, so every
    /// crate a `clippy.toml` path names (`ml_dsa`, `signature`,
    /// `crypto_common`, `argon2`, `password_hash`, `libsignal_protocol`) is in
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

/// Card PS-265 criterion 4: every path of `clippy.toml` is reachable in a
/// non-empty probe crate that has all the named crates in its graph, and the
/// same probe reports a planted unreachable path (negative control), so the
/// check cannot pass because clippy had nothing to look at.
#[test]
fn every_clippy_toml_path_is_reachable_from_a_non_empty_probe_crate() {
    let clippy_toml = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let probe = ProbeCrate::new("reachable", &clippy_toml);
    let (success, stderr) = probe.run_clippy();
    assert!(success, "the probe does not lint clean:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry is unreachable:\n{stderr}"
    );

    let planted = clippy_toml.replacen(
        "disallowed-methods = [\n",
        "disallowed-methods = [\n  { path = \"ml_dsa::SigningKey::no_such_method_ps265\", reason = \"planted\" },\n",
        1,
    );
    assert_ne!(planted, clippy_toml, "the planted entry was not inserted");
    let probe = ProbeCrate::new("unreachable", &planted);
    let (_, stderr) = probe.run_clippy();
    assert!(
        stderr.contains("no_such_method_ps265") && stderr.contains("clippy.toml"),
        "a planted unreachable path is not reported:\n{stderr}"
    );
}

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
/// and the key bans generated by `tools/guards/key-bans/generate.py` (PS-785),
/// read from the guard fixture's `planted.txt`. Each has a planted use that
/// `tools/guards/tests/clippy_bans.rs` proves fires exactly once, so the control
/// of these entries is that fixture, not an example of this crate: an example
/// cannot call them without naming a banned key type.
fn generated_key_ban_paths() -> Vec<String> {
    let path = crate_directory().join("../../tools/guards/fixtures/clippy-bans/planted.txt");
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("libsignal_"))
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
    for banned_type in [
        "libsignal_core::curve::PublicKey",
        "libsignal_core::curve::PrivateKey",
        "libsignal_core::curve::KeyPair",
        "libsignal_protocol::IdentityKey",
        "libsignal_protocol::IdentityKeyPair",
        "libsignal_protocol::kem::Key",
        "libsignal_protocol::kem::KeyPair",
    ] {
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
    let controlled: Vec<&str> = CONTROLS
        .iter()
        .flat_map(|control| control.entries.iter().copied())
        .collect();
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

/// The crates whose `clippy.toml` entries must never carry `allow-invalid`
/// while `argon2` is a normal dependency (PS-098 security review, PS-021).
const ARGON2_PATH_ROOTS: &[&str] = &["argon2::", "password_hash::"];

/// What [`allow_invalid_violations`] found wrong, one line per problem.
///
/// `allow-invalid = true` tells clippy to accept a path it cannot resolve. That
/// was needed while `argon2` was only an optional dependency (PS-098); once it
/// is a normal dependency the key only hides a misspelled path, so an entry
/// that names nothing would silently forbid nothing. The check reads the real
/// TOML (not text patterns) and fails loudly on input it cannot judge.
fn allow_invalid_violations(cargo_toml: &str, clippy_toml: &str) -> Vec<String> {
    let manifest: toml::Table = cargo_toml.parse().expect("Cargo.toml parses as TOML");
    let config: toml::Table = clippy_toml.parse().expect("clippy.toml parses as TOML");
    let dependencies = manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .expect("Cargo.toml has a [dependencies] table");
    let argon2_is_normal = match dependencies.get("argon2") {
        None => false,
        Some(toml::Value::Table(spec)) => !spec
            .get("optional")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false),
        Some(toml::Value::String(_)) => true,
        Some(other) => panic!("unexpected form of the argon2 dependency: {other}"),
    };
    let mut violations = Vec::new();
    let mut argon2_entries = 0;
    for list in ["disallowed-methods", "disallowed-types"] {
        let entries = config
            .get(list)
            .and_then(toml::Value::as_array)
            .unwrap_or_else(|| panic!("clippy.toml has no `{list}` array"));
        for entry in entries {
            let entry = entry
                .as_table()
                .unwrap_or_else(|| panic!("`{list}` entry is not a table: {entry}"));
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .unwrap_or_else(|| panic!("`{list}` entry without a string path: {entry}"));
            if !ARGON2_PATH_ROOTS.iter().any(|root| path.starts_with(root)) {
                continue;
            }
            argon2_entries += 1;
            let allow_invalid = match entry.get("allow-invalid") {
                None => false,
                Some(toml::Value::Boolean(value)) => *value,
                Some(other) => panic!("`allow-invalid` of `{path}` is not a boolean: {other}"),
            };
            if argon2_is_normal && allow_invalid {
                violations.push(format!(
                    "`{path}` has allow-invalid while argon2 is a normal dependency"
                ));
            }
        }
    }
    assert!(
        argon2_entries > 0,
        "no argon2/password_hash entry in clippy.toml: the check would pass vacuously"
    );
    violations
}

#[test]
fn argon2_entries_have_no_allow_invalid_while_argon2_is_a_normal_dependency() {
    let cargo_toml = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    let clippy_toml = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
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
    assert_eq!(
        allow_invalid_violations(&cargo_toml, &clippy_toml),
        Vec::<String>::new()
    );
}

#[test]
fn the_one_shot_and_phc_features_are_enabled_only_by_the_negative_controls() {
    let cargo_toml = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    let manifest: toml::Table = cargo_toml.parse().unwrap();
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

const PLANTED_CLIPPY_TOML: &str = r#"
disallowed-methods = [
  { path = "std::time::SystemTime::now", reason = "r" },
  { path = "argon2::Argon2::hash_password_into", reason = "r", allow-invalid = true },
]
disallowed-types = [
  { path = "argon2::Params", reason = "r" },
]
"#;

#[test]
fn planted_allow_invalid_with_a_normal_argon2_dependency_is_reported() {
    let normal = "[dependencies]\nargon2 = { workspace = true }\n";
    let as_string = "[dependencies]\nargon2 = \"0.5.3\"\n";
    for cargo_toml in [normal, as_string] {
        assert_eq!(
            allow_invalid_violations(cargo_toml, PLANTED_CLIPPY_TOML),
            vec![
                "`argon2::Argon2::hash_password_into` has allow-invalid while argon2 is a normal dependency"
                    .to_owned()
            ]
        );
    }
}

#[test]
fn allow_invalid_is_accepted_while_argon2_is_optional_or_absent() {
    let optional = "[dependencies]\nargon2 = { workspace = true, optional = true }\n";
    let absent = "[dependencies]\nzeroize = \"1\"\n";
    for cargo_toml in [optional, absent] {
        assert_eq!(
            allow_invalid_violations(cargo_toml, PLANTED_CLIPPY_TOML),
            Vec::<String>::new()
        );
    }
}

#[test]
#[should_panic(expected = "no argon2/password_hash entry")]
fn a_clippy_toml_without_argon2_entries_fails_loudly() {
    let clippy_toml = "disallowed-methods = []\ndisallowed-types = []\n";
    allow_invalid_violations("[dependencies]\nargon2 = \"0.5.3\"\n", clippy_toml);
}

#[test]
#[should_panic(expected = "is not a boolean")]
fn a_non_boolean_allow_invalid_fails_loudly() {
    let clippy_toml = "disallowed-methods = [{ path = \"argon2::X\", allow-invalid = \"yes\" }]\n\
                       disallowed-types = []\n";
    allow_invalid_violations("[dependencies]\nargon2 = \"0.5.3\"\n", clippy_toml);
}
