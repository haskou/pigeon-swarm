// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` bans the small non-cryptographic generators as dependencies
//! of our crates (ADR 0001 rule 9, A3). The policy files are read
//! and also run: `cargo deny check bans` on scratch workspaces whose crates
//! are path stubs named after the banned packages (cargo-deny bans by name,
//! so no registry or network is needed), with a positive control that must
//! pass so a broken harness cannot report "banned" for every input.

#[path = "support/policy_without_allow.rs"]
mod policy_without_allow;

use pigeon_guards::rules::BANNED_RNG_PACKAGES;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// `(package, only allowed parent)` in the root `deny.toml`: the lockfile
/// has each package below that one third-party crate.
const WRAPPED: &[(&str, &str)] = &[
    ("fastrand", "tempfile"),
    ("oorandom", "wasm-bindgen-test"),
    ("rand_pcg", "quinn-proto"),
    ("rand_xorshift", "proptest"),
];

/// `[[bans.deny]]` entries of the root `deny.toml` that are not about generators: the dependency-policy rows of `tests/deny_dependency_policy.rs`; `libcrux-ml-dsa`, the second ML-DSA implementation (ADR 0012 section 2.8 condition 2, `tests/deny_ml_dsa_bans.rs`), and `clap_derive` (no derive-generated lint suppression over user code), tested at the end of this file; the T1 store crates and `zbus` (ADR 0008 section 2.3 rule 5, `tests/deny_t1_store_bans.rs`);
/// `tokio-stream` (its `IntervalStream` hands out a tokio `Instant` past the clock rule of the sdk), tested below `clap_derive`; and the log sink crates of the desktop client (`docs/security/desktop-client.md` rule 32).
const NOT_RNG_BANS: &[&str] = &[
    "libcrux-ml-dsa",
    // The dependency-policy rows of ADR 0004 sections 6 and 10 (`tests/deny_dependency_policy.rs`).
    "getrandom",
    "rand",
    "rand_core",
    "libp2p",
    "rusqlite",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "openssl-sys",
    "openssl-src",
    // The key adapter rows of ADR 0004 section 13.3 (`tests/deny_dependency_policy.rs`); its
    // `pigeon-keys:*` row is a member row, skipped by `member_row`.
    "libsignal-protocol",
    "libsignal-core",
    "libsignal-account-keys",
    "signal-crypto",
    "spqr",
    // The password-hash and HKDF/HMAC rows of ADR 0004 section 3 (`tests/deny_dependency_policy.rs`).
    "argon2",
    "hkdf",
    "hmac",
    "clap_derive",
    "tokio-stream",
    "keyring",
    "keyring-core",
    "dbus-secret-service-keyring-store",
    "zbus-secret-service-keyring-store",
    "apple-native-keyring-store",
    "windows-native-keyring-store",
    "security-framework",
    "security-framework-sys",
    "linux-keyutils-keyring-store",
    "db-keystore",
    "secret-service",
    "oo7",
    "linux-keyutils",
    "dbus",
    "libdbus-sys",
    "dbus-secret-service",
    "zbus-secret-service",
    "zbus",
    "zruntime",
    "env_logger",
    "fern",
    "oslog",
    "syslog",
    "tracing-appender",
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The root policy and the one of this tool's own workspace.
fn policy_files() -> [PathBuf; 2] {
    [
        repository_root().join("deny.toml"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("deny.toml"),
    ]
}

/// The `crate = "…"` of every `[[bans.deny]]` table of `policy`.
fn banned_crates(policy: &str) -> Vec<String> {
    let mut banned = Vec::new();
    let mut in_deny_table = false;
    for line in policy.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deny_table = line == "[[bans.deny]]";
        } else if in_deny_table && let Some(value) = line.strip_prefix("crate = \"") {
            banned.push(value.trim_end_matches('"').to_owned());
        }
    }
    banned
}

#[test]
fn both_policies_ban_every_listed_rng_package() {
    assert_ne!(BANNED_RNG_PACKAGES, [] as [&str; 0]);
    for path in policy_files() {
        let policy =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let banned = banned_crates(&policy);
        for package in BANNED_RNG_PACKAGES {
            assert!(
                banned.iter().any(|name| name == package),
                "{} has no [[bans.deny]] for `{package}`: {banned:?}",
                path.display()
            );
        }
        // A `pigeon-<name>:*` row wraps a member (ADR 0004 section 3); no member is a generator.
        let member_row = |name: &str| name.starts_with("pigeon-") && name.ends_with(":*");
        for name in banned
            .iter()
            .filter(|name| !NOT_RNG_BANS.contains(&name.as_str()) && !member_row(name))
        {
            assert!(
                BANNED_RNG_PACKAGES.contains(&name.as_str()),
                "{} bans `{name}`, which BANNED_RNG_PACKAGES (src/rules.rs) does not list",
                path.display()
            );
        }
    }
}

/// A scratch workspace under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("td-rng-bans-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with the given `[dependencies]` lines.
    fn krate(&self, name: &str, dependencies: &[String]) {
        self.krate_with_features(name, "", dependencies);
    }

    /// Like [`Scratch::krate`], with `[features]` lines.
    fn krate_with_features(&self, name: &str, features: &str, dependencies: &[String]) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n[features]\n{features}\n[dependencies]\n{}\n",
            dependencies.join("\n")
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// `cargo deny check bans` for crate `name` under `policy`.
    fn check_bans(&self, name: &str, policy: &Path) -> Output {
        let manifest = self.0.join(name).join("Cargo.toml");
        let lock = Command::new("cargo")
            .args(["generate-lockfile", "--offline", "--manifest-path"])
            .arg(&manifest)
            .output()
            .expect("run cargo generate-lockfile");
        assert!(
            lock.status.success(),
            "{}",
            String::from_utf8_lossy(&lock.stderr)
        );
        policy_without_allow::check_bans(&manifest, policy)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn path_dependency(name: &str) -> String {
    format!("{name} = {{ path = \"../{name}\" }}")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_crate_depending_directly_on_a_banned_generator_fails_cargo_deny() {
    for policy in policy_files() {
        for package in BANNED_RNG_PACKAGES {
            let scratch = Scratch::new(&format!("direct-{package}"));
            scratch.krate(package, &[]);
            scratch.krate("ours", &[path_dependency(package)]);
            let output = scratch.check_bans("ours", &policy);
            let report = text(&output);
            assert!(
                !output.status.success(),
                "{package} not banned by {}:\n{report}",
                policy.display()
            );
            assert!(
                report.contains(&format!("crate '{package} = 0.0.0' is explicitly banned")),
                "{package}, {}:\n{report}",
                policy.display()
            );
        }
    }
}

#[test]
fn a_wrapped_package_passes_below_its_parent_and_fails_below_anything_else() {
    let root_policy = repository_root().join("deny.toml");
    for (package, wrapper) in WRAPPED {
        assert!(BANNED_RNG_PACKAGES.contains(package), "{package}");
        // Positive control: `ours -> wrapper -> package` is the tree today.
        let allowed = Scratch::new(&format!("wrapped-{package}"));
        allowed.krate(package, &[]);
        allowed.krate(wrapper, &[path_dependency(package)]);
        allowed.krate("ours", &[path_dependency(wrapper)]);
        let output = allowed.check_bans("ours", &root_policy);
        assert!(
            output.status.success(),
            "harness rejects the allowed tree of {package}:\n{}",
            text(&output)
        );
        // Negative control: another parent is refused, with the ban text.
        let refused = Scratch::new(&format!("other-parent-{package}"));
        refused.krate(package, &[]);
        refused.krate("somewhere-else", &[path_dependency(package)]);
        refused.krate("ours", &[path_dependency("somewhere-else")]);
        let output = refused.check_bans("ours", &root_policy);
        let report = text(&output);
        assert!(
            !output.status.success(),
            "another parent of {package} passed:\n{report}"
        );
        assert!(
            report.contains(&format!("crate '{package} = 0.0.0' is explicitly banned")),
            "{package}:\n{report}"
        );
    }
}

#[test]
fn a_crate_without_banned_dependencies_passes_cargo_deny() {
    for policy in policy_files() {
        let scratch = Scratch::new("clean");
        scratch.krate("harmless", &[]);
        scratch.krate("ours", &[path_dependency("harmless")]);
        let output = scratch.check_bans("ours", &policy);
        assert!(
            output.status.success(),
            "{}:\n{}",
            policy.display(),
            text(&output)
        );
    }
}

/// The root policy bans the crate `clap_derive` itself, so a direct
/// dependency on it fails even without the `derive` feature of `clap`.
#[test]
fn a_direct_dependency_on_clap_derive_fails_cargo_deny() {
    let root_policy = repository_root().join("deny.toml");
    let scratch = Scratch::new("clap-derive");
    scratch.krate("clap_derive", &[]);
    scratch.krate("ours", &[path_dependency("clap_derive")]);
    let output = scratch.check_bans("ours", &root_policy);
    let report = text(&output);
    assert!(!output.status.success(), "clap_derive passed:\n{report}");
    assert!(
        report.contains("crate 'clap_derive = 0.0.0' is explicitly banned"),
        "{report}"
    );
}

/// The root policy bans the crate `tokio-stream`, so a direct
/// dependency on it fails; the crate is not in the lockfile today, so the ban is the only
/// control of the clock rule over its `IntervalStream`.
#[test]
fn a_direct_dependency_on_tokio_stream_fails_cargo_deny() {
    let root_policy = repository_root().join("deny.toml");
    let scratch = Scratch::new("tokio-stream");
    scratch.krate("tokio-stream", &[]);
    scratch.krate("ours", &[path_dependency("tokio-stream")]);
    let output = scratch.check_bans("ours", &root_policy);
    let report = text(&output);
    assert!(!output.status.success(), "tokio-stream passed:\n{report}");
    assert!(
        report.contains("crate 'tokio-stream = 0.0.0' is explicitly banned"),
        "{report}"
    );
}

/// A `tokio-util` stub with the feature names the policy mentions, plus `codec`, a feature
/// that reads no clock.
fn tokio_util_stub(scratch: &Scratch) {
    scratch.krate_with_features("tokio-util", "time = []\ncodec = []\n", &[]);
}

/// A crate `ours` that asks the stub `package` for the given features.
fn feature_user(scratch: &Scratch, package: &str, features: &[&str]) {
    let quoted: Vec<String> = features
        .iter()
        .map(|feature| format!("\"{feature}\""))
        .collect();
    scratch.krate(
        "ours",
        &[format!(
            "{package} = {{ path = \"../{package}\", default-features = false, features = [{}] }}",
            quoted.join(", ")
        )],
    );
}

/// The root policy denies the `time` feature of `tokio-util`,
/// whose `DelayQueue::deadline` and `Expired::deadline` read a clock past every row of the
/// clock rule; asking for it fails with the feature-ban error.
#[test]
fn a_tokio_util_with_the_time_feature_fails_cargo_deny() {
    let root_policy = repository_root().join("deny.toml");
    let scratch = Scratch::new("tokio-util-time");
    tokio_util_stub(&scratch);
    feature_user(&scratch, "tokio-util", &["codec", "time"]);
    let output = scratch.check_bans("ours", &root_policy);
    let report = text(&output);
    assert!(
        !output.status.success(),
        "tokio-util time passed:\n{report}"
    );
    assert!(
        report.contains("feature 'time' for crate 'tokio-util = 0.0.0' is explicitly denied"),
        "{report}"
    );
}

/// Positive control for the ban above: `tokio-util` without `time` passes, so a broken
/// harness cannot report "denied" for every input.
#[test]
fn a_tokio_util_without_the_time_feature_passes_cargo_deny() {
    let scratch = Scratch::new("tokio-util-codec");
    tokio_util_stub(&scratch);
    feature_user(&scratch, "tokio-util", &["codec"]);
    let output = scratch.check_bans("ours", &repository_root().join("deny.toml"));
    assert!(
        output.status.success(),
        "tokio-util without time fails:\n{}",
        text(&output)
    );
}

/// The features of `clap` that switch the derive macros on, as the
/// `[[bans.features]]` table of the root `deny.toml` lists them.
const DENIED_CLAP_FEATURES: &[&str] = &["derive", "unstable-doc", "unstable-markdown"];

/// A `clap` stub with every feature name the policy mentions, plus `env`, the
/// one feature the workspace uses.
fn clap_stub(scratch: &Scratch) {
    scratch.krate_with_features(
        "clap",
        "derive = []\nunstable-doc = []\nunstable-markdown = []\nenv = []\n",
        &[],
    );
}

#[test]
fn the_root_policy_denies_every_listed_clap_feature() {
    let policy = fs::read_to_string(repository_root().join("deny.toml")).expect("deny.toml");
    let table = policy
        .split("[[bans.features]]")
        .skip(1)
        .find(|table| table.trim_start().starts_with("crate = \"clap\""))
        .expect("a [[bans.features]] table for clap");
    for feature in DENIED_CLAP_FEATURES {
        assert!(
            table.contains(&format!("\"{feature}\"")),
            "{feature} not denied"
        );
    }
}

/// Positive control: the one feature the workspace uses passes.
#[test]
fn clap_with_only_the_env_feature_passes_cargo_deny() {
    let scratch = Scratch::new("clap-env");
    clap_stub(&scratch);
    feature_user(&scratch, "clap", &["env"]);
    let output = scratch.check_bans("ours", &repository_root().join("deny.toml"));
    assert!(
        output.status.success(),
        "the env feature fails:\n{}",
        text(&output)
    );
}

/// Each denied feature planted on its own fails with the feature-ban error.
#[test]
fn each_denied_clap_feature_fails_cargo_deny() {
    let root_policy = repository_root().join("deny.toml");
    for denied in DENIED_CLAP_FEATURES {
        let scratch = Scratch::new(&format!("clap-{denied}"));
        clap_stub(&scratch);
        feature_user(&scratch, "clap", &["env", denied]);
        let output = scratch.check_bans("ours", &root_policy);
        let report = text(&output);
        assert!(!output.status.success(), "{denied} passed:\n{report}");
        assert!(
            report.contains(&format!(
                "feature '{denied}' for crate 'clap = 0.0.0' is explicitly denied"
            )),
            "{denied}:\n{report}"
        );
    }
}
