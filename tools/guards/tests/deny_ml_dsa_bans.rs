// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` holds the ML-DSA bans of ADR 0012 section 2.8, decision D-SIG
//! condition 2 (card PS-265): `ml-dsa` without its `default`, `getrandom` and
//! `pkcs8` features, and no `libcrux-ml-dsa` at all. As in
//! `tests/deny_rng_bans.rs`, the policy is read and run: `cargo deny check
//! bans` on scratch workspaces outside the repository whose crates are path
//! stubs named `ml-dsa` (with the same feature names) and `libcrux-ml-dsa`;
//! each planted stub must fail, and a stub with only the allowed features must
//! pass (the positive control, so a broken harness cannot report "banned" for
//! every input).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The features of `ml-dsa` the policy denies (condition 2).
const DENIED_FEATURES: &[&str] = &["default", "getrandom", "pkcs8"];
/// The features `pigeon-crypto` uses (condition 1).
const ALLOWED_FEATURES: &[&str] = &["alloc", "rand_core", "zeroize"];

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

/// A scratch workspace under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pigeon-guards-ml-dsa-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with `[features]` lines and `[dependencies]` lines.
    fn krate(&self, name: &str, features: &str, dependencies: &[String]) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n[features]\n{features}\n[dependencies]\n{}\n",
            dependencies.join("\n")
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// The `ml-dsa` stub: every feature name of the real crate, the same default.
    fn ml_dsa_stub(&self) {
        self.krate(
            "ml-dsa",
            "default = [\"alloc\", \"getrandom\", \"pkcs8\"]\nalloc = []\nrand_core = []\nzeroize = []\ngetrandom = []\npkcs8 = []\n",
            &[],
        );
    }

    fn check_bans(&self, name: &str) -> Output {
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
        Command::new("cargo")
            .args(["deny", "--manifest-path"])
            .arg(&manifest)
            .arg("--config")
            .arg(root_policy())
            .args(["check", "bans"])
            .output()
            .expect("cargo-deny is part of the ./dev image; run this test through ./dev")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ml_dsa_dependency(default_features: bool, features: &[&str]) -> String {
    let quoted: Vec<String> = features
        .iter()
        .map(|feature| format!("\"{feature}\""))
        .collect();
    format!(
        "ml-dsa = {{ path = \"../ml-dsa\", default-features = {default_features}, features = [{}] }}",
        quoted.join(", ")
    )
}

#[test]
fn the_root_policy_names_both_ml_dsa_bans() {
    let policy = fs::read_to_string(root_policy()).expect("deny.toml");
    let features = policy
        .split("[[bans.features]]")
        .skip(1)
        .find(|table| table.trim_start().starts_with("crate = \"ml-dsa\""))
        .expect("a [[bans.features]] table for ml-dsa");
    for feature in DENIED_FEATURES {
        assert!(
            features.contains(&format!("\"{feature}\"")),
            "{feature} not denied"
        );
    }
    assert!(
        policy.contains("[[bans.deny]]\ncrate = \"libcrux-ml-dsa\""),
        "no [[bans.deny]] for libcrux-ml-dsa"
    );
}

/// Positive control: the features `pigeon-crypto` uses pass.
#[test]
fn ml_dsa_with_only_the_chosen_features_passes() {
    let scratch = Scratch::new("allowed");
    scratch.ml_dsa_stub();
    scratch.krate("ours", "", &[ml_dsa_dependency(false, ALLOWED_FEATURES)]);
    let output = scratch.check_bans("ours");
    assert!(
        output.status.success(),
        "the allowed features fail:\n{}",
        text(&output)
    );
}

/// Each denied feature planted on its own fails with the feature-ban error.
#[test]
fn each_denied_ml_dsa_feature_fails_cargo_deny() {
    for denied in DENIED_FEATURES {
        let scratch = Scratch::new(&format!("feature-{denied}"));
        scratch.ml_dsa_stub();
        let dependency = if *denied == "default" {
            ml_dsa_dependency(true, &[])
        } else {
            let mut features = ALLOWED_FEATURES.to_vec();
            features.push(denied);
            ml_dsa_dependency(false, &features)
        };
        scratch.krate("ours", "", &[dependency]);
        let output = scratch.check_bans("ours");
        let report = text(&output);
        assert!(!output.status.success(), "{denied} passed:\n{report}");
        assert!(
            report.contains(&format!(
                "feature '{denied}' for crate 'ml-dsa = 0.0.0' is explicitly denied"
            )),
            "{denied}:\n{report}"
        );
    }
}

#[test]
fn the_second_ml_dsa_implementation_fails_cargo_deny() {
    let scratch = Scratch::new("libcrux");
    scratch.krate("libcrux-ml-dsa", "", &[]);
    scratch.krate(
        "ours",
        "",
        &["libcrux-ml-dsa = { path = \"../libcrux-ml-dsa\" }".to_owned()],
    );
    let output = scratch.check_bans("ours");
    let report = text(&output);
    assert!(!output.status.success(), "libcrux-ml-dsa passed:\n{report}");
    assert!(
        report.contains("crate 'libcrux-ml-dsa = 0.0.0' is explicitly banned"),
        "{report}"
    );
}
