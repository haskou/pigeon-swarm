// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` holds the ML-DSA bans of ADR 0012 section 2.8, decision D-SIG
//! condition 2: `ml-dsa` without its `default`, `getrandom` and
//! `pkcs8` features, and no `libcrux-ml-dsa` at all. As in
//! `tests/deny_rng_bans.rs`, the policy is read and run: `cargo deny check
//! bans` on scratch workspaces outside the repository whose crates are path
//! stubs named `ml-dsa` (with the same feature names) and `libcrux-ml-dsa`;
//! each planted stub must fail, and a stub with only the allowed features must
//! pass (the positive control, so a broken harness cannot report "banned" for
//! every input).

#[path = "support/policy_without_allow.rs"]
mod policy_without_allow;

use policy_without_allow::{Scratch, path_dependency, text};
use std::fs;
use std::path::{Path, PathBuf};

/// The features of `ml-dsa` the policy denies (condition 2).
const DENIED_FEATURES: &[&str] = &["default", "getrandom", "pkcs8"];
/// The features `pigeon-crypto` uses (condition 1).
const ALLOWED_FEATURES: &[&str] = &["alloc", "rand_core", "zeroize"];

fn root_policy() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deny.toml")
}

/// The `ml-dsa` stub: every feature name of the real crate, the same default.
fn ml_dsa_stub(scratch: &Scratch) {
    scratch.krate_with_features(
        "ml-dsa",
        "default = [\"alloc\", \"getrandom\", \"pkcs8\"]\nalloc = []\nrand_core = []\nzeroize = []\ngetrandom = []\npkcs8 = []\n",
        &[],
    );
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
    ml_dsa_stub(&scratch);
    scratch.krate("ours", &[ml_dsa_dependency(false, ALLOWED_FEATURES)]);
    let output = scratch.check_bans("ours", &root_policy());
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
        ml_dsa_stub(&scratch);
        let dependency = if *denied == "default" {
            ml_dsa_dependency(true, &[])
        } else {
            let mut features = ALLOWED_FEATURES.to_vec();
            features.push(denied);
            ml_dsa_dependency(false, &features)
        };
        scratch.krate("ours", &[dependency]);
        let output = scratch.check_bans("ours", &root_policy());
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
    scratch.krate("libcrux-ml-dsa", &[]);
    scratch.krate("ours", &[path_dependency("libcrux-ml-dsa")]);
    let output = scratch.check_bans("ours", &root_policy());
    let report = text(&output);
    assert!(!output.status.success(), "libcrux-ml-dsa passed:\n{report}");
    assert!(
        report.contains("crate 'libcrux-ml-dsa = 0.0.0' is explicitly banned"),
        "{report}"
    );
}
