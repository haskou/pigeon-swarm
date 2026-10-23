// SPDX-License-Identifier: AGPL-3.0-only
//! `deny.toml` bans the small non-cryptographic generators as dependencies
//! of our crates (PS-146; ADR 0001 rule 9, A3). The policy files are read
//! and also run: `cargo deny check bans` on scratch workspaces whose crates
//! are path stubs named after the banned packages (cargo-deny bans by name,
//! so no registry or network is needed), with a positive control that must
//! pass so a broken harness cannot report "banned" for every input.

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

/// `[[bans.deny]]` entries of the root `deny.toml` that are not about
/// generators, each tested by its own file: `libcrux-ml-dsa`, the second
/// ML-DSA implementation (ADR 0012 section 2.8 condition 2,
/// `tests/deny_ml_dsa_bans.rs`).
const NOT_RNG_BANS: &[&str] = &["libcrux-ml-dsa"];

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
        for name in banned
            .iter()
            .filter(|name| !NOT_RNG_BANS.contains(&name.as_str()))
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
        let path = std::env::temp_dir().join(format!("td-ps146-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` with the given `[dependencies]` lines.
    fn krate(&self, name: &str, dependencies: &[String]) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n[dependencies]\n{}\n",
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
        Command::new("cargo")
            .args(["deny", "--manifest-path"])
            .arg(&manifest)
            .arg("--config")
            .arg(policy)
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
