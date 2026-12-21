// SPDX-License-Identifier: AGPL-3.0-only
//! The `cargo deny` rows of the dependency policy (ADR 0004 sections 6 and 10, spec 2.2): the
//! `getrandom`, `rand` and `rand_core` wrappers, the `getrandom` feature sets, the two native-code
//! gateways and the toolkit rows. Each row has a planted red and its positive pass, run with
//! `cargo deny check bans` over scratch workspaces of path stubs named after the real packages
//! (cargo-deny reads names and features, so no registry or network is needed) and the root
//! `deny.toml`. What deny cannot hold is in `tests/metadata_check.rs`.
//!
//! The rows are read from the policy file, not copied here: a new row is covered by the loops, a
//! changed list is compared with `Cargo.lock` (a stale wrapper is only a warning of cargo-deny, so
//! this comparison is what fails it), and the graph settings that the controls rely on are pinned.

#[path = "support/policy_without_allow.rs"]
mod policy_without_allow;

use serde_json::Value;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The crates of the rows this file covers (the generator rows are in `tests/deny_rng_bans.rs`).
const WRAPPED_CRATES: &[&str] = &[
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
    "pigeon-node-charter",
    "pigeon-store-charter",
    "pigeon-key-protection-charter",
    "pigeon-directory-charter",
    "pigeon-directory",
    "pigeon-crypto-base",
    "pigeon-fsio",
    "pigeon-secret-bus",
    "pigeon-sqlcipher",
    "libsignal-protocol",
    "libsignal-core",
    "libsignal-account-keys",
    "signal-crypto",
    "spqr",
    "pigeon-keys",
    "pigeon-key-protection",
    "pigeon-crypto-primitives",
    "argon2",
    "hkdf",
    "hmac",
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn root_policy() -> PathBuf {
    repository_root().join("deny.toml")
}

/// The policy and the lock as JSON, read with `tomllib`: the `[[bans.deny]]` rows (a `name:*` spec as its name) with
/// their wrappers and the direct parents of that crate in `Cargo.lock`, the `[[bans.features]]` rows, the
/// `[graph]` table and the `[bans]` keys other than the rows.
fn policy() -> Value {
    policy_at(&root_policy(), &repository_root().join("Cargo.lock"))
}

/// [`policy`] for the policy file `policy` over the lock `lock`.
fn policy_at(policy: &Path, lock: &Path) -> Value {
    const SNIPPET: &str = r#"
import json, sys, tomllib
policy = tomllib.load(open(sys.argv[1], "rb"))
lock = tomllib.load(open(sys.argv[2], "rb"))["package"]
bans = policy["bans"]
rows = []
for row in bans.get("deny", []):
    if "wrappers" in row:
        parents = sorted({p["name"] for p in lock if any(d.split(" ")[0] == row["crate"].removesuffix(":*") for d in p.get("dependencies", []))})
        rows.append({"crate": row["crate"].removesuffix(":*"), "wrappers": sorted(row["wrappers"]), "parents": parents})
json.dump({"deny": rows, "features": bans.get("features", []), "graph": policy.get("graph", {}),
           "bans": {k: v for k, v in bans.items() if k not in ("deny", "features")}}, sys.stdout)
"#;
    let output = Command::new("python3")
        .args(["-I", "-B", "-c", SNIPPET])
        .arg(policy)
        .arg(lock)
        .output()
        .expect("run python3");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the policy as JSON")
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|item| item.as_str().expect("a string").to_owned())
        .collect()
}

/// `(crate, wrappers)` of the rows of [`WRAPPED_CRATES`].
fn wrapper_rows() -> Vec<(String, Vec<String>)> {
    let rows: Vec<(String, Vec<String>)> = policy()["deny"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|row| WRAPPED_CRATES.contains(&row["crate"].as_str().expect("crate")))
        .map(|row| {
            (
                row["crate"].as_str().expect("crate").to_owned(),
                strings(&row["wrappers"]),
            )
        })
        .collect();
    let named: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        named.len(),
        WRAPPED_CRATES.len(),
        "a row of WRAPPED_CRATES is missing from deny.toml, or listed twice: {named:?}"
    );
    rows
}

/// A scratch workspace under the system temp directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("td-deny-deps-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }

    /// A library crate `name` at `version`, with `[features]` and `[dependencies]` text and any
    /// extra tables.
    fn krate(&self, name: &str, version: &str, body: &str) {
        let directory = self.0.join(name);
        fs::create_dir_all(directory.join("src")).expect("create crate directory");
        fs::write(directory.join("src/lib.rs"), "").expect("write lib.rs");
        let manifest = format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\nlicense = \"AGPL-3.0-only\"\npublish = false\n\n[workspace]\n\n{body}\n"
        );
        fs::write(directory.join("Cargo.toml"), manifest).expect("write Cargo.toml");
    }

    /// `cargo deny check bans` for crate `name` under `policy` without its closed `[bans] allow` list
    /// (the stubs of these tests are not in it; `policy_without_allow.rs`).
    fn check_bans(&self, name: &str, policy: &Path) -> Output {
        let stripped = policy_without_allow::without_allow(policy);
        self.deny_bans(name, stripped.path())
    }

    /// `cargo deny check bans` for crate `name` under exactly `policy`.
    fn deny_bans(&self, name: &str, policy: &Path) -> Output {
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

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn dependency(name: &str) -> String {
    format!("{name} = {{ path = \"../{name}\" }}")
}

fn is_banned(report: &str, package: &str) -> bool {
    report.contains(&format!("crate '{package} = 0.0.0' is explicitly banned"))
}

#[test]
fn every_wrappers_list_is_the_exact_set_of_parents_in_the_lock() {
    // A listed parent that left the lock is a stale wrapper (cargo-deny only warns: `unused-wrapper`),
    // and a parent of the lock that is not listed fails cargo-deny itself.
    for row in policy()["deny"].as_array().expect("rows") {
        let name = row["crate"].as_str().expect("crate");
        if !WRAPPED_CRATES.contains(&name) {
            continue;
        }
        assert_eq!(
            strings(&row["wrappers"]),
            strings(&row["parents"]),
            "the wrappers of `{name}` in deny.toml are not the direct parents of `{name}` in Cargo.lock"
        );
    }
}

/// The lines of a `[features]` table that declare each feature empty.
fn feature_lines<'a>(features: impl Iterator<Item = &'a String>) -> String {
    features
        .map(|feature| ["\"", feature, "\" = []\n"].concat())
        .collect()
}

/// A dependency line on `name` that enables exactly the features its unversioned `[[bans.features]]`
/// row allows (none when it has no such row), and those features as `[features]` lines.
fn exact_features(name: &str) -> (String, String) {
    let features: Vec<String> = feature_rows()
        .into_iter()
        .filter(|(crate_name, version, _)| crate_name == name && version == "0.0.0")
        .flat_map(|(_, _, allowed)| allowed)
        .collect();
    let declared = feature_lines(features.iter());
    let enabled = features
        .iter()
        .map(|feature| format!("\"{feature}\""))
        .collect::<Vec<_>>()
        .join(", ");
    (
        declared,
        format!("{name} = {{ path = \"../{name}\", features = [{enabled}] }}\n"),
    )
}

#[test]
fn a_listed_parent_passes_and_any_other_parent_fails_for_every_wrapped_crate() {
    let policy_file = root_policy();
    let rows = wrapper_rows();
    for (package, wrappers) in &rows {
        // Positive control: `ours -> ... -> package` along the first listed parent of each row that
        // is itself wrapped (`aws-lc-sys` below `aws-lc-rs` below `quinn-proto`) is the tree today.
        // A wrapper that is the crate itself (a self dev-dependency, ADR 0004 section 9) is no parent
        // to climb to.
        let mut chain = vec![package.clone()];
        while let Some((_, parents)) = rows
            .iter()
            .find(|(name, _)| name == chain.last().expect("a chain"))
        {
            let above = parents
                .iter()
                .find(|parent| *parent != chain.last().expect("a chain"))
                .expect("a parent other than the crate itself");
            chain.push(above.clone());
        }
        let allowed = Scratch::new(&format!("allowed-{package}"));
        for (index, name) in chain.iter().enumerate() {
            let (declared, _) = exact_features(name);
            let below = index
                .checked_sub(1)
                .map(|below| exact_features(&chain[below]).1)
                .unwrap_or_default();
            allowed.krate(
                name,
                "0.0.0",
                &format!("[features]\n{declared}\n[dependencies]\n{below}"),
            );
        }
        let top = chain.last().expect("a chain");
        allowed.krate(
            "ours",
            "0.0.0",
            &format!("[dependencies]\n{}", exact_features(top).1),
        );
        let output = allowed.check_bans("ours", &policy_file);
        assert!(
            output.status.success(),
            "the harness rejects the allowed tree of {package} ({chain:?}):\n{}",
            text(&output)
        );
        assert!(!wrappers.is_empty(), "{package}: no wrappers");
        // Negative control: a parent that is not listed is refused with the ban text, as a plain
        // crate and as a stub member of ours.
        for parent in ["somewhere-else", "pigeon-core"] {
            let refused = Scratch::new(&format!("refused-{package}-{parent}"));
            let (declared, enabled) = exact_features(package);
            refused.krate(package, "0.0.0", &format!("[features]\n{declared}"));
            refused.krate(parent, "0.0.0", &format!("[dependencies]\n{enabled}"));
            let output = refused.check_bans(parent, &policy_file);
            let report = text(&output);
            assert!(
                !output.status.success(),
                "{parent} -> {package} passed:\n{report}"
            );
            assert!(
                is_banned(&report, package),
                "{parent} -> {package}:\n{report}"
            );
        }
    }
}

/// The crates of the random-source rows: the OS source and the two generator crates (ADR 0013
/// sections 3.1 and 3.8).
const RANDOM_CRATES: &[&str] = &["getrandom", "rand", "rand_core"];

/// The members each random-source row may list, exactly: `pigeon-crypto` holds the one draw path
/// (ADR 0013 section 3.5) and so names the OS source; the primitive layer `pigeon-crypto-primitives`
/// holds the one OS draw (`random::fill`) and names `rand`; the key adapter `pigeon-keys` names `rand`
/// only, for the generator traits that libsignal's signatures take (it draws nothing itself); no
/// member names `rand_core`.
const RANDOM_ROW_MEMBERS: &[(&str, &[&str])] = &[
    ("getrandom", &["pigeon-crypto"]),
    (
        "rand",
        &["pigeon-crypto", "pigeon-crypto-primitives", "pigeon-keys"],
    ),
    ("rand_core", &[]),
];

#[test]
fn every_listed_parent_of_a_random_row_passes_and_only_crypto_and_the_key_adapter_are_members() {
    let policy_file = root_policy();
    let rows = wrapper_rows();
    for (package, wrappers) in rows
        .iter()
        .filter(|(name, _)| RANDOM_CRATES.contains(&name.as_str()))
    {
        let members: Vec<&str> = wrappers
            .iter()
            .map(String::as_str)
            .filter(|name| name.starts_with("pigeon-"))
            .collect();
        let allowed = RANDOM_ROW_MEMBERS
            .iter()
            .find(|(row, _)| *row == package.as_str())
            .map_or_else(
                || panic!("`{package}` has no entry in RANDOM_ROW_MEMBERS"),
                |(_, members)| *members,
            );
        assert_eq!(
            members, allowed,
            "the members of the `{package}` row are not exactly the allowed ones"
        );
        for parent in wrappers {
            let scratch = Scratch::new(&format!("{package}-{parent}"));
            scratch.krate(package, "0.0.0", "");
            scratch.krate(
                parent,
                "0.0.0",
                &format!("[dependencies]\n{}\n", dependency(package)),
            );
            let output = scratch.check_bans(parent, &policy_file);
            assert!(
                output.status.success(),
                "{parent} -> {package}:\n{}",
                text(&output)
            );
        }
    }
}

#[test]
fn a_random_libsignal_or_adapter_edge_is_refused_in_every_kind_target_optional_and_renamed_form() {
    // Wrappers count every edge kind under the root `[graph]`, so the edge cannot be hidden in a
    // build, dev, target-specific, optional or renamed entry of a member that may not name it. A
    // workspace-inherited entry needs no case: cargo metadata resolves it before cargo-deny reads
    // the graph. For the libsignal rows this is S1 to S5 (`pigeon-crypto` is refused) and S0 (the
    // listed parent passes).
    let policy_file = root_policy();
    let rows = wrapper_rows();
    for (package, wrappers) in rows.iter().filter(|(name, _)| {
        RANDOM_CRATES.contains(&name.as_str())
            || LIBSIGNAL_CRATES.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "pigeon-keys" | "pigeon-crypto-primitives" | "argon2" | "hkdf" | "hmac"
            )
    }) {
        let dep = format!("{package} = {{ path = \"../{package}\" }}\n");
        let planted = [
            ("normal", format!("[dependencies]\n{dep}")),
            ("dev", format!("[dev-dependencies]\n{dep}")),
            ("build", format!("[build-dependencies]\n{dep}")),
            (
                "target-specific",
                format!("[target.'cfg(windows)'.dependencies]\n{dep}"),
            ),
            (
                "optional behind a feature",
                format!(
                    "[features]\nrandom = [\"dep:{package}\"]\n\n[dependencies]\n{package} = {{ path = \"../{package}\", optional = true }}\n"
                ),
            ),
            (
                "renamed",
                format!(
                    "[dependencies]\nr = {{ package = \"{package}\", path = \"../{package}\" }}\n"
                ),
            ),
        ];
        let refused = ["pigeon-core", "pigeon-crypto", "pigeon-keys"]
            .into_iter()
            .filter(|member| !wrappers.iter().any(|name| name == member) && member != package);
        for member in refused {
            for (name, body) in &planted {
                let slug = name.replace(' ', "-");
                let scratch = Scratch::new(&format!("planted-{package}-{member}-{slug}"));
                scratch.krate(package, "0.0.0", "");
                scratch.krate(member, "0.0.0", body);
                let output = scratch.check_bans(member, &policy_file);
                let report = text(&output);
                assert!(
                    !output.status.success(),
                    "{package}: the {name} edge of {member} passed:\n{report}"
                );
                assert!(is_banned(&report, package), "{package} {name}:\n{report}");
            }
        }
        // The same edge in a listed parent passes in every one of those forms: the row bans the
        // name below other crates, not the form (`rand_core`, `libsignal-core` and `spqr` have no
        // member parent, so their green control is their first listed third-party parent).
        let parent = wrappers
            .iter()
            .find(|name| name.starts_with("pigeon-"))
            .unwrap_or(&wrappers[0])
            .as_str();
        for (name, body) in &planted {
            let slug = name.replace(' ', "-");
            let scratch = Scratch::new(&format!("listed-{package}-{slug}"));
            scratch.krate(package, "0.0.0", "");
            scratch.krate(parent, "0.0.0", body);
            let output = scratch.check_bans(parent, &policy_file);
            assert!(
                output.status.success(),
                "{package} {name} in {parent}:\n{}",
                text(&output)
            );
        }
    }
}

#[test]
fn narrowing_the_graph_hides_the_edge_so_the_graph_settings_are_pinned() {
    // Negative control of the controls above: with `all-features` off the optional edge passes, with
    // a `targets` list the target-specific one does, and with `exclude-dev` the dev edge does. This is why the graph table of the root
    // policy may not change (the test after this one pins it).
    let narrowed = Scratch::new("narrowed-policy");
    let source = fs::read_to_string(root_policy()).expect("read deny.toml");
    assert!(source.contains("all-features = true"));
    let without_all_features = source.replace("all-features = true", "all-features = false");
    let with_targets = source.replace(
        "all-features = true",
        "all-features = true\ntargets = [\"x86_64-unknown-linux-gnu\"]",
    );
    let with_exclude_dev = source.replace(
        "all-features = true",
        "all-features = true\nexclude-dev = true",
    );
    let cases = [
        (
            "dev",
            "[dev-dependencies]\ngetrandom = { path = \"../getrandom\" }\n",
            with_exclude_dev,
        ),
        (
            "optional",
            "[features]\nrandom = [\"dep:getrandom\"]\n\n[dependencies]\ngetrandom = { path = \"../getrandom\", optional = true }\n",
            without_all_features,
        ),
        (
            "target-specific",
            "[target.'cfg(windows)'.dependencies]\ngetrandom = { path = \"../getrandom\" }\n",
            with_targets,
        ),
    ];
    for (name, body, policy_text) in cases {
        let policy_file = narrowed.0.join(format!("{name}.toml"));
        fs::write(&policy_file, policy_text).expect("write the narrowed policy");
        let scratch = Scratch::new(&format!("narrowed-{name}"));
        scratch.krate("getrandom", "0.0.0", "");
        scratch.krate("pigeon-core", "0.0.0", body);
        let output = scratch.check_bans("pigeon-core", &policy_file);
        assert!(
            output.status.success(),
            "the {name} edge is still refused under a narrowed graph, so the control proves nothing:\n{}",
            text(&output)
        );
    }
}

#[test]
fn the_graph_and_bans_settings_that_the_controls_rely_on_do_not_narrow() {
    let policy = policy();
    let graph = policy["graph"].as_object().expect("the graph table");
    assert_eq!(graph.get("all-features"), Some(&Value::Bool(true)));
    for key in [
        "targets",
        "exclude",
        "exclude-dev",
        "features",
        "no-default-features",
    ] {
        assert!(
            !graph.contains_key(key),
            "[graph] sets `{key}`: the controls no longer see every edge"
        );
    }
    let bans = policy["bans"].as_object().expect("the bans table");
    for key in ["skip-tree", "allow-workspace"] {
        assert!(
            !bans.contains_key(key),
            "[bans] sets `{key}`: a member or a subtree is no longer checked"
        );
    }
}

/// The crates with a `[[bans.features]]` row tested here (the ML-DSA row: `tests/deny_ml_dsa_bans.rs`).
const FEATURE_CRATES: &[&str] = &["getrandom", "rusqlite", "libsqlite3-sys", "ed25519-dalek"];

/// `(crate, version, allowed features)` of the `[[bans.features]]` rows of [`FEATURE_CRATES`]; a
/// row with no version applies to every version, and its stub is 0.0.0.
fn feature_rows() -> Vec<(String, String, Vec<String>)> {
    policy()["features"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|row| {
            let spec = row["crate"].as_str().expect("crate");
            FEATURE_CRATES.contains(&spec.split_once('@').map_or(spec, |(name, _)| name))
        })
        .map(|row| {
            let spec = row["crate"].as_str().expect("crate");
            let (name, version) = spec.split_once('@').unwrap_or((spec, "0.0.0"));
            assert_eq!(
                row["exact"],
                Value::Bool(true),
                "{spec}: a feature row must be exact"
            );
            let version = if version.matches('.').count() == 1 {
                format!("{version}.0")
            } else {
                version.to_owned()
            };
            (name.to_owned(), version, strings(&row["allow"]))
        })
        .collect()
}

#[test]
fn a_feature_outside_a_row_or_a_missing_one_fails_and_the_exact_set_passes() {
    let policy_file = root_policy();
    let rows = feature_rows();
    let names: Vec<&str> = rows.iter().map(|(name, _, _)| name.as_str()).collect();
    for expected in ["getrandom", "rusqlite", "libsqlite3-sys", "ed25519-dalek"] {
        assert!(
            names.contains(&expected),
            "no [[bans.features]] row for {expected}: {names:?}"
        );
    }
    for (name, version, allowed) in rows {
        assert!(
            name != "ed25519-dalek" || allowed.iter().any(|f| f == "zeroize"),
            "ADR 0031 V3"
        );
        // A parent that the wrappers row allows and that no ban names itself, so only the
        // feature set is under test (`pigeon-sqlcipher` is banned outside `pigeon-store`).
        let parent = match name.as_str() {
            "getrandom" => "pigeon-crypto",
            _ => "pigeon-node",
        };
        let run = |label: &str, features: &[String]| {
            let scratch = Scratch::new(&format!("features-{name}-{version}-{label}"));
            let declared = feature_lines(
                allowed
                    .iter()
                    .chain(features.iter().filter(|feature| !allowed.contains(feature))),
            );
            scratch.krate(&name, &version, &format!("[features]\n{declared}"));
            let enabled = features
                .iter()
                .map(|feature| format!("\"{feature}\""))
                .collect::<Vec<_>>()
                .join(", ");
            scratch.krate(
                parent,
                "0.0.0",
                &format!(
                    "[dependencies]\n{name} = {{ path = \"../{name}\", features = [{enabled}] }}\n"
                ),
            );
            let output = scratch.check_bans(parent, &policy_file);
            (output.status.success(), text(&output))
        };
        let (passed, report) = run("exact", &allowed);
        assert!(
            passed,
            "{name}@{version}: the exact set is refused:\n{report}"
        );
        let mut with_extra = allowed.clone();
        with_extra.push("custom".to_owned());
        let (passed, report) = run("extra", &with_extra);
        assert!(
            !passed,
            "{name}@{version}: a feature outside the row passed:\n{report}"
        );
        assert!(report.contains("custom"), "{name}@{version}:\n{report}");
        let missing: Vec<String> = allowed.iter().skip(1).cloned().collect();
        let (passed, report) = run("missing", &missing);
        assert!(
            !passed,
            "{name}@{version}: a set that is not the exact one passed:\n{report}"
        );
    }
}

/// The planted policy of the closed-list controls: the settings of the root policy that matter here and an
/// `allow` list of `rows` (each the inside of one inline table, `name = ".." , version = "=.."`).
fn planted_policy(scratch: &Scratch, file: &str, rows: &[&str]) -> PathBuf {
    let rows: String = rows
        .iter()
        .map(|row| ["    { ", row, " },\n"].concat())
        .collect();
    let path = scratch.0.join(file);
    fs::write(
        &path,
        format!(
            "[graph]\nall-features = true\n\n[bans]\nmultiple-versions = \"allow\"\nwildcards = \"deny\"\nallow-wildcard-paths = true\nallow = [\n{rows}]\n"
        ),
    )
    .expect("write the planted policy");
    path
}

const OURS: &str = "name = \"ours\"";
const FOO: &str = "name = \"foo\", version = \"=1.0.0\"";
const BAR: &str = "name = \"bar\", version = \"=2.0.0\"";

/// `ours` (a member) depends on `foo` and `bar`; `foo` is locked at `foo_version`.
fn planted_graph(name: &str, foo_version: &str) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.krate("foo", foo_version, "");
    scratch.krate("bar", "2.0.0", "");
    scratch.krate(
        "ours",
        "0.0.0",
        "[dependencies]\nfoo = { path = \"../foo\" }\nbar = { path = \"../bar\" }\n",
    );
    scratch
}

#[test]
fn the_closed_allow_list_passes_the_listed_graph_and_refuses_each_deviation() {
    // Positive control: every package of the graph is a row (the member by name, the others pinned `=x.y.z`).
    let green = planted_graph("allow-green", "1.0.0");
    let all = planted_policy(&green, "all.toml", &[OURS, FOO, BAR]);
    let output = green.deny_bans("ours", &all);
    assert!(
        output.status.success(),
        "the listed graph is refused:\n{}",
        text(&output)
    );
    // Control 1: a package that is not in the list.
    let without_bar = planted_policy(&green, "no-bar.toml", &[OURS, FOO]);
    let output = green.deny_bans("ours", &without_bar);
    assert!(!output.status.success(), "an unlisted package passed");
    assert!(
        text(&output).contains("crate 'bar = 2.0.0' is not explicitly allowed"),
        "{}",
        text(&output)
    );
    // The workspace member needs a row too: a non-empty list denies it by name.
    let without_member = planted_policy(&green, "no-member.toml", &[FOO, BAR]);
    let output = green.deny_bans("ours", &without_member);
    assert!(
        !output.status.success(),
        "an unlisted workspace member passed"
    );
    assert!(
        text(&output).contains("crate 'ours = 0.0.0' is not explicitly allowed"),
        "{}",
        text(&output)
    );
    // Control 2: the same name at another version (the list pins `=1.0.0`, the lock says 1.0.1).
    let bumped = planted_graph("allow-bumped", "1.0.1");
    let pinned = planted_policy(&bumped, "pinned.toml", &[OURS, FOO, BAR]);
    let output = bumped.deny_bans("ours", &pinned);
    assert!(
        !output.status.success(),
        "another version of a listed package passed"
    );
    assert!(
        text(&output).contains("crate 'foo = 1.0.1' is not explicitly allowed"),
        "{}",
        text(&output)
    );
}

#[test]
fn a_ban_row_still_fires_on_a_package_that_the_closed_allow_list_also_names() {
    // 14 packages of the real graph are in the allow list and in a `[[bans.deny]]` row (`getrandom`, `ring`,
    // `rusqlite`, `libp2p`, ...): the list is no way around a row. `foo` is listed and banned except under the
    // wrapper `somebody-else`; `ours` is not that wrapper, so the ban must fire.
    let scratch = planted_graph("allow-and-deny", "1.0.0");
    let policy = planted_policy(&scratch, "both.toml", &[OURS, FOO, BAR]);
    let mut banned = fs::read_to_string(&policy).expect("read the planted policy");
    banned.push_str("\n[[bans.deny]]\ncrate = \"foo\"\nwrappers = [\"somebody-else\"]\n");
    fs::write(&policy, banned).expect("write the planted policy");
    let output = scratch.deny_bans("ours", &policy);
    assert!(
        !output.status.success(),
        "a listed package under a ban row passed:\n{}",
        text(&output)
    );
    assert!(text(&output).contains("foo"), "{}", text(&output));
    // The same policy with the right wrapper passes: the ban row is what failed it, not the list.
    let wrapped = fs::read_to_string(&policy)
        .expect("read")
        .replace("somebody-else", "ours");
    fs::write(&policy, wrapped).expect("write");
    let output = scratch.deny_bans("ours", &policy);
    assert!(
        output.status.success(),
        "the wrapped package is refused:\n{}",
        text(&output)
    );
}

/// The real `deny.toml` over the real lock, with the allow list edited by `edit`; `None` when the edit is the
/// identity (the positive control).
fn real_graph_with(edit: impl Fn(&str) -> String) -> Output {
    let scratch = Scratch::new("allow-real");
    let policy = scratch.0.join("deny.toml");
    let source = fs::read_to_string(root_policy()).expect("read deny.toml");
    fs::write(&policy, edit(&source)).expect("write the edited policy");
    Command::new("cargo")
        .args(["deny", "--offline", "--locked", "--manifest-path"])
        .arg(repository_root().join("Cargo.toml"))
        .arg("--config")
        .arg(&policy)
        .args(["check", "bans"])
        .output()
        .expect("cargo-deny is part of the ./dev image; run this test through ./dev")
}

#[test]
fn the_real_allow_list_passes_the_current_lock_and_each_edit_of_it_is_refused() {
    let output = real_graph_with(str::to_owned);
    assert!(
        output.status.success(),
        "the current lock is refused:\n{}",
        text(&output)
    );
    // An unlisted package: the first external row is dropped.
    let output = real_graph_with(|source| {
        let row = source
            .lines()
            .find(|line| line.starts_with("    { name = \"") && line.contains("version = \"="))
            .expect("a pinned row");
        source.replacen(&format!("{row}\n"), "", 1)
    });
    assert!(
        !output.status.success(),
        "a package missing from the list passed"
    );
    assert!(
        text(&output).contains("is not explicitly allowed"),
        "{}",
        text(&output)
    );
    // A row that pins a version the lock does not hold: the locked one is not allowed any more.
    let output = real_graph_with(|source| {
        let row = source
            .lines()
            .find(|line| line.starts_with("    { name = \"") && line.contains("version = \"="))
            .expect("a pinned row");
        let start = row.find("version = \"=").expect("a pin") + "version = \"=".len();
        let end = start + row[start..].find('"').expect("the end of the pin");
        source.replacen(
            row,
            &format!("{}999.999.999{}", &row[..start], &row[end..]),
            1,
        )
    });
    assert!(
        !output.status.success(),
        "a pin at an unlocked version passed"
    );
    assert!(
        text(&output).contains("is not explicitly allowed"),
        "{}",
        text(&output)
    );
}

#[test]
fn stripping_the_allow_list_keeps_every_other_row_and_refuses_a_policy_without_one() {
    let source = "[licenses]\nallow = [\n    \"MIT\",\n]\n\n[bans]\nwildcards = \"deny\"\nallow = [\n    { name = \"a\" },\n]\n\n[[bans.deny]]\ncrate = \"x\"\n";
    let stripped = policy_without_allow::strip_bans_allow(source);
    assert!(
        stripped.contains("allow = [\n    \"MIT\",\n]"),
        "the licence list went: {stripped}"
    );
    assert!(
        stripped.contains("wildcards = \"deny\"") && stripped.contains("crate = \"x\""),
        "{stripped}"
    );
    assert!(
        !stripped.contains("{ name = \"a\" }"),
        "the bans list stayed: {stripped}"
    );
    let refused = std::panic::catch_unwind(|| {
        policy_without_allow::strip_bans_allow("[bans]\nwildcards = \"deny\"\n")
    });
    assert!(
        refused.is_err(),
        "a policy with no list was stripped without a complaint"
    );
}

/// The five libsignal packages (ADR 0004): of the members only the key adapter `pigeon-keys` may
/// depend on them, and only `pigeon-crypto` may depend on the adapter.
const LIBSIGNAL_CRATES: &[&str] = &[
    "libsignal-protocol",
    "libsignal-core",
    "libsignal-account-keys",
    "signal-crypto",
    "spqr",
];

/// One `[[bans.deny]]` row of [`policy_at`]: crate, wrappers and the crate's parents in the lock.
type Row = (String, Vec<String>, Vec<String>);

/// The libsignal and adapter rows of a policy read by [`policy_at`].
fn adapter_rows(policy: &Value) -> Vec<Row> {
    policy["deny"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| {
            (
                row["crate"].as_str().expect("crate").to_owned(),
                strings(&row["wrappers"]),
                strings(&row["parents"]),
            )
        })
        .filter(|(name, _, _)| LIBSIGNAL_CRATES.contains(&name.as_str()) || name == "pigeon-keys")
        .collect()
}

#[test]
fn the_libsignal_rows_name_only_the_adapter_and_only_crypto_names_the_adapter() {
    let rows = adapter_rows(&policy());
    assert_eq!(
        rows.len(),
        LIBSIGNAL_CRATES.len() + 1,
        "a row is missing: {rows:?}"
    );
    for (name, wrappers, _) in &rows {
        let members: Vec<&str> = wrappers
            .iter()
            .map(String::as_str)
            .filter(|wrapper| wrapper.starts_with("pigeon-"))
            .collect();
        // `pigeon-keys` is no direct parent of `libsignal-core` or `spqr`: as a wrapper it is unused.
        let expected: &[&str] = match name.as_str() {
            "pigeon-keys" => &["pigeon-crypto", "pigeon-crypto-primitives"],
            "libsignal-core" | "spqr" => &[],
            _ => &["pigeon-keys"],
        };
        assert_eq!(members, expected, "the member wrappers of `{name}`");
    }
}

#[test]
fn the_fuzz_policy_has_the_same_rows_and_they_match_the_fuzz_lock() {
    // The fuzz harness is its own workspace; its graph reaches libsignal through pigeon-crypto.
    let root = repository_root();
    let fuzz = adapter_rows(&policy_at(
        &root.join("fuzz/deny.toml"),
        &root.join("fuzz/Cargo.lock"),
    ));
    assert_eq!(
        fuzz.len(),
        LIBSIGNAL_CRATES.len() + 1,
        "a fuzz row is missing: {fuzz:?}"
    );
    let pairs = |rows: &[Row]| -> Vec<(String, Vec<String>)> {
        rows.iter()
            .map(|(name, wrappers, _)| (name.clone(), wrappers.clone()))
            .collect()
    };
    assert_eq!(
        pairs(&fuzz),
        pairs(&adapter_rows(&policy())),
        "fuzz/deny.toml and deny.toml differ on the libsignal and adapter rows"
    );
    for (name, wrappers, parents) in &fuzz {
        assert_eq!(
            wrappers, parents,
            "fuzz/deny.toml: the wrappers of `{name}` are not its parents in fuzz/Cargo.lock"
        );
    }
}

/// A policy with the graph table of the root policy and only `rows` as `[[bans.deny]]` entries.
fn policy_of_rows(rows: &[(String, Vec<String>)]) -> String {
    let mut text =
        String::from("[graph]\nall-features = true\n\n[bans]\nmultiple-versions = \"allow\"\n");
    for (name, wrappers) in rows {
        let quoted: Vec<String> = wrappers.iter().map(|w| format!("\"{w}\"")).collect();
        write!(
            text,
            "\n[[bans.deny]]\ncrate = \"{name}:*\"\nwrappers = [{}]\n",
            quoted.join(", ")
        )
        .expect("write to a String");
    }
    text
}

/// `cargo deny check -D unused-wrapper bans` over the real lock under exactly `policy`.
fn real_graph_strict(policy: &str) -> Output {
    let scratch = Scratch::new("strict-real");
    let path = scratch.0.join("deny.toml");
    fs::write(&path, policy).expect("write the policy");
    Command::new("cargo")
        .args(["deny", "--offline", "--locked", "--manifest-path"])
        .arg(repository_root().join("Cargo.toml"))
        .arg("--config")
        .arg(&path)
        .args(["check", "-D", "unused-wrapper", "bans"])
        .output()
        .expect("cargo-deny is part of the ./dev image; run this test through ./dev")
}

#[test]
fn the_libsignal_and_adapter_rows_have_no_unused_wrapper_and_a_stale_one_fails() {
    // cargo-deny 0.20 has no configuration level for `unused-wrapper` (it only warns); the CLI flag
    // `-D unused-wrapper` makes it an error, and `-D unmatched-wrapper` is not a code and changes
    // nothing, so the planted stale wrapper is what proves the flag. The run holds the six rows only:
    // other rows of the root policy name lock parents that cargo-deny does not meet in its graph.
    let rows: Vec<(String, Vec<String>)> = adapter_rows(&policy())
        .into_iter()
        .map(|(name, wrappers, _)| (name, wrappers))
        .collect();
    assert_eq!(
        rows.len(),
        LIBSIGNAL_CRATES.len() + 1,
        "a row is missing: {rows:?}"
    );
    let output = real_graph_strict(&policy_of_rows(&rows));
    assert!(
        output.status.success(),
        "a libsignal or adapter row has an unused wrapper:\n{}",
        text(&output)
    );
    let stale: Vec<(String, Vec<String>)> = rows
        .into_iter()
        .map(|(name, mut wrappers)| {
            if name == "pigeon-keys" {
                wrappers.push("pigeon-cli".to_owned());
            }
            (name, wrappers)
        })
        .collect();
    let output = real_graph_strict(&policy_of_rows(&stale));
    let report = text(&output);
    assert!(
        !output.status.success(),
        "a stale wrapper passed:\n{report}"
    );
    assert!(report.contains("unused-wrapper"), "{report}");
}
