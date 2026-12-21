// SPDX-License-Identifier: AGPL-3.0-only
//! Controls of the metadata check (`metadata_check.py`): the dependency-policy rules that
//! cargo-deny cannot hold (spec 2.2; ADR 0004 sections 3, 6, 9, 10 and 11). Every rule has a
//! planted red with its positive pass, run over a fixture copied into a scratch tree that
//! `stub_registry.py` makes resolvable by `cargo metadata --locked --offline` with no network.
//!
//! A case is a fixture, a list of edits and what the check must answer: the exit code (0 pass,
//! 1 violations, 2 malformed input), and, for a failing run, the violations it must name: exactly
//! those (the count of violation lines is compared), so a case cannot pass on a lucky substring.
//! The pure functions have their own controls in `tests/support/metadata_check_units.py`.

mod common;
#[path = "support/stub_tree.rs"]
mod stub_tree;

use std::collections::BTreeSet;
use std::process::Command;
use stub_tree::{Run, Tree, crate_dir};

enum Edit {
    Replace(&'static str, &'static str, &'static str),
    Append(&'static str, &'static str),
    Write(&'static str, &'static str),
}

struct Case {
    name: &'static str,
    base: &'static str,
    edits: &'static [Edit],
    args: &'static [&'static str],
    code: i32,
    /// Text that must appear in the output; for code 1 each is also one violation.
    found: &'static [&'static str],
    /// The violation count when `found` names fewer (0: exactly `found.len()`).
    total: usize,
}

const fn case(
    name: &'static str,
    base: &'static str,
    edits: &'static [Edit],
    code: i32,
    found: &'static [&'static str],
) -> Case {
    Case {
        name,
        base,
        edits,
        args: &[],
        code,
        found,
        total: 0,
    }
}

impl Case {
    const fn args(self, args: &'static [&'static str]) -> Self {
        Self { args, ..self }
    }

    const fn total(self, total: usize) -> Self {
        Self { total, ..self }
    }
}

/// A scratch cargo configuration that is harmless: the check counts the files it reads, and a
/// real tree (`--require-all-members`) must have read at least one.
const HARMLESS_CONFIG: Edit = Edit::Write(".cargo/config.toml", "[term]\nquiet = false\n");

const PROTO: &str = "crates/proto/Cargo.toml";
const EXTRA: &str = "[package]\nname = \"pigeon-extra\"\nversion = \"0.0.0\"\nedition = \"2024\"\n";
const SDK: &str = "crates/sdk/Cargo.toml";
const FORK: &str = "\n[[package]]\nname = \"ssl-fork\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
const CLI: &str = "crates/cli/Cargo.toml";
const WIN32: &str = "crates/win32/Cargo.toml";

fn violation_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.starts_with("metadata check: ["))
        .collect()
}

fn run_case(case: &Case) {
    let tree = Tree::fixture(case.base);
    for edit in case.edits {
        match edit {
            Edit::Replace(file, from, to) => tree.replace(file, from, to),
            Edit::Append(file, text) => tree.append(file, text),
            Edit::Write(file, text) => tree.write(file, text),
        };
    }
    let total = if case.total == 0 {
        case.found.len()
    } else {
        case.total
    };
    assert_answer(case.name, &tree, case.args, case.code, case.found, total);
}

/// The metadata check of `tree` answers `code`, names each of `found` and, for a failing run,
/// exactly `total` violations.
fn assert_answer(
    name: &str,
    tree: &Tree,
    args: &[&str],
    code: i32,
    found: &[impl AsRef<str>],
    total: usize,
) {
    let run = tree.metadata_check(args);
    let text = run
        .text()
        .replace(&tree.root.display().to_string(), "<tree>");
    assert_eq!(run.code, code, "{name}:\n{text}");
    for needle in found.iter().map(AsRef::as_ref) {
        // A needle that starts with `[` is a whole finding (rule tag first); any other is a bare
        // fragment of one (the count of findings below still has to match).
        assert!(
            text.contains(&format!("metadata check: {needle}"))
                || ((code != 1 || !needle.starts_with('[')) && text.contains(needle)),
            "{name}: missing `{needle}` in:\n{text}"
        );
    }
    match code {
        0 => assert!(text.contains("metadata check: OK"), "{name}:\n{text}"),
        1 => {
            assert_eq!(
                violation_lines(&run.stderr).len(),
                total,
                "{name}: the violations are not exactly the ones named:\n{text}"
            );
        }
        _ => assert!(text.contains("metadata check: error"), "{name}:\n{text}"),
    }
}

fn run_cases(cases: &[Case]) {
    let names: Vec<&str> = cases.iter().map(|case| case.name).collect();
    assert_eq!(
        names.iter().collect::<BTreeSet<_>>().len(),
        names.len(),
        "a case name is used twice"
    );
    for case in cases {
        run_case(case);
    }
}

// ---- M1, M2: direction and dev-only edges (spec 2.2, ADR 0004 sections 3 and 9) ------------

#[test]
fn direction_edges_against_the_graph_fail() {
    run_cases(&[
        case(
            "bad-direction",
            "bad-direction",
            &[],
            1,
            &[
                "[direction] pigeon-core: depends on pigeon-store (normal)",
                "[direction] pigeon-crypto: depends on pigeon-core (normal)",
                "[direction] pigeon-node: depends on pigeon-sdk (dev)",
            ],
        ),
        case(
            "platform stays a leaf and core never names platform",
            "bad-platform-edges",
            &[],
            1,
            &[
                "[direction] pigeon-core: depends on pigeon-platform (normal)",
                "[direction] pigeon-platform: depends on pigeon-proto (normal)",
                "[direction] pigeon-platform: depends on pigeon-crypto (dev)",
            ],
        ),
        case(
            "image stays a leaf and only core names it",
            "bad-image-edges",
            &[],
            1,
            &[
                "[direction] pigeon-node: depends on pigeon-image (normal)",
                "[direction] pigeon-image: depends on pigeon-platform (normal)",
                "[direction] pigeon-image: depends on pigeon-proto (normal)",
                "[direction] pigeon-image: depends on pigeon-core (dev)",
            ],
        ),
        case(
            "win32 stays a leaf and only platform names it",
            "bad-win32-edges",
            &[],
            1,
            &[
                "[direction] pigeon-crypto: depends on pigeon-win32 (normal)",
                "[direction] pigeon-cli: depends on pigeon-win32 (normal)",
                "[direction] pigeon-win32: depends on pigeon-proto (normal)",
                "[direction] pigeon-win32: depends on pigeon-platform (dev)",
            ],
        ),
        case(
            "new-device names no store and no platform, and only sdk names it",
            "bad-new-device-edges",
            &[],
            1,
            &[
                "[direction] pigeon-new-device: depends on pigeon-store (normal)",
                "[direction] pigeon-new-device: depends on pigeon-platform (normal)",
                "[direction] pigeon-new-device: depends on pigeon-platform (dev)",
                "[direction] pigeon-node: depends on pigeon-new-device (normal)",
            ],
        ),
    ]);
}

#[test]
fn direction_edges_by_other_spelling_and_by_path_fail() {
    run_cases(&[
        case(
            "a renamed internal edge",
            "pass",
            &[Edit::Append(
                PROTO,
                "w = { package = \"pigeon-win32\", path = \"../win32\" }",
            )],
            1,
            &["[direction] pigeon-proto: depends on pigeon-win32 (normal)"],
        ),
        case(
            "the edge as a build dependency",
            "pass",
            &[Edit::Append(
                PROTO,
                "\n[build-dependencies]\npigeon-win32 = { path = \"../win32\" }",
            )],
            1,
            &["[direction] pigeon-proto: depends on pigeon-win32 (build)"],
        ),
        case(
            "the edge as a target-specific dependency",
            "pass",
            &[Edit::Append(
                PROTO,
                "\n[target.'cfg(unix)'.dependencies]\npigeon-win32 = { path = \"../win32\" }",
            )],
            1,
            &[
                "[direction] pigeon-proto: depends on pigeon-win32 (normal)",
                "[platform-cfg] pigeon-proto: Cargo.toml: target-specific dependency pigeon-win32",
            ],
        ),
        case(
            "an unknown pigeon-* path crate",
            "pass",
            &[
                Edit::Write("crates/extra/Cargo.toml", EXTRA),
                Edit::Write("crates/extra/src/lib.rs", ""),
                // Cargo makes a path dependency below the workspace root a member unless excluded.
                Edit::Replace(
                    "Cargo.toml",
                    "members = [",
                    "exclude = [\"crates/extra\"]\nmembers = [",
                ),
                Edit::Append(PROTO, "pigeon-extra = { path = \"../extra\" }"),
            ],
            1,
            &[
                "[direction] pigeon-proto: depends on pigeon-extra (normal)",
                "[path-dep] pigeon-proto: path dependency on pigeon-extra (normal)",
                "[local-package] pigeon-extra: Cargo.lock: local package pigeon-extra 0.0.0",
            ],
        ),
        case(
            "the added edges pass",
            "edge-new-device",
            &[],
            0,
            &["6 members"],
        ),
    ]);
}

#[test]
fn the_dev_only_edges_of_adr_0004_section_9_hold() {
    const ADAPTERS: &str = "crates/libp2p-client/Cargo.toml";
    run_cases(&[
        case(
            "the dev-only edges pass as dev dependencies with test-support alone",
            "pass-dev-only-crypto-edges",
            &[],
            0,
            &["3 members"],
        ),
        case(
            "bad-dev-only-crypto-edges",
            "bad-dev-only-crypto-edges",
            &[],
            1,
            &[
                "[direction] pigeon-cli: depends on pigeon-crypto (normal, features []): ADR 0004 section 9",
                "[direction] pigeon-cli: depends on pigeon-crypto (build, features [test-support]): ADR 0004 section 9",
                "[direction] pigeon-cli: depends on pigeon-crypto (dev, features [extra]): ADR 0004 section 9",
                "[direction] pigeon-crypto: depends on pigeon-crypto (dev, features [test-support, extra]): ADR 0004 section 9",
                "[direction] pigeon-crypto: depends on pigeon-crypto (dev, features []): ADR 0004 section 9",
                "[direction] pigeon-sdk: depends on pigeon-sdk (dev, features [test-support, extra]): ADR 0004 section 9",
                "[direction] pigeon-sdk-node: depends on pigeon-crypto (dev), against spec 2.2",
                "[platform-cfg] pigeon-crypto: Cargo.toml: target-specific dependency pigeon-crypto (dev)",
            ],
        ),
        case(
            "the dev-only edge turned into a normal dependency",
            "pass-dev-only-crypto-edges",
            &[Edit::Replace(CLI, "[dev-dependencies]", "[dependencies]")],
            1,
            &[
                "[direction] pigeon-cli: depends on pigeon-crypto (normal, features [test-support]): ADR 0004 section 9",
            ],
        ),
        case(
            "the dev edge with no feature turned into a normal dependency",
            "pass",
            &[Edit::Replace(
                ADAPTERS,
                "# The dev-only edge with no feature of ADR 0004 section 9.\n[dev-dependencies]\n",
                "",
            )],
            1,
            &[
                "[direction] pigeon-libp2p-client: depends on pigeon-store (normal, features []): ADR 0004 section 9",
            ],
        ),
        case(
            "the dev edge with no feature given a feature",
            "pass",
            &[
                Edit::Replace(
                    ADAPTERS,
                    "{ path = \"../store\" }",
                    "{ path = \"../store\", features = [\"extra\"] }",
                ),
                Edit::Append("crates/store/Cargo.toml", "\n[features]\nextra = []"),
            ],
            1,
            &[
                "[direction] pigeon-libp2p-client: depends on pigeon-store (dev, features [extra]): ADR 0004 section 9",
            ],
        ),
        case(
            "an edge from sdk back to the adapters",
            "pass",
            &[Edit::Append(
                SDK,
                "\n[dev-dependencies]\npigeon-libp2p-client = { path = \"../libp2p-client\" }",
            )],
            1,
            &["[direction] pigeon-sdk: depends on pigeon-libp2p-client (dev)"],
        ),
    ]);
}

// ---- the leaves test-support (ADR 0004 section 9) and crypto-base (section 3) ---------------

/// The manifests of the planted `pigeon-test-support`, `pigeon-crypto-base`, `pigeon-fsio`,
/// `pigeon-secret-bus` and `pigeon-sqlcipher`: members with no internal dependency (the two platform
/// leaves have a feature and a target-specific dependency).
const TEST_SUPPORT: &str = "[package]\nname = \"pigeon-test-support\"\nversion = \"0.0.0\"\n\
    edition = \"2024\"\npublish = false\n\n[lints]\nworkspace = true\n";
const CRYPTO_BASE: &str = "[package]\nname = \"pigeon-crypto-base\"\nversion = \"0.0.0\"\n\
    edition = \"2024\"\npublish = false\n\n[lints]\nworkspace = true\n";
/// The key adapter of the `pass` fixture: the workspace lints table of the fixture plus the API forbids.
const KEYS: &str = "[package]\nname = \"pigeon-keys\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
    publish = false\n\n[lib]\ndoctest = false\n\n[lints.rust]\nunsafe_code = \"forbid\"\n\
    unnameable_types = \"forbid\"\nprivate_interfaces = \"forbid\"\nprivate_bounds = \"forbid\"\n\n\
    [lints.clippy]\npedantic = { level = \"warn\", priority = -1 }\ndisallowed_methods = \"deny\"\n\
    disallowed_types = { level = \"deny\", priority = 1 }\npub_use = \"forbid\"\n";
const PRIMITIVES: &str = "[package]\nname = \"pigeon-crypto-primitives\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
    publish = false\n\n[lints.rust]\nunsafe_code = \"forbid\"\n\
    unnameable_types = \"forbid\"\nprivate_interfaces = \"forbid\"\nprivate_bounds = \"forbid\"\n\n\
    [lints.clippy]\npedantic = { level = \"warn\", priority = -1 }\ndisallowed_methods = \"deny\"\n\
    disallowed_types = { level = \"deny\", priority = 1 }\npub_use = \"forbid\"\n";
const FSIO: &str = "[package]\nname = \"pigeon-fsio\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
    publish = false\n[lints]\nworkspace = true\n[features]\ntest-support = []\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"";
const SECRET_BUS: &str = "[package]\nname = \"pigeon-secret-bus\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
    publish = false\n[lints]\nworkspace = true\n[features]\ntest-support = []\n[target.'cfg(target_os = \"linux\")'.dependencies]\nlibc = \"0.2\"";
const SQLCIPHER: &str = "[package]\nname = \"pigeon-sqlcipher\"\nversion = \"0.0.0\"\n\
    edition = \"2024\"\npublish = false\n\n[lints]\nworkspace = true\n";

const KEY_PROTECTION: &str = "[package]\nname = \"pigeon-key-protection\"\nversion = \"0.0.0\"\n\
    edition = \"2024\"\npublish = false\n\n[lints]\nworkspace = true\n";
const KEY_PROTECTION_CHARTER: &str = "[package]\nname = \"pigeon-key-protection-charter\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[lints]\nworkspace = true\n";

/// The metadata check on the `pass` fixture with the leaf `pigeon-<leaf>` as a member whose
/// manifest ends with `extra`, and an edge to it appended under each `(member directory, table)`,
/// answers `code` and names `found` (for code 1, exactly those violations).
fn check_leaf(
    leaf: &str,
    extra: &str,
    edges: &[(&str, &str)],
    code: i32,
    found: &[impl AsRef<str>],
) {
    let tree = Tree::fixture("pass");
    let to = format!("\"apps/client\",\n    \"crates/{leaf}\",\n]");
    tree.replace("Cargo.toml", "\"apps/client\",\n]", &to);
    tree.write(&format!("crates/{leaf}/src/lib.rs"), "");
    let manifest = TEST_SUPPORT.replace("test-support", leaf) + extra;
    tree.write(&format!("crates/{leaf}/Cargo.toml"), &manifest);
    let path = tree.path(&format!("crates/{leaf}")).display().to_string();
    for (member, table) in edges {
        tree.append(
            &format!("{member}/Cargo.toml"),
            &format!("[{table}.pigeon-{leaf}]\npath = {path:?}"),
        );
    }
    assert_answer(leaf, &tree, &[], code, found, found.len());
}

#[test]
fn a_dev_edge_to_test_support_with_no_feature_passes_from_each_consumer() {
    let paths = "crates/cli crates/crypto crates/directory crates/platform crates/sdk \
        crates/store crates/libp2p-client";
    let edges: Vec<_> = paths.split(' ').map(|p| (p, "dev-dependencies")).collect();
    check_leaf("test-support", "", &edges, 0, &["OK - 20 members"]);
}

#[test]
fn a_normal_edge_to_test_support_fails_from_every_member() {
    let manifest = std::fs::read_to_string(crate_dir().join("fixtures/pass/Cargo.toml")).unwrap();
    let members: Vec<&str> = manifest
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
        .collect();
    assert_eq!(
        members.len(),
        19,
        "the members of fixtures/pass:\n{manifest}"
    );
    let refused: Vec<String> = members
        .iter()
        .map(|member| {
            let name = member.rsplit('/').next().unwrap();
            format!("[direction] pigeon-{name}: depends on pigeon-test-support (normal")
        })
        .collect();
    let edges: Vec<(&str, &str)> = members
        .iter()
        .map(|member| (*member, "dependencies"))
        .collect();
    check_leaf("test-support", "", &edges, 1, &refused);
}

#[test]
fn a_build_a_target_specific_or_an_unlisted_dev_edge_to_test_support_fails() {
    let edges = [
        ("crates/sdk", "build-dependencies"),
        ("crates/store", "target.'cfg(unix)'.dev-dependencies"),
        ("crates/core", "dev-dependencies"),
        ("crates/node", "dev-dependencies"),
    ];
    let refused = [
        "[direction] pigeon-sdk: depends on pigeon-test-support (build, features []): ADR 0004 section 9",
        "[direction] pigeon-store: depends on pigeon-test-support (dev, features []): ADR 0004 section 9",
        "[platform-cfg] pigeon-store: Cargo.toml: target-specific dependency pigeon-test-support (dev)",
        "[direction] pigeon-core: depends on pigeon-test-support (dev), against spec 2.2",
        "[direction] pigeon-node: depends on pigeon-test-support (dev), against spec 2.2",
    ];
    check_leaf("test-support", "", &edges, 1, &refused);
}

#[test]
fn the_test_support_and_crypto_base_crates_name_no_cryptographic_library() {
    let signal = "libsignal-protocol = { git = \"https://github.com/signalapp/libsignal\", tag = \"v0.0.0\" }";
    let manifest =
        format!("\n[dependencies]\n{signal}\n[dev-dependencies]\n{signal}\nsha2 = \"0.10\"");
    for leaf in ["test-support", "crypto-base"] {
        let refused = [
            "libsignal-protocol (normal)",
            "libsignal-protocol (dev)",
            "sha2 (dev)",
        ];
        let crypto = refused
            .map(|dep| format!("[crypto] pigeon-{leaf}: depends on cryptographic library {dep}"));
        let adapter = ["libsignal-protocol (normal)", "libsignal-protocol (dev)"]
            .map(|dep| format!("[key-adapter] pigeon-{leaf}: depends on {dep}"));
        let refused: Vec<String> = crypto.into_iter().chain(adapter).collect();
        check_leaf(leaf, &manifest, &[], 1, &refused);
    }
}

#[test]
fn every_added_edge_is_declared_by_its_fixture_as_a_normal_dependency() {
    // Negative control: take the edge out of the table and the check must fire on that fixture, so
    // the fixture declares the edge for real and a pass is never vacuous.
    const SNIPPET: &str = r#"
import sys
sys.path.insert(0, sys.argv[1])
import metadata_check as m
root, crate, dependency = sys.argv[2:5]
m.ALLOWED_EDGES[crate].remove(dependency)
code = m.main(["--root", root])
wanted = f"[direction] {crate}: depends on {dependency} (normal)"
sys.exit(0 if code == 1 and any(line.startswith(wanted) for line in m.violations) else 3)
"#;
    // (crate, dependency, fixture): ADR 0004 section 2 decisions 2 and 3, section 7, section 12, section 14 item 2.
    let added: [(&str, &str, &str); 6] = [
        ("pigeon-crypto", "pigeon-platform", "edge-crypto-platform"),
        ("pigeon-node", "pigeon-platform", "edge-node-platform"),
        ("pigeon-core", "pigeon-image", "edge-core-image"),
        ("pigeon-platform", "pigeon-win32", "edge-platform-win32"),
        ("pigeon-new-device", "pigeon-core", "edge-new-device"),
        ("pigeon-store", "pigeon-core", "edge-store-core"),
    ];
    let on_disk: BTreeSet<String> = common::directory_names(&crate_dir().join("fixtures"))
        .into_iter()
        .filter(|name| name.starts_with("edge-"))
        .collect();
    let listed: BTreeSet<String> = added.iter().map(|edge| edge.2.to_owned()).collect();
    assert_eq!(
        on_disk, listed,
        "fixtures/edge-* and the list of edges differ"
    );
    for (crate_name, dependency, fixture) in added {
        let tree = Tree::fixture(fixture);
        tree.prepare();
        let output = Command::new("python3")
            .args(["-I", "-B", "-c", SNIPPET])
            .arg(crate_dir())
            .arg(&tree.root)
            .args([crate_name, dependency])
            .env("CARGO_HOME", &tree.home)
            .output()
            .expect("run python3");
        assert!(
            output.status.success(),
            "{fixture}: {crate_name} -> {dependency} is not a normal dependency of the fixture, or the check did not fire:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let pass = tree.metadata_check(&[]);
        assert_eq!(pass.code, 0, "{fixture}:\n{}", pass.text());
    }
}

// ---- M3, M4, M5: membership, path dependencies, local packages -------------------------------

#[test]
fn membership_must_match_the_graph() {
    const ROOT: &str = "Cargo.toml";
    const EXTRA: &str = "[package]\nname = \"pigeon-extra\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n";
    run_cases(&[
        case(
            "every crate of spec 2.1 is a member",
            "pass",
            &[
                HARMLESS_CONFIG,
                Edit::Write("crates/test-support/Cargo.toml", TEST_SUPPORT),
                Edit::Write("crates/test-support/src/lib.rs", ""),
                Edit::Write("crates/crypto-base/Cargo.toml", CRYPTO_BASE),
                Edit::Write("crates/crypto-base/src/lib.rs", ""),
                Edit::Write("crates/fsio/Cargo.toml", FSIO),
                Edit::Write("crates/fsio/src/lib.rs", ""),
                Edit::Write("crates/secret-bus/Cargo.toml", SECRET_BUS),
                Edit::Write("crates/secret-bus/src/lib.rs", ""),
                Edit::Write("crates/sqlcipher/Cargo.toml", SQLCIPHER),
                Edit::Write("crates/sqlcipher/src/lib.rs", ""),
                Edit::Write("crates/keys/Cargo.toml", KEYS),
                Edit::Write("crates/keys/src/lib.rs", ""),
                Edit::Write("crates/crypto-primitives/Cargo.toml", PRIMITIVES),
                Edit::Write("crates/crypto-primitives/src/lib.rs", ""),
                Edit::Write("crates/key-protection/Cargo.toml", KEY_PROTECTION),
                Edit::Write("crates/key-protection/src/lib.rs", ""),
                Edit::Write("crates/key-protection-charter/Cargo.toml", KEY_PROTECTION_CHARTER),
                Edit::Write("crates/key-protection-charter/src/lib.rs", ""),
                Edit::Replace(
                    ROOT,
                    "    \"apps/client\",\n]",
                    "    \"apps/client\",\n    \"crates/test-support\",\n    \"crates/crypto-base\",\n    \"crates/fsio\",\n    \"crates/secret-bus\",\n    \"crates/sqlcipher\",\n    \"crates/keys\",\n    \"crates/crypto-primitives\",\n    \"crates/key-protection\",\n    \"crates/key-protection-charter\",\n]",
                ),
            ],
            0,
            &["28 members"],
        )
        .args(&["--require-all-members"]),
        case(
            "bad-platform-cfg has four of the twenty-eight",
            "bad-platform-cfg",
            &[HARMLESS_CONFIG],
            1,
            &[
                "[platform-cfg] pigeon-client",
                "[platform-cfg] pigeon-net",
                "[membership] pigeon-proto: crate of spec 2.1 is not a workspace member",
            ],
        )
        .args(&["--require-all-members"])
        .total(26),
        case(
            "a member with no row in the table",
            "pass",
            &[
                Edit::Write("crates/extra/Cargo.toml", EXTRA),
                Edit::Write("crates/extra/src/lib.rs", ""),
                Edit::Replace(
                    ROOT,
                    "    \"apps/client\",\n]",
                    "    \"apps/client\",\n    \"crates/extra\",\n]",
                ),
            ],
            1,
            &["[membership] pigeon-extra: workspace member is not in the allowed graph"],
        ),
        case(
            "a crate of the table that is not a member",
            "pass",
            &[
                HARMLESS_CONFIG,
                Edit::Replace(ROOT, "    \"crates/sdk-node\",\n", ""),
            ],
            1,
            &["[membership] pigeon-sdk-node: crate of spec 2.1 is not a workspace member"],
        )
        .args(&["--require-all-members"])
        .total(10),
    ]);
}

#[test]
fn path_dependencies_and_local_packages_must_be_members() {
    run_cases(&[
        case(
            "bad-path-dep",
            "bad-path-dep",
            &[],
            1,
            &[
                "[direction] pigeon-sdk: depends on pigeon-spike-s1 (dev)",
                "[path-dep] pigeon-core: path dependency on hash-helper (normal)",
                "[path-dep] pigeon-sdk: path dependency on pigeon-spike-s1 (dev)",
                "[local-package] hash-helper: Cargo.lock: local package hash-helper 0.0.0 (no source)",
                "[local-package] pigeon-spike-s1: Cargo.lock: local package pigeon-spike-s1 0.0.0 (no source)",
            ],
        ),
        case(
            "a patched path crate is a local package",
            "adversarial/patch-path",
            &[],
            1,
            &[
                "[local-package] serde: Cargo.lock: local package serde 1.0.228 (no source) is not a workspace member",
            ],
        ),
        case(
            "a [replace] path entry is a local package",
            "pass",
            &[
                Edit::Write(
                    "vendor/serde/Cargo.toml",
                    "[package]\nname = \"serde\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
                ),
                Edit::Write("vendor/serde/src/lib.rs", ""),
                Edit::Append(
                    "Cargo.toml",
                    "\n[replace]\n\"serde:1.0.0\" = { path = \"vendor/serde\" }",
                ),
            ],
            1,
            &["[local-package] serde: Cargo.lock: local package serde 1.0.0 (no source)"],
        ),
    ]);
}

// ---- M6, M16: cargo configuration of the tree (ADR 0029) --------------------------

#[test]
fn a_cargo_configuration_cannot_replace_a_source_or_swap_the_random_source() {
    // F2 of the hold: a `[source]` replacement keeps the crates.io source ids in the lock while the
    // build compiles local code, so the lock-side rules cannot see it; the configuration is read.
    let replacement = |tree: &Tree| {
        format!(
            "[source.crates-io]\nreplace-with = \"stubs\"\n\n[source.stubs]\ndirectory = \"{}\"\n",
            tree.home.join("stubs").display()
        )
    };
    let flags = "getrandom".to_owned() + "_backend"; // no file of the tree holds the whole token
    let planted: Vec<(&str, String)> = vec![
        ("a source replacement", String::new()),
        (
            "build rustflags",
            format!("[build]\nrustflags = [\"--cfg\", \"{flags}=\\\"custom\\\"\"]\n"),
        ),
        (
            "target rustflags",
            format!(
                "[target.wasm32-unknown-unknown]\nrustflags = [\"--cfg\", \"{flags}=\\\"custom\\\"\"]\n"
            ),
        ),
        (
            "env RUSTFLAGS",
            format!("[env]\nRUSTFLAGS = \"--cfg {flags}=\\\"custom\\\"\"\n"),
        ),
        (
            "a unicode escape",
            "[build]\nrustflags = [\"--cfg\", \"getrandom\\u005fbackend=\\\"custom\\\"\"]\n"
                .to_owned(),
        ),
    ];
    for (name, text) in planted {
        let tree = Tree::fixture("pass");
        let text = if text.is_empty() {
            replacement(&tree)
        } else {
            text
        };
        tree.write(".cargo/config.toml", &text);
        let run = tree.metadata_check(&[]);
        assert_eq!(run.code, 1, "{name}:\n{}", run.text());
        let needle = if name == "a source replacement" {
            "[cargo-config] .cargo/config.toml: sets `source`"
        } else {
            "[cargo-config] .cargo/config.toml: names `getrandom_backend`"
        };
        assert!(run.stderr.contains(needle), "{name}:\n{}", run.text());
        assert_eq!(
            violation_lines(&run.stderr).len(),
            1,
            "{name}:\n{}",
            run.text()
        );
    }
    // The paths override: needs a package of the replaced name and version in the folder.
    let tree = Tree::fixture("pass");
    tree.write(
        "vendor/sha2/Cargo.toml",
        "[package]\nname = \"sha2\"\nversion = \"0.10.0\"\nedition = \"2021\"\n",
    )
    .write("vendor/sha2/src/lib.rs", "")
    .write(".cargo/config.toml", "paths = [\"vendor/sha2\"]\n");
    let run = tree.metadata_check(&[]);
    assert_eq!(run.code, 1, "{}", run.text());
    assert!(
        run.stderr
            .contains("[cargo-config] .cargo/config.toml: sets `paths`"),
        "{}",
        run.text()
    );
}

// ---- M7 to M11, M15: crypto, codec, rand, renames, target dependencies, test harnesses --------

#[test]
fn cryptographic_libraries_outside_the_crypto_crate_fail() {
    const CORE: &str = "crates/core/Cargo.toml";
    run_cases(&[
        case(
            "bad-crypto",
            "bad-crypto",
            &[],
            1,
            &[
                "[crypto] pigeon-core: depends on cryptographic library sha2 (normal)",
                "[crypto] pigeon-core: depends on cryptographic library subtle (normal)",
                "[crypto] pigeon-net: depends on cryptographic library ed25519-dalek (as `dalek`) (normal)",
                "[crypto] pigeon-net: depends on cryptographic library libp2p-noise (normal)",
            ],
        ),
        case(
            "the crypto crate holds its own (the pass fixture)",
            "pass",
            &[],
            0,
            &["19 members"],
        ),
        case(
            "shake and module-lattice",
            "pass",
            &[Edit::Append(
                CORE,
                "shake256 = \"0.1\"\nmodule-lattice = \"0.1\"",
            )],
            1,
            &[
                "[crypto] pigeon-core: depends on cryptographic library shake256 (normal)",
                "[crypto] pigeon-core: depends on cryptographic library module-lattice (normal)",
            ],
        ),
        case(
            "a renamed entry",
            "pass",
            &[Edit::Append(
                CORE,
                "h = { package = \"sha2\", version = \"0.10\" }",
            )],
            1,
            &["[crypto] pigeon-core: depends on cryptographic library sha2 (as `h`) (normal)"],
        ),
        case(
            "an optional entry",
            "pass",
            &[Edit::Append(
                CORE,
                "sha3 = { version = \"0.10\", optional = true }",
            )],
            1,
            &["[crypto] pigeon-core: depends on cryptographic library sha3 (normal)"],
        ),
        case(
            "a target-specific entry",
            "pass",
            &[Edit::Append(
                "crates/net/Cargo.toml",
                "\n[target.'cfg(unix)'.dependencies]\nblake3 = \"1\"",
            )],
            1,
            &[
                "[crypto] pigeon-net: depends on cryptographic library blake3 (normal)",
                "[platform-cfg] pigeon-net: Cargo.toml: target-specific dependency blake3 (normal)",
            ],
        ),
    ]);
}

#[test]
fn codec_libraries_outside_the_image_crate_fail_directly_and_below_another_crate() {
    const THIRD_PARTY: &str = "\n[[package]]\nname = \"thirdparty\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"png\",\n]\n";
    run_cases(&[
        case(
            "bad-codec-dependency",
            "bad-codec-dependency",
            &[],
            1,
            &[
                "[codec-dependency] pigeon-core: depends on image-codec library png (normal)",
                "[codec-dependency] pigeon-node: depends on image-codec library image-webp (dev)",
                "[codec-dependency] pigeon-store: depends on image-codec library flate2 (build)",
            ],
        ),
        case(
            "an alias, a table with package and a renamed workspace key",
            "adversarial/renamed-codec-package",
            &[],
            1,
            &[
                "[codec-dependency] pigeon-core: depends on image-codec library png (as `picture`) (normal)",
                "[codec-dependency] pigeon-net: depends on image-codec library image-webp (as `decoder`) (normal)",
                "[codec-dependency] pigeon-node: depends on image-codec library zune-jpeg (as `thumb`) (normal)",
            ],
        ),
        case(
            "an optional entry, plain, renamed and by prefix pattern",
            "adversarial/optional-codec-dependency",
            &[],
            1,
            &[
                "[codec-dependency] pigeon-core: depends on image-codec library libwebp-sys2 (normal)",
                "[codec-dependency] pigeon-core: depends on image-codec library image (as `bitmap`) (normal)",
                "[codec-dependency] pigeon-node: depends on image-codec library mozjpeg-sys (normal)",
            ],
        ),
        case(
            "target tables of the one crate that may carry cfg",
            "adversarial/target-codec-dependency",
            &[],
            1,
            &[
                "[codec-dependency] pigeon-platform: depends on image-codec library turbojpeg (normal)",
                "[codec-dependency] pigeon-platform: depends on image-codec library webp (normal)",
                "[codec-dependency] pigeon-platform: depends on image-codec library zune-core (dev)",
            ],
        ),
        case(
            "git sources, plain, renamed and pinned by revision",
            "adversarial/git-codec-dependency",
            &[],
            1,
            &[
                "[codec-dependency] pigeon-core: depends on image-codec library lodepng (normal)",
                "[codec-dependency] pigeon-net: depends on image-codec library png (normal)",
                "[codec-dependency] pigeon-node: depends on image-codec library image-webp (as `decoder`) (normal)",
            ],
        ),
        case(
            "names next to the patterns are not codec libraries",
            "pass-codec-lookalikes",
            &[],
            0,
            &["3 members"],
        ),
        case(
            "a codec one level below the image crate passes (the walk never enters a member)",
            "pass",
            &[],
            0,
            &["19 members"],
        ),
        case(
            "a codec two levels below a third-party crate of sdk fails",
            "pass",
            &[
                Edit::Append("Cargo.lock", THIRD_PARTY),
                Edit::Append("crates/sdk/Cargo.toml", "thirdparty = \"1\""),
            ],
            1,
            &[
                "[transitive-codec] pigeon-sdk: Cargo.lock: image-codec library png 0.18.0 is in the dependency closure (pigeon-sdk -> thirdparty -> png)",
            ],
        ),
    ]);
}

#[test]
fn rand_series_and_renames_of_the_crypto_crate_hold() {
    run_cases(&[
        case(
            "the crypto crate naming rand 0.10",
            "bad-crypto-rand",
            &[],
            1,
            &[
                "[crypto-rand] pigeon-crypto: Cargo.toml: depends on rand `^0.10` (normal)",
                "[crypto-rand] pigeon-crypto: Cargo.toml: depends on rand `^0.10.3` (build)",
            ],
        ),
        case(
            "bad-crypto-rename",
            "bad-crypto-rename",
            &[],
            1,
            &[
                "[crypto-rename] pigeon-crypto: Cargo.toml: renames libsignal-protocol as `signal` (normal)",
                "[crypto-rename] pigeon-crypto: Cargo.toml: renames libsignal-protocol as `lp` (build)",
                "[crypto-rename] pigeon-crypto: Cargo.toml: renames rand as `r` (dev)",
                "[crypto-rand] pigeon-crypto: Cargo.toml: depends on rand `^0.10.3` (as `r`) (dev)",
                "[key-adapter] pigeon-crypto: depends on libsignal-protocol (as `signal`) (normal)",
                "[key-adapter] pigeon-crypto: depends on libsignal-protocol (as `lp`) (build)",
            ],
        ),
        case(
            "rand09 and the getrandom renames pass",
            "pass",
            &[Edit::Append(
                "crates/crypto/Cargo.toml",
                "getrandom02 = { package = \"getrandom\", version = \"0.2\" }\ngetrandom03 = { package = \"getrandom\", version = \"0.3\" }\ngetrandom04 = { package = \"getrandom\", version = \"0.4\" }",
            )],
            0,
            &["19 members"],
        ),
    ]);
}

#[test]
fn target_specific_dependencies_stay_in_the_platform_crates() {
    run_cases(&[
        case(
            "bad-platform-cfg",
            "bad-platform-cfg",
            &[],
            1,
            &[
                "[platform-cfg] pigeon-client: Cargo.toml: target-specific dependency winapi (normal) under [target.'cfg(windows)']",
                "[platform-cfg] pigeon-net: Cargo.toml: target-specific dependency nix (normal) under [target.'cfg(target_os = \"linux\")']",
            ],
        ),
        case(
            "platform and win32 may (the pass fixture)",
            "pass",
            &[],
            0,
            &["19 members"],
        ),
    ]);
}

#[test]
fn test_harnesses_are_dev_dependencies_only() {
    const CORE: &str = "crates/core/Cargo.toml";
    run_cases(&[
        case(
            "wasm-bindgen-test under [dependencies]",
            "pass",
            &[Edit::Append(CORE, "wasm-bindgen-test = \"0.3\"")],
            1,
            &["[test-harness] pigeon-core: depends on test harness wasm-bindgen-test (normal)"],
        ),
        case(
            "trybuild under [build-dependencies]",
            "pass",
            &[Edit::Append(
                CORE,
                "\n[build-dependencies]\ntrybuild = \"1\"",
            )],
            1,
            &["[test-harness] pigeon-core: depends on test harness trybuild (build)"],
        ),
        case(
            "proptest, trybuild and wasm-bindgen-test under [dev-dependencies]",
            "pass",
            &[Edit::Append(
                CORE,
                "\n[dev-dependencies]\nproptest = \"1\"\ntrybuild = \"1\"\nwasm-bindgen-test = \"0.3\"",
            )],
            0,
            &["19 members"],
        ),
    ]);
}

// ---- M12: the per-member closure walk, the gateways and the exception list (ADR 0004 s6) -----

#[test]
fn native_toolkits_below_a_member_fail_unless_a_gateway_entry_excuses_them() {
    run_cases(&[
        case(
            "a direct openssl dependency fails even beside the allowed path",
            "bad-transitive-direct",
            &[],
            1,
            &[
                "[crypto] pigeon-store: depends on cryptographic library openssl (normal)",
                "[transitive-crypto] pigeon-store: Cargo.lock: native cryptographic toolkit openssl 0.10.80 is in the dependency closure (pigeon-store -> openssl)",
            ],
        ),
        case(
            "another crate pulling openssl through a wrapper fails and store stays allowed",
            "bad-transitive-indirect",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-node: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-node -> dbhelper -> openssl-sys)",
            ],
        ),
        case(
            "another crate enabling the sqlcipher feature fails",
            "bad-transitive-feature",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-node: Cargo.toml: enables feature `bundled-sqlcipher-vendored-openssl` of rusqlite (normal), which links openssl-src, openssl-sys; only pigeon-store may",
            ],
        ),
        case(
            "the features table cannot enable the feature in another crate",
            "bad-transitive-feature-table",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-node: Cargo.toml: feature `sqlcipher` of [features] enables `rusqlite/bundled-sqlcipher-vendored-openssl`",
            ],
        ),
        case(
            "the weak spelling does not either",
            "bad-transitive-feature-table-weak",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-node: Cargo.toml: feature `sqlcipher` of [features] enables `sql?/bundled-sqlcipher-vendored-openssl`",
            ],
        ),
        case(
            "without an allow list the sqlcipher path is refused",
            "bad-transitive-no-exception",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-store: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-store -> rusqlite -> libsqlite3-sys -> openssl-sys)",
            ],
        ),
    ]);
}

#[test]
fn a_gateway_is_the_registry_package_and_links_names_a_toolkit() {
    run_cases(&[
        case(
            "a git package named like the gateway is not the gateway",
            "adversarial/git-gateway-name",
            &[],
            1,
            &[
                "[transitive-crypto] pigeon-node: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-node -> rusqlite -> openssl-sys)",
            ],
        ),
        case(
            "the allowed sqlcipher path passes and is walked",
            "pass-store-sqlcipher",
            &[],
            0,
            &["10 closure visits"],
        ),
        case(
            "two members with their own entries on one gateway both pass",
            "pass-two-members-one-gateway",
            &[],
            0,
            &["10 closure visits"],
        ),
        case(
            "a fork under another name with links = openssl is a toolkit",
            "pass",
            &[
                Edit::Append("Cargo.lock", FORK),
                Edit::Write("stub-links.txt", "ssl-fork=openssl\n"),
                Edit::Append(SDK, "ssl-fork = \"1\""),
            ],
            1,
            &[
                "[transitive-crypto] pigeon-sdk: Cargo.lock: native cryptographic toolkit ssl-fork 1.0.0 is in the dependency closure (pigeon-sdk -> ssl-fork)",
            ],
        ),
        case(
            "a crate that links something else is not a toolkit",
            "pass",
            &[
                Edit::Append("Cargo.lock", FORK),
                Edit::Write("stub-links.txt", "ssl-fork=z\n"),
                Edit::Append(SDK, "ssl-fork = \"1\""),
            ],
            0,
            &["19 members"],
        ),
    ]);
}

/// `(case, text the error must contain)`: one broken exception list each, exit 2 (the run cannot be
/// trusted, so it is never a pass).
const BROKEN_LISTS: &[(&str, &str)] = &[
    ("unknown-member", "`pigeon-ghost` is not a workspace member"),
    (
        "crypto-member",
        "is not a workspace member, or needs no exception",
    ),
    (
        "feature-not-declared",
        "pigeon-store has no normal dependency on `rusqlite` with the feature `bundled-sqlcipher`",
    ),
    (
        "dependency-not-declared",
        "pigeon-store has no normal dependency on `sqlx` with the feature",
    ),
    (
        "unknown-key",
        "unknown key, repeated key or bad word `reason=because`",
    ),
    ("missing-key", "missing key(s): feature"),
    (
        "not-a-toolkit",
        "`rustls` is not a native cryptographic toolkit",
    ),
    (
        "package-not-in-lock",
        "`openssl-probe` is not a package of Cargo.lock",
    ),
    ("duplicate-entry", "the same exception is listed twice"),
    ("not-a-directive", "expected `allow member=…"),
    (
        "dev-dependency-only",
        "pigeon-store has no normal dependency on `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl` (a dev or build dependency does not count)",
    ),
    ("git-gateway", "names no crates.io package `rusqlite`"),
    (
        "unreached-package",
        "`openssl-src` is not reached below `rusqlite` from pigeon-store: the entry is stale",
    ),
];

#[test]
fn every_broken_exception_list_is_an_error_naming_the_problem() {
    let on_disk = common::directory_names(&crate_dir().join("fixtures/bad-crypto-exceptions"));
    let listed = common::unique_names("BROKEN_LISTS", BROKEN_LISTS.iter().map(|(name, _)| *name));
    if let Err(problem) = common::compare_in_both_directions("BROKEN_LISTS", &on_disk, &listed) {
        panic!("{problem}");
    }
    for (name, needle) in BROKEN_LISTS {
        let tree = Tree::fixture(&format!("bad-crypto-exceptions/{name}"));
        let run = tree.metadata_check(&[]);
        assert_eq!(run.code, 2, "{name}:\n{}", run.text());
        assert!(
            run.stderr.contains(needle)
                && run.stderr.contains("tools/guards/crypto-exceptions.txt:"),
            "{name}: `{needle}` not in:\n{}",
            run.stderr
        );
    }
}

// ---- M13, M14: the lints tables and the windows-sys features (ADR 0004 section 11) ---------

#[test]
fn unsafe_code_stays_forbidden_everywhere_but_the_win32_leaf() {
    run_cases(&[
        case(
            "the pass fixture and the edge fixtures have no finding",
            "edge-platform-win32",
            &[],
            0,
            &["3 members"],
        ),
        case(
            "a member that does not inherit the workspace lints unchanged",
            "bad-unsafe-leaf-member-table",
            &[],
            1,
            &[
                "[unsafe-leaf] pigeon-core: Cargo.toml: `lints` is {'rust': {'unsafe_code': 'allow'}}, not exactly `[lints] workspace = true`",
                "[unsafe-leaf] pigeon-crypto: Cargo.toml: `lints` is {'rust': {'unsafe_code': 'allow'}}",
                "[unsafe-leaf] pigeon-net: Cargo.toml: `lints` is {'rust': {'unsafe_code': 'allow'}}",
                "[unsafe-leaf] pigeon-sdk: Cargo.toml: `lints` is None, not exactly `[lints] workspace = true`",
            ],
        ),
        case(
            "a root table that lowers unsafe_code",
            "bad-unsafe-leaf-root-lowered",
            &[],
            1,
            &[
                "[unsafe-leaf] (workspace): Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`",
            ],
        ),
        case(
            "a leaf table that differs by more than the ADR names",
            "bad-unsafe-leaf-table",
            &[],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: lints table differs from the workspace one: `rust.unsafe_code` is 'allow', expected 'deny'",
                "undocumented_unsafe_blocks` is None, expected 'deny'",
                "disallowed_methods` is 'warn', expected 'deny'",
            ],
        ),
        case(
            "a multi-line string that fakes the inheritance",
            "bad-unsafe-leaf-fake-inheritance",
            &[],
            1,
            &["[unsafe-leaf] pigeon-proto: Cargo.toml: `lints` is None"],
        ),
        case(
            "a multi-line string that fakes the forbid in the root",
            "bad-unsafe-leaf-fake-forbid",
            &[],
            1,
            &[
                "[unsafe-leaf] (workspace): Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`",
                "[unsafe-leaf] pigeon-win32: Cargo.toml: lints table differs from the workspace one: `rust.missing_docs` is None",
            ],
        ),
    ]);
}

#[test]
fn unsafe_code_lints_in_other_spellings_and_broken_manifests_fail() {
    run_cases(&[
        case(
            "a multi-line string that fakes an entry of the leaf table",
            "bad-unsafe-leaf-fake-entry",
            &[],
            1,
            &["undocumented_unsafe_blocks` is None"],
        ),
        case(
            "a member with no [lints] at all",
            "pass",
            &[Edit::Replace(CLI, "[lints]\nworkspace = true\n", "")],
            1,
            &["[unsafe-leaf] pigeon-cli: Cargo.toml: `lints` is None"],
        ),
        case(
            "a leaf entry in the inline spelling is not the pinned spelling",
            "pass",
            &[Edit::Replace(
                WIN32,
                "unsafe_code = \"deny\"",
                "unsafe_code = { level = \"deny\", priority = 0 }",
            )],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: lints table differs from the workspace one: `rust.unsafe_code` is {'level': 'deny', 'priority': 0}",
            ],
        ),
        case(
            "the root forbid written as a dotted key that lowers it",
            "pass",
            &[Edit::Replace(
                "Cargo.toml",
                "[workspace.lints.rust]\nunsafe_code = \"forbid\"",
                "[workspace.lints]\nrust.unsafe_code = \"warn\"",
            )],
            1,
            &[
                "[unsafe-leaf] (workspace): Cargo.toml: `[workspace.lints.rust]` does not set `unsafe_code = \"forbid\"`",
            ],
        ),
        case(
            "an override beside workspace = true is refused by cargo (exit 2)",
            "pass",
            &[Edit::Replace(
                CLI,
                "[lints]\nworkspace = true\n",
                "[lints]\nworkspace = true\n\n[lints.rust]\nunsafe_code = \"allow\"\n",
            )],
            2,
            &["cargo metadata failed"],
        ),
        case(
            "an unparseable manifest is an error, never a pass",
            "pass",
            &[Edit::Replace(CLI, "[package]", "[package")],
            2,
            &["cargo metadata failed"],
        ),
    ]);
}

#[test]
fn windows_sys_features_of_the_leaf_are_a_closed_list() {
    const WIN32: &str = "crates/win32/Cargo.toml";
    run_cases(&[
        case(
            "a feature outside the closed list and a feature that forwards",
            "bad-unsafe-leaf-features",
            &[],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: windows-sys: normal dependency has features [Win32_Foundation",
                "[unsafe-leaf] pigeon-win32: Cargo.toml: windows-sys: feature `wide` turns on or forwards to `windows-sys`",
            ],
        ),
        case(
            "a forward through a rename",
            "pass",
            &[
                Edit::Replace(
                    WIN32,
                    "[target.'cfg(windows)'.dependencies.windows-sys]\n",
                    "[target.'cfg(windows)'.dependencies.ws]\npackage = \"windows-sys\"\n",
                ),
                Edit::Append(
                    WIN32,
                    "\n[features]\nwide = [\"ws/Win32_UI_WindowsAndMessaging\"]",
                ),
            ],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: windows-sys: feature `wide` turns on or forwards to `windows-sys`",
            ],
        ),
        case(
            "a target-specific entry with one extra feature",
            "pass",
            &[Edit::Replace(
                WIN32,
                "    \"Win32_System_Threading\",\n]",
                "    \"Win32_System_Threading\",\n    \"Win32_Networking_WinSock\",\n]",
            )],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: windows-sys: normal dependency has features",
            ],
        ),
        case(
            "a second windows-sys entry is judged like the first",
            "pass",
            &[Edit::Append(
                WIN32,
                "\n[build-dependencies.windows-sys]\nversion = \"0.61.2\"\nfeatures = [\"Win32_UI_Shell\"]",
            )],
            1,
            &[
                "[unsafe-leaf] pigeon-win32: Cargo.toml: windows-sys: build dependency has features [Win32_UI_Shell]",
            ],
        ),
    ]);
}

// ---- the key adapter (ADR 0004 section 3) --------------------------------------------------

/// The edits that make the key adapter a member of the `pass` fixture: its manifest, its library
/// and the member line.
const KEYS_MANIFEST: Edit = Edit::Write("crates/keys/Cargo.toml", KEYS);
const KEYS_SOURCE: Edit = Edit::Write("crates/keys/src/lib.rs", "");
const KEYS_MEMBER: Edit = Edit::Replace(
    "Cargo.toml",
    "    \"apps/client\",\n]",
    "    \"apps/client\",\n    \"crates/keys\",\n]",
);

#[test]
fn the_key_adapter_keeps_the_workspace_lints_plus_the_api_forbids_and_no_doctest() {
    run_cases(&[
        case(
            "the adapter as written",
            "pass",
            &[KEYS_MANIFEST, KEYS_SOURCE, KEYS_MEMBER],
            0,
            &[],
        ),
        case(
            "the adapter without the pub_use forbid",
            "pass",
            &[
                KEYS_MANIFEST,
                KEYS_SOURCE,
                KEYS_MEMBER,
                Edit::Replace("crates/keys/Cargo.toml", "pub_use = \"forbid\"\n", ""),
            ],
            1,
            &[
                "[key-adapter] pigeon-keys: Cargo.toml: lints table differs from the workspace one: `clippy.pub_use` is None",
            ],
        ),
        case(
            "the adapter inheriting the workspace table",
            "pass",
            &[
                Edit::Write(
                    "crates/keys/Cargo.toml",
                    "[package]\nname = \"pigeon-keys\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
                     publish = false\n\n[lib]\ndoctest = false\n\n[lints]\nworkspace = true\n",
                ),
                KEYS_SOURCE,
                KEYS_MEMBER,
            ],
            1,
            &["[key-adapter] pigeon-keys: Cargo.toml: lints table differs"],
        )
        .total(8),
        case(
            "the adapter with doctests",
            "pass",
            &[
                KEYS_MANIFEST,
                KEYS_SOURCE,
                KEYS_MEMBER,
                Edit::Replace(
                    "crates/keys/Cargo.toml",
                    "doctest = false",
                    "doctest = true",
                ),
            ],
            1,
            &["[key-adapter] pigeon-keys: Cargo.toml: the library has `doctest = true`"],
        ),
    ]);
}

/// The seed-derive leaf (ADR 0004 section 3) has the lints table of the key adapter.
#[test]
fn the_seed_derive_leaf_keeps_the_api_forbids() {
    const MANIFEST: Edit = Edit::Write("crates/crypto-primitives/Cargo.toml", PRIMITIVES);
    const SOURCE: Edit = Edit::Write("crates/crypto-primitives/src/lib.rs", "");
    const MEMBER: Edit = Edit::Replace(
        "Cargo.toml",
        "    \"apps/client\",\n]",
        "    \"apps/client\",\n    \"crates/crypto-primitives\",\n]",
    );
    run_cases(&[
        case(
            "the leaf as written",
            "pass",
            &[MANIFEST, SOURCE, MEMBER],
            0,
            &[],
        ),
        case(
            "the leaf without the pub_use forbid",
            "pass",
            &[
                MANIFEST,
                SOURCE,
                MEMBER,
                Edit::Replace(
                    "crates/crypto-primitives/Cargo.toml",
                    "pub_use = \"forbid\"\n",
                    "",
                ),
            ],
            1,
            &[
                "[key-adapter] pigeon-crypto-primitives: Cargo.toml: lints table differs from the workspace one: `clippy.pub_use` is None",
            ],
        ),
    ]);
}

#[test]
fn the_seed_derive_leaf_names_the_hash_mac_and_kdf_crates_and_no_other_library() {
    const SNIPPET: &str = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
import metadata_check as m
def refused(name, package):
    dep = {"name": package, "source": None, "kind": None, "rename": None, "optional": False, "features": [],
           "uses_default_features": True, "target": None, "req": "*", "path": None}
    m.violations.clear()
    m.check_dependencies({name: {"name": name, "dependencies": [dep], "features": {}, "manifest_path": "x"}})
    return any(line.startswith(f"[crypto] {name}:") for line in m.violations)
cases = [("pigeon-crypto-primitives", "hkdf", False), ("pigeon-crypto-primitives", "hmac", False),
         ("pigeon-crypto-primitives", "sha2", False), ("pigeon-crypto-primitives", "aes-gcm", True),
         ("pigeon-crypto-primitives", "argon2", False), ("pigeon-crypto-primitives", "subtle", False), ("pigeon-crypto-primitives", "blake2", True), ("pigeon-keys", "hkdf", True), ("pigeon-core", "hkdf", True)]
wrong = [case for case in cases if refused(case[0], case[1]) != case[2]]
print(json.dumps(wrong))
sys.exit(1 if wrong else 0)
"#;
    let output = Command::new("python3")
        .args(["-I", "-B", "-c", SNIPPET])
        .arg(crate_dir())
        .output()
        .expect("run python3");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_public_libsignal_dependency_of_the_adapter_is_refused_in_every_table_and_spelling() {
    // `public = true` would make a libsignal type part of the adapter's API; stable cargo accepts
    // the key, so the check reads the manifest itself.
    const SNIPPET: &str = r#"
import json, pathlib, sys, tempfile
sys.path.insert(0, sys.argv[1])
import metadata_check as m
def findings(manifest):
    folder = pathlib.Path(tempfile.mkdtemp())
    (folder / "Cargo.toml").write_text(manifest)
    m.violations.clear()
    m.check_key_adapter({"pigeon-keys": {"manifest_path": str(folder / "Cargo.toml"), "targets": [{"kind": ["lib"], "doctest": False}]}})
    return [line for line in m.violations if line.startswith("[key-adapter] pigeon-keys") and "public = true" in line]
cases = [("control", '[dependencies]\nlibsignal-protocol = { git = "x" }\nrand09 = { package = "rand", version = "0.9", public = true }\n', 0),
         ("normal", '[dependencies]\nlibsignal-protocol = { git = "x", public = true }\n', 1),
         ("dev, renamed", '[dev-dependencies]\nlp = { package = "spqr", git = "x", public = true }\n', 1),
         ("build", '[build-dependencies]\nsignal-crypto = { git = "x", public = true }\n', 1)]
wrong = {name: findings(text) for name, text, want in cases if len(findings(text)) != want}
print(json.dumps(wrong))
sys.exit(1 if wrong else 0)
"#;
    let output = Command::new("python3")
        .args(["-I", "-B", "-c", SNIPPET])
        .arg(crate_dir())
        .output()
        .expect("run python3");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---- M17, M18: the check cannot pass vacuously, and the guard binary runs it ----------------

#[test]
fn a_run_that_checked_nothing_is_an_error() {
    run_cases(&[
        case(
            "no dependency at all on the real run",
            "pass-generated-code",
            &[HARMLESS_CONFIG],
            2,
            &["nothing was checked (declared dependencies: 0"],
        )
        .args(&["--require-all-members"]),
        case(
            "no closure visit on the real run",
            "bad-security-random-crypto",
            &[HARMLESS_CONFIG],
            2,
            &["closure visits: 0"],
        )
        .args(&["--require-all-members"]),
        case(
            "no cargo configuration file on the real run",
            "pass",
            &[],
            2,
            &["config files: 0"],
        )
        .args(&["--require-all-members"]),
    ]);
}

#[test]
fn the_guard_binary_runs_the_check_from_its_own_crate_and_fails_on_its_findings() {
    // `bad-direction` breaks nothing the Rust rules read: only the check refuses it.
    let tree = Tree::fixture("bad-direction");
    let run = tree.guard_binary(&[]);
    assert_eq!(run.code, 1, "{}", run.text());
    assert!(
        run.stderr
            .contains("metadata check: [direction] pigeon-crypto: depends on pigeon-core (normal)"),
        "{}",
        run.text()
    );
    // A script of the tree under check is never the one that runs.
    tree.write("tools/guards/metadata_check.py", "raise SystemExit(0)\n")
        .write("metadata_check.py", "raise SystemExit(0)\n");
    let again = tree.guard_binary(&[]);
    assert_eq!(again.code, 1, "{}", again.text());
    // A clean tree passes and says so.
    let clean = Tree::fixture("pass").guard_binary(&[]);
    assert_eq!(clean.code, 0, "{}", clean.text());
    assert!(
        clean.stdout.contains("metadata check: OK"),
        "{}",
        clean.text()
    );
}

#[test]
fn the_guard_binary_fails_when_python_cannot_start() {
    let tree = Tree::fixture("pass");
    tree.prepare();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-guards"))
        .env("PATH", "/nonexistent")
        .arg("--manifest-path")
        .arg(tree.root.join("Cargo.toml"))
        .output()
        .expect("run pigeon-guards");
    let run = Run {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    assert_eq!(run.code, 2, "{}", run.text());
    assert!(
        run.stderr
            .contains("cannot run python3 for the metadata check"),
        "{}",
        run.text()
    );
}

// ---- the unit controls of the pure functions -----------------------------------------------

#[test]
fn the_python_unit_controls_pass() {
    let output = Command::new("python3")
        .args(["-I", "-B"])
        .arg(crate_dir().join("tests/support/metadata_check_units.py"))
        .output()
        .expect("run python3");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let ran: usize = stderr
        .lines()
        .find_map(|line| line.strip_prefix("Ran "))
        .and_then(|rest| rest.split(' ').next())
        .and_then(|count| count.parse().ok())
        .expect("the unit run reports how many tests it ran");
    assert!(
        ran >= 71,
        "only {ran} unit controls ran: a deleted control passes silently"
    );
}
