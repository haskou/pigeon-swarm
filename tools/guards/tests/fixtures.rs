// SPDX-License-Identifier: AGPL-3.0-only
//! Each rule of spec §2.2 against a fixture workspace that breaks it, plus
//! one that keeps every rule (so a pass is never vacuous). Bypasses found
//! in review live in `tests/adversarial.rs`.

mod common;

use pigeon_guards::{Options, Report, Rule, check_workspace};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

fn run(fixture: &str, require_all_members: bool) -> Report {
    check_workspace(
        &manifest(fixture),
        &Options {
            require_all_members,
            ..Options::default()
        },
    )
    .unwrap_or_else(|e| panic!("guard could not run on {fixture}: {e}"))
}

/// `(rule, crate)` of every violation, and the violations as text. The
/// draw-site rule (PS-242) is left out: these fixtures name the OS generator
/// in files that are not draw sites to test the other rules, and the draw
/// sites have their own tests in `tests/draw_sites.rs`. The generator-trait
/// rule (PS-243) is left out for the same reason (`tests/rng_impls.rs`), and
/// so are the macro-package and build-script rules of PS-376 (`tests/macro_rng.rs`,
/// `tests/generated_code.rs`) and the clippy-cfg rule of PS-845 (`tests/clippy_cfg.rs`).
fn summary(report: &Report) -> (Vec<(Rule, &str)>, String) {
    let pairs = report
        .violations
        .iter()
        .filter(|violation| {
            !matches!(
                violation.rule,
                Rule::DrawSite
                    | Rule::RngImpl
                    | Rule::MacroRng
                    | Rule::GeneratedCode
                    | Rule::ClippyCfg
            )
        })
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    let text = report
        .violations
        .iter()
        .filter(|violation| {
            !matches!(
                violation.rule,
                Rule::DrawSite
                    | Rule::RngImpl
                    | Rule::MacroRng
                    | Rule::GeneratedCode
                    | Rule::ClippyCfg
            )
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    (pairs, text)
}

#[test]
fn pass_fixture_keeps_every_rule() {
    let report = run("pass", true);
    let (_, text) = summary(&report);
    assert!(
        report.violations.is_empty(),
        "unexpected violations:\n{text}"
    );
    assert_eq!(report.members.len(), 14);
    assert!(report.deps_checked >= 26, "checked {}", report.deps_checked);
    // One file per crate, plus proto's build.rs and `#[path]` module,
    // crypto's `kdf` and `kdf/derivation` and platform's `clock` module, the Win32
    // leaf's `lib.rs`, the approved draw site (crypto's `random`) and node's
    // `nonce_source`, which is no draw site since PS-774.
    // Proto's build script is the one the generated-code rule lists (PS-376).
    assert_eq!(report.files_scanned, 21);
    // The workspace manifest and the 14 member manifests; the fixture has no
    // `justfile`, cargo config or script.
    assert_eq!(report.lint_files_checked, 15);
}

#[test]
fn direction_violation_fails() {
    let report = run("bad-direction", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-crypto"),
            (Rule::Direction, "pigeon-node")
        ],
        "{text}"
    );
    assert!(
        text.contains("pigeon-crypto: depends on pigeon-core (normal)"),
        "{text}"
    );
    assert!(
        text.contains("pigeon-node: depends on pigeon-sdk (dev)"),
        "{text}"
    );
}

#[test]
fn crypto_outside_crypto_crate_fails() {
    let report = run("bad-crypto", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::Crypto, "pigeon-core"),
            (Rule::Crypto, "pigeon-core"),
            (Rule::Crypto, "pigeon-net"),
            (Rule::Crypto, "pigeon-net")
        ],
        "{text}"
    );
    assert!(text.contains("library sha2 (normal)"), "{text}");
    assert!(text.contains("library subtle (normal)"), "{text}");
    assert!(
        text.contains("library ed25519-dalek (as `dalek`)"),
        "{text}"
    );
    assert!(text.contains("library libp2p-noise (normal)"), "{text}");
}

#[test]
fn codec_libraries_outside_the_image_crate_fail_and_the_image_crate_may_hold_them() {
    let report = run("bad-codec-dependency", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::CodecDependency, "pigeon-core"),
            (Rule::CodecDependency, "pigeon-node"),
            (Rule::CodecDependency, "pigeon-store"),
        ],
        "{text}"
    );
    for needle in [
        "pigeon-core: depends on image-codec library png (normal)",
        "pigeon-node: depends on image-codec library image-webp (dev)",
        "pigeon-store: depends on image-codec library flate2 (build)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // pigeon-image names png, zenwebp and zune-jpeg in the same fixture.
    assert!(!text.contains("] pigeon-image:"), "{text}");
}

#[test]
fn platform_cfg_outside_platform_fails() {
    let report = run("bad-platform-cfg", false);
    let (pairs, text) = summary(&report);
    let expected: Vec<(Rule, &str)> = [("pigeon-client", 3), ("pigeon-net", 3), ("pigeon-sdk", 1)]
        .iter()
        .flat_map(|(crate_name, count)| {
            std::iter::repeat_n((Rule::PlatformCfg, *crate_name), *count)
        })
        .collect();
    assert_eq!(pairs, expected, "{text}");
    for needle in [
        // apps/client: source and manifest.
        "pigeon-client: src/main.rs:4: platform cfg `#[cfg(target_os = \"macos\")]`",
        "pigeon-client: src/main.rs:8: platform cfg `if cfg!(windows) {`",
        "pigeon-client: Cargo.toml: target-specific dependency winapi (normal) under [target.'cfg(windows)']",
        // Any other member: library source, manifest, build script.
        "pigeon-sdk: src/lib.rs:4: platform cfg `#[cfg(unix)]`",
        "pigeon-net: Cargo.toml: target-specific dependency nix (normal) under [target.'cfg(target_os = \"linux\")']",
        "pigeon-net: build.rs:5: build-time platform probe `let os = std::env::var(\"CARGO_CFG_TARGET_OS\")",
        "pigeon-net: build.rs:7: build-time platform probe `println!(\"cargo::rustc-cfg=linux_like\");`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // pigeon-platform holds the same constructs and is exempt.
    assert!(!text.contains("] pigeon-platform:"), "{text}");
}

#[test]
fn require_all_members_flags_missing_crates() {
    let report = run("bad-platform-cfg", true);
    let missing = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::Membership)
        .count();
    assert_eq!(missing, 10, "14 crates of spec §2.1, fixture has 4");
}

#[test]
fn path_dependency_outside_workspace_fails() {
    let report = run("bad-path-dep", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-sdk"),
            (Rule::PathDep, "pigeon-core"),
            (Rule::PathDep, "pigeon-sdk"),
            (Rule::LocalPackage, "hash-helper"),
            (Rule::LocalPackage, "pigeon-spike-s1")
        ],
        "{text}"
    );
    assert!(
        text.contains("pigeon-core: path dependency on hash-helper (normal)"),
        "{text}"
    );
    assert!(
        text.contains("pigeon-sdk: path dependency on pigeon-spike-s1 (dev)"),
        "{text}"
    );
    assert!(
        text.contains("hash-helper: Cargo.lock:11: local package hash-helper 0.0.0 (no source)"),
        "{text}"
    );
}

#[test]
fn sources_outside_crate_dir_fail() {
    let report = run("bad-sources", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::PlatformCfg, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-cli"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk")
        ],
        "{text}"
    );
    for needle in [
        "pigeon-sdk: src/.gen/hidden.rs:4: platform cfg `#[cfg(windows)]`",
        "pigeon-cli: target `pigeon` (bin) has its source",
        "pigeon-sdk: src/lib.rs:4: #[path] mod pulls in \"../../../outside/escape.rs\", outside",
        "pigeon-sdk: src/lib.rs:7: include! pulls in \"../../../outside/inc.rs\", outside",
        "pigeon-sdk: src/lib.rs:9: include_str! pulls in \"../../../outside/data.txt\", outside",
        "pigeon-sdk: src/lib.rs:13: include!: inside a `macro_rules!` body",
        "pigeon-sdk: src/lib.rs:24: include_str! pulls in \"$CARGO_MANIFEST_DIR/../../outside/data.txt\", outside",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The outside file holds `#[cfg(unix)]`: reported as out of scope, not scanned.
    assert!(!text.contains("escape.rs:"), "{text}");
}

#[test]
fn crypto_naming_rand_0_10_fails() {
    let report = run("bad-crypto-rand", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::CryptoRand, "pigeon-crypto"),
            (Rule::CryptoRand, "pigeon-crypto"),
            (Rule::CryptoRand, "pigeon-crypto"),
            // `rand10` is also a rename other than `rand09` (PS-145).
            (Rule::CryptoRename, "pigeon-crypto"),
        ],
        "{text}"
    );
    for needle in [
        // `rand = "0.10"`.
        "pigeon-crypto: Cargo.toml: depends on rand `^0.10` (normal)",
        // `rand = { workspace = true }` with the workspace `rand` at 0.10.
        "pigeon-crypto: Cargo.toml: depends on rand `^0.10.3` (build)",
        // `rand10 = { package = "rand", version = "0.10.3" }`.
        "pigeon-crypto: Cargo.toml: depends on rand `^0.10.3` as `rand10` (dev)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // pigeon-node uses the same workspace `rand` 0.10, which ADR 0001 rule 9
    // allows outside pigeon-crypto.
    assert!(!text.contains("pigeon-node"), "{text}");
}

#[test]
fn crypto_renaming_a_dependency_fails() {
    let report = run("bad-crypto-rename", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::CryptoRename, "pigeon-crypto"); 3],
        "{text}"
    );
    for needle in [
        // `signal = { package = "libsignal-protocol", .. }`.
        "pigeon-crypto: Cargo.toml: renames libsignal-protocol as `signal` (normal)",
        // `lp = { workspace = true }` with the workspace key renamed.
        "pigeon-crypto: Cargo.toml: renames libsignal-protocol as `lp` (build)",
        // `r = { package = "rand", .. }`: rand under another alias than `rand09`.
        "pigeon-crypto: Cargo.toml: renames rand as `r` (dev)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // `rand09 = { workspace = true }` is the allowed rename, and pigeon-node's
    // `json` rename is outside this rule.
    assert!(
        !text.contains("as `rand09`") && !text.contains("pigeon-node"),
        "{text}"
    );
}

#[test]
fn platform_test_support_outside_dev_dependencies_fails() {
    let report = run("bad-platform-test-support", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::PlatformCfg, "pigeon-sdk"),
            (Rule::PlatformTestSupport, "pigeon-net"),
            (Rule::PlatformTestSupport, "pigeon-net"),
            (Rule::PlatformTestSupport, "pigeon-sdk"),
            (Rule::PlatformTestSupport, "pigeon-store"),
            (Rule::PlatformTestSupport, "pigeon-store"),
        ],
        "{text}"
    );
    for needle in [
        // `[dependencies]` entry naming the feature.
        "pigeon-store: Cargo.toml: enables pigeon-platform feature `test-support` (normal)",
        // `[build-dependencies]` entry inheriting it from `[workspace.dependencies]`.
        "pigeon-store: Cargo.toml: enables pigeon-platform feature `test-support` (build)",
        // Renamed entry reaching it through the platform feature `sim`.
        "pigeon-net: Cargo.toml: enables pigeon-platform feature `sim` (normal)",
        // Feature forward through the rename.
        "pigeon-net: Cargo.toml: feature `fast` forwards `clock/test-support`",
        // Target-specific `[dependencies]` table.
        "pigeon-sdk: Cargo.toml: enables pigeon-platform feature `test-support` (normal under [target.'cfg(unix)'])",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The dev-dependency of apps/client enables the same feature and passes.
    assert!(!text.contains("pigeon-client"), "{text}");
}

#[test]
fn crypto_test_support_outside_dev_dependencies_fails() {
    let report = run("bad-crypto-test-support", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::CryptoTestSupport, "pigeon-core"); 2],
        "{text}"
    );
    for needle in [
        // `[dependencies]` entry naming the feature.
        "pigeon-core: Cargo.toml: enables pigeon-crypto feature `test-support` (normal)",
        // Feature forward of the same feature.
        "pigeon-core: Cargo.toml: feature `fast` forwards `pigeon-crypto/test-support`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The dev-dependency of pigeon-sdk enables the same feature and passes.
    assert!(!text.contains("pigeon-sdk"), "{text}");
}

#[test]
fn sdk_test_support_outside_dev_dependencies_fails() {
    // Negative control of the device-key accessor of `pigeon-sdk`: a normal
    // entry and a feature forward enable it; the self dev edge of the sdk and
    // the dev entry of apps/client pass.
    let report = run("bad-sdk-test-support", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::SdkTestSupport, "pigeon-cli"); 2],
        "{text}"
    );
    for needle in [
        // `[dependencies]` entry naming the feature.
        "pigeon-cli: Cargo.toml: enables pigeon-sdk feature `test-support` (normal)",
        // Feature forward of the same feature.
        "pigeon-cli: Cargo.toml: feature `fast` forwards `pigeon-sdk/test-support`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    assert!(!text.contains("pigeon-client"), "{text}");
}

#[test]
fn the_dev_only_crypto_edges_pass_as_dev_dependencies_with_test_support_alone() {
    // ADR 0004 section 9: `cli -> crypto`, `crypto -> crypto` and `sdk -> sdk`.
    let report = run("pass-dev-only-crypto-edges", false);
    let (pairs, text) = summary(&report);
    assert!(pairs.is_empty(), "{text}");
}

#[test]
fn a_dev_only_edge_as_a_product_edge_or_with_another_feature_fails() {
    // Negative control of ADR 0004 section 9: the cli edge under
    // [dependencies] and [build-dependencies], a cli dev edge with one other
    // feature, the crypto self edge with a second feature and with no feature
    // (in a target table, so `platform-cfg` fires too), the sdk self edge with
    // a second feature, and a dev edge the section does not list. The build edge enables `test-support` outside
    // [dev-dependencies], which `crypto-test-support` reports as well.
    let report = run("bad-dev-only-crypto-edges", false);
    let (pairs, text) = summary(&report);
    let mut sorted: Vec<(String, String)> = pairs
        .iter()
        .map(|(rule, name)| ((*name).to_owned(), rule.to_string()))
        .collect();
    sorted.sort();
    let expected: Vec<(String, String)> = [
        ("pigeon-cli", "crypto-test-support"),
        ("pigeon-cli", "direction"),
        ("pigeon-cli", "direction"),
        ("pigeon-cli", "direction"),
        ("pigeon-client", "direction"),
        ("pigeon-crypto", "direction"),
        ("pigeon-crypto", "direction"),
        ("pigeon-crypto", "platform-cfg"),
        ("pigeon-sdk", "direction"),
    ]
    .iter()
    .map(|(name, rule)| ((*name).to_owned(), (*rule).to_owned()))
    .collect();
    assert_eq!(sorted, expected, "{text}");
    for needle in [
        "pigeon-cli: depends on pigeon-crypto (normal, features []): ADR 0004 section 9 allows this edge only under [dev-dependencies] with features = [\"test-support\"]",
        "pigeon-cli: depends on pigeon-crypto (build, features [test-support]): ADR 0004 section 9",
        "pigeon-cli: depends on pigeon-crypto (dev, features [extra]): ADR 0004 section 9",
        "pigeon-crypto: depends on pigeon-crypto (dev, features [test-support, extra]): ADR 0004 section 9",
        "pigeon-crypto: depends on pigeon-crypto (dev, features []): ADR 0004 section 9",
        "pigeon-sdk: depends on pigeon-sdk (dev, features [test-support, extra]): ADR 0004 section 9",
        "pigeon-client: depends on pigeon-crypto (dev), against spec §2.2",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
}

#[test]
fn rand_0_9_outside_crypto_fails() {
    let report = run("bad-rand09-outside-crypto", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::Rand09OutsideCrypto, "pigeon-cli"),
            (Rule::Rand09OutsideCrypto, "pigeon-core"),
            (Rule::Rand09OutsideCrypto, "pigeon-net"),
            (Rule::Rand09OutsideCrypto, "pigeon-node"),
            (Rule::Rand09OutsideCrypto, "pigeon-platform"),
            (Rule::Rand09OutsideCrypto, "pigeon-sdk"),
        ],
        "{text}"
    );
    for needle in [
        // `rand09 = { workspace = true }`.
        "pigeon-node: Cargo.toml: depends on rand `^0.9.4` as `rand09` (normal)",
        // `rand = "0.9"` in `[dev-dependencies]`.
        "pigeon-sdk: Cargo.toml: depends on rand `^0.9` (dev)",
        // An optional `rand09` behind a feature still counts.
        "pigeon-core: Cargo.toml: depends on rand `^0.9.4` as `rand09` (normal)",
        // A target-specific entry is refused here too (the platform-cfg
        // rule exempts pigeon-platform).
        "pigeon-platform: Cargo.toml: depends on rand `^0.9.4` as `rand09` (normal)",
        // A loose requirement is not proven to be 0.10.
        "pigeon-cli: Cargo.toml: depends on rand `>=0.9` (normal)",
        // `rand_nine = { package = "rand", version = "0.9.4" }`.
        "pigeon-net: Cargo.toml: depends on rand `^0.9.4` as `rand_nine` (build)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // pigeon-crypto names the same `rand09` key, which is the one crate
    // that may.
    assert!(!text.contains("pigeon-crypto: "), "{text}");
}

#[test]
fn thread_rng_randomness_outside_crypto_fails() {
    let report = run("bad-security-random", false);
    let (pairs, text) = summary(&report);
    let expected: Vec<(Rule, &str)> = [("pigeon-net", 2), ("pigeon-node", 9)]
        .iter()
        .flat_map(|(crate_name, count)| {
            std::iter::repeat_n((Rule::SecurityRandom, *crate_name), *count)
        })
        .collect();
    assert_eq!(pairs, expected, "{text}");
    for needle in [
        "pigeon-node: src/lib.rs:4: `ThreadRng` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:7: `rand::random` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:10: `ThreadRng` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:11: `rand::rng` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:15: `thread_rng` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:18: alias `as r` in a `use` from rand",
        "pigeon-node: src/lib.rs:25: allow(non-security-random) comment without a reason",
        "pigeon-node: src/lib.rs:26: `rand::random` draws from `ThreadRng`",
        "pigeon-node: src/lib.rs:34: allow(non-security-random) comment with no flagged random-number use",
        // A manifest rename of rand is followed, and a glob import refused.
        "pigeon-net: src/lib.rs:5: `r10::random` draws from `ThreadRng`",
        "pigeon-net: src/lib.rs:8: glob `use` from rand",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The allowed use (line 31), `#[cfg(test)]` code, `src/tests.rs`,
    // `tests/` and the clean pigeon-crypto (scanned since PS-236) are not
    // reported.
    for absent in [
        "src/lib.rs:31:",
        "src/lib.rs:48:",
        "tests.rs",
        "integration.rs",
        "] pigeon-crypto:",
    ] {
        assert!(!text.contains(absent), "`{absent}` reported:\n{text}");
    }
}

#[test]
fn every_forbidden_randomness_form_in_crypto_fails_and_the_os_forms_pass() {
    let report = run("bad-security-random-crypto", false);
    let (pairs, text) = summary(&report);
    // Line 46 holds two findings: the `SmallRng` name and `seed_from_u64`.
    let lines = [
        5, 8, 11, 12, 16, 20, 24, 28, 32, 35, 38, 42, 45, 46, 46, 50, 54, 55, 59,
    ];
    let expected = vec![(Rule::SecurityRandom, "pigeon-crypto"); lines.len()];
    assert_eq!(pairs, expected, "{text}");
    for needle in [
        "src/lib.rs:5: `ThreadRng` draws from `ThreadRng`",
        "src/lib.rs:8: `rand09::random` draws from `ThreadRng`",
        "src/lib.rs:11: `ThreadRng` draws from `ThreadRng`",
        "src/lib.rs:12: `rand09::rng` draws from `ThreadRng`",
        "src/lib.rs:16: `thread_rng` draws from `ThreadRng`",
        "src/lib.rs:20: `rand09::random_range` draws from `ThreadRng`",
        // A turbofish and a raw identifier do not hide the call; a rooted
        // path is followed.
        "src/lib.rs:24: `rand09::random` draws from `ThreadRng`",
        "src/lib.rs:28: `rand09::random` draws from `ThreadRng`",
        "src/lib.rs:32: `rand09::random` draws from `ThreadRng`",
        "src/lib.rs:35: alias `as aliased` in a `use` from rand",
        "src/lib.rs:38: `seed_from_u64` seeds a generator",
        "src/lib.rs:42: `from_seed` seeds a generator",
        "src/lib.rs:45: `SmallRng` is a non-cryptographic generator",
        "src/lib.rs:46: `seed_from_u64` seeds a generator",
        "src/lib.rs:50: `from_rng` seeds from something other than exactly `&mut OsRng`",
        // No allow comment is accepted in pigeon-crypto.
        "src/lib.rs:54: allow(non-security-random) comment in pigeon-crypto",
        "src/lib.rs:55: `rand09::random` draws from `ThreadRng`",
        // The `rand` 0.10 generator proves nothing on `rand` 0.9.
        "src/lib.rs:59: `try_from_rng` seeds from something other than exactly `&mut OsRng`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // Must-pass corpus (line 62 on): `OsRng.unwrap_err()`, `try_from_rng`
    // with `&mut OsRng` in its plain, qualified and rooted spellings,
    // `from_os_rng`, types in signatures, `rng.random()`, lookalike names,
    // a string, a comment, the `#[cfg(test)]` module and `tests/`.
    assert!(!text.contains("integration.rs"), "{text}");
    for line in 62..=120 {
        assert!(
            !text.contains(&format!("src/lib.rs:{line}:")),
            "line {line} reported:\n{text}"
        );
    }
}

#[test]
fn non_os_and_seeded_generators_outside_crypto_fail_and_os_forms_pass() {
    let report = run("bad-security-random-nonos", false);
    let (pairs, text) = summary(&report);
    // Line 12 holds two findings: the `Xoshiro` name and `seed_from_u64`.
    let lines = [
        4, 5, 7, 8, 11, 12, 12, 16, 20, 24, 28, 32, 36, 39, 40, 43, 44, 47, 48, 51, 52, 55, 56,
    ];
    let expected = vec![(Rule::SecurityRandom, "pigeon-node"); lines.len()];
    assert_eq!(pairs, expected, "{text}");
    for needle in [
        "src/lib.rs:4: `SmallRng` is a non-cryptographic generator",
        "src/lib.rs:5: `Xoshiro256PlusPlus` is a non-cryptographic generator",
        "src/lib.rs:12: `seed_from_u64` seeds a generator",
        "src/lib.rs:16: `seed_from_u64` seeds a generator",
        "src/lib.rs:20: `from_seed` seeds a generator",
        "src/lib.rs:24: `from_rng` seeds from something other than exactly `&mut SysRng`",
        "src/lib.rs:28: `from_rng` is not called directly",
        "src/lib.rs:32: `seed_from_u64` seeds a generator",
        "src/lib.rs:36: `deserialize_state` seeds a generator",
        "src/lib.rs:39: `Pcg64` is a non-cryptographic generator",
        "src/lib.rs:40: `Pcg64` is a non-cryptographic generator",
        "src/lib.rs:44: `Pcg64Mcg` is a non-cryptographic generator",
        "src/lib.rs:48: `Lcg64Xsh32` is a non-cryptographic generator",
        "src/lib.rs:52: `Pcg32` is a non-cryptographic generator",
        "src/lib.rs:56: `XorShiftRng` is a non-cryptographic generator",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // Must-pass corpus: the allowed use (61), `try_from_rng(&mut SysRng)` in
    // its plain, qualified and rooted spellings, `SysRng` followed by
    // `.try_fill_bytes` on the next line, `use rand::{TryRng as _, …}`, the
    // identifier `from_seed_bytes`, the `#[cfg(test)]` module and
    // pigeon-crypto are not reported.
    for line in 58..=110 {
        assert!(
            !text.contains(&format!("src/lib.rs:{line}:")),
            "line {line} reported:\n{text}"
        );
    }
    assert!(!text.contains("] pigeon-crypto:"), "{text}");
}

#[test]
fn lint_suppression_outside_the_allowed_places_fails() {
    let report = run("bad-lint-suppression", false);
    let (pairs, text) = summary(&report);
    let expected: Vec<(Rule, &str)> = [
        ("(workspace)", 36),
        ("pigeon-crypto", 17),
        ("pigeon-platform", 2),
        ("pigeon-proto", 1),
    ]
    .iter()
    .flat_map(|(crate_name, count)| {
        std::iter::repeat_n((Rule::LintSuppression, *crate_name), *count)
    })
    .collect();
    assert_eq!(pairs, expected, "{text}");
    for needle in [
        // Manifests: a group in the workspace table, `warnings` in a crate
        // table, a `level = "allow"` sub-table.
        "(workspace): Cargo.toml:16: `workspace.lints.clippy.style` is set to `allow`",
        "pigeon-crypto: crates/crypto/Cargo.toml:15: `lints.rust.warnings` is set to `allow`",
        "pigeon-proto: crates/proto/Cargo.toml:11: `lints.clippy.disallowed_types` is set to `allow`",
        // Flags in the justfile and in a CI script.
        "(workspace): justfile:8: `-A clippy::disallowed_methods`",
        "(workspace): tools/dev/ci.sh:4: `-A warnings`",
        // The cap with its level in a variable, and in the encoded variable (PS-918, SL-PS913 item 1;
        // the encoded form is decoded, so its words read like the plain ones).
        "(workspace): justfile:12: `--cap-lints $LEVEL`",
        "(workspace): justfile:16: `--cap-lints ${LEVEL}`",
        "(workspace): justfile:20: `--cap-lints allow`",
        // The cap in the Dockerfiles of the wasm, key-type lint and refactor images and of
        // the CLI end-to-end image, and in the scripts under `tools/dev/wasm` and
        // `tools/guards/keylint` (PS-918, SL-ASK-M11).
        "(workspace): tools/dev/wasm/Dockerfile:4: `--cap-lints allow`",
        "(workspace): tools/guards/keylint/Dockerfile:4: `--cap-lints allow`",
        "(workspace): tools/refactor/Dockerfile:4: `--cap-lints allow`",
        "(workspace): e2e/cli/Dockerfile:4: `--cap-lints allow`",
        "(workspace): tools/dev/wasm/check.sh:4: `--cap-lints ${LEVEL:-allow}`",
        "(workspace): tools/guards/keylint/check.sh:4: `--cap-lints ${LEVEL:-allow}`",
        // The file `kdf/derivation.rs` has a row: a group is refused even
        // there, and so are the methods (it may suppress `disallowed_types`
        // only).
        "pigeon-crypto: src/kdf/derivation.rs:13: `allow(clippy::all)`",
        "pigeon-crypto: src/kdf/derivation.rs:9: `expect(clippy::disallowed_methods)`",
        // The old file row `src/kdf.rs` and the directory row `src/kdf` are
        // gone (PS-833): the module file and a sibling file are refused.
        "pigeon-crypto: src/kdf.rs:8: `allow(clippy::disallowed_types)`",
        "pigeon-crypto: src/kdf/other.rs:6: `allow(clippy::disallowed_types)`",
        // Outside kdf: the inner attribute and every form.
        "pigeon-crypto: src/lib.rs:4: `allow(clippy::disallowed_types)`",
        "pigeon-crypto: src/outside.rs:5: `allow(clippy::disallowed_types)`",
        "pigeon-crypto: src/outside.rs:9: `expect(clippy::disallowed_methods)`",
        "pigeon-crypto: src/outside.rs:13: `warn(clippy::disallowed_types)`",
        "pigeon-crypto: src/outside.rs:17: `allow(clippy::disallowed_types)`",
        "pigeon-crypto: src/outside.rs:21: `allow(clippy::disallowed_methods)`",
        "pigeon-crypto: src/outside.rs:25: `allow(clippy::style)`",
        "pigeon-crypto: src/outside.rs:26: `allow(warnings)`",
        "pigeon-crypto: src/outside.rs:32: `allow(clippy::disallowed_types)`",
        // The bare group names rustc reads as `clippy::style` and `clippy::all` (SL-PS833 F1).
        "pigeon-crypto: src/outside.rs:38: `allow(style)`",
        "pigeon-crypto: src/outside.rs:41: `allow(all)`",
        "pigeon-crypto: src/outside.rs:44: `expect(style)`",
        // pigeon-platform may expect `disallowed_methods` in clock.rs only.
        "pigeon-platform: src/clock.rs:11: `allow(clippy::disallowed_types)`",
        "pigeon-platform: src/lib.rs:7: `allow(clippy::disallowed_methods)`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // SL-PS918 items 1-5: `deny` lifts the forbid, `--force-warn`, the text forms of the unit
    // separator, shell metacharacters and quote or backslash joins are findings too.
    for needle in [
        "(workspace): justfile:24: `--cap-lints deny`",
        "(workspace): justfile:28: `--force-warn clippy::disallowed_types` lowers a guarded lint",
        "(workspace): justfile:32: `-A warnings` lowers a guarded lint",
        "(workspace): justfile:34: `-A warnings` lowers a guarded lint",
        "(workspace): justfile:36: `-A warnings` lowers a guarded lint",
        "(workspace): justfile:40: `-A warnings` lowers a guarded lint",
        "(workspace): justfile:41: `--allow warnings` lowers a guarded lint",
        "(workspace): justfile:42: `-A warnings` lowers a guarded lint",
        "(workspace): justfile:46: `--cap-lints allow`",
        "(workspace): justfile:48: `--cap-lints allow`",
        "(workspace): justfile:50: `--cap-lints allow`",
        // SL-PS918 round 2: any numeric escape in either hex case, and the joined spelling of a
        // flag that is not the cap (the second pass runs the whole flag check).
        "(workspace): justfile:54: `-A clippy::disallowed_types` lowers a guarded lint",
        "(workspace): justfile:56: `--allow clippy::all` lowers a guarded lint",
        "(workspace): justfile:60: `-A clippy::disallowed_types` lowers a guarded lint",
        "(workspace): justfile:61: `--allow clippy::all` lowers a guarded lint",
        "(workspace): tools/dev/ci.sh:5: `--cap-lints allow`",
        // SL-PS918 round 3: the indent after a continuation, a redirection between a flag and
        // its value, and a quote inside the name of the negative-control feature.
        "(workspace): justfile:65: `--cap-lints allow`",
        "(workspace): justfile:67: `--allow clippy::all` lowers a guarded lint",
        "(workspace): justfile:72: `-A clippy::disallowed_types` lowers a guarded lint",
        "(workspace): justfile:73: `--cap-lints allow`",
        "(workspace): justfile:77: `lint-negative-controls` is named in a build file",
        // SL-PS918 round 4: a redirection sign inside a string or escaped by a backslash.
        "(workspace): justfile:81: `-A clippy::disallowed_types` lowers a guarded lint",
        "(workspace): justfile:82: `--cap-lints allow`",
        "(workspace): justfile:83: `-A clippy::all` lowers a guarded lint",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // Must-pass lines: the exceptions of kdf/derivation.rs and clock.rs, and a `deny`
    // of a guarded lint in a lints table (workspace and crate).
    for allowed in [
        "src/kdf/derivation.rs:5:",
        "src/clock.rs:5:",
        "pigeon-platform: crates/platform/Cargo.toml",
        "disallowed_methods` is set",
    ] {
        assert!(!text.contains(allowed), "`{allowed}` reported:\n{text}");
    }
    // The workspace manifest, three member manifests, the justfile, one script, two scripts
    // below `tools/dev/wasm` and `tools/guards/keylint`, and four Dockerfiles.
    assert_eq!(report.lint_files_checked, 12, "{text}");
}

#[test]
fn the_allowed_sqlcipher_path_passes_and_is_walked() {
    let report = run("pass-store-sqlcipher", false);
    let (_, text) = summary(&report);
    assert!(report.violations.is_empty(), "{text}");
    // Store and node each walk rusqlite -> libsqlite3-sys -> openssl-sys ->
    // openssl-src: 5 states each (the member and the four packages).
    assert_eq!(report.closure_packages_checked, 10, "{text}");
}

#[test]
fn names_next_to_the_codec_patterns_are_not_codec_libraries() {
    // PS-362: a pattern with `*` is a prefix, any other is the whole name
    // (ADR 0017 section 4), in every dependency form.
    let report = run("pass-codec-lookalikes", false);
    let (_, text) = summary(&report);
    assert!(report.violations.is_empty(), "{text}");
}

#[test]
fn two_members_with_their_own_entries_on_one_gateway_both_pass() {
    let report = run("pass-two-members-one-gateway", false);
    let (_, text) = summary(&report);
    assert!(report.violations.is_empty(), "{text}");
    assert_eq!(report.closure_packages_checked, 10, "{text}");
}

#[test]
fn the_features_table_cannot_enable_the_sqlcipher_feature_in_another_crate() {
    for (fixture, value) in [
        (
            "bad-transitive-feature-table",
            "rusqlite/bundled-sqlcipher-vendored-openssl",
        ),
        (
            "bad-transitive-feature-table-weak",
            "sql?/bundled-sqlcipher-vendored-openssl",
        ),
    ] {
        let report = run(fixture, false);
        let (pairs, text) = summary(&report);
        assert_eq!(
            pairs,
            vec![(Rule::TransitiveCrypto, "pigeon-node")],
            "{fixture}: {text}"
        );
        let needle =
            format!("pigeon-node: Cargo.toml: feature `sqlcipher` of [features] enables `{value}`");
        assert!(
            text.contains(&needle),
            "{fixture}: missing `{needle}` in:\n{text}"
        );
    }
}

#[test]
fn a_direct_openssl_dependency_fails_even_beside_the_allowed_path() {
    let report = run("bad-transitive-direct", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![
            (Rule::Crypto, "pigeon-store"),
            (Rule::TransitiveCrypto, "pigeon-store")
        ],
        "{text}"
    );
    for needle in [
        "pigeon-store: depends on cryptographic library openssl (normal)",
        "pigeon-store: Cargo.lock: native cryptographic toolkit openssl 0.10.80 is in the dependency closure (pigeon-store -> openssl)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // The allowed path below rusqlite is not reported.
    assert!(!text.contains("rusqlite ->"), "{text}");
}

#[test]
fn another_crate_pulling_openssl_through_a_wrapper_fails_and_store_stays_allowed() {
    let report = run("bad-transitive-indirect", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::TransitiveCrypto, "pigeon-node")],
        "{text}"
    );
    assert!(
        text.contains("native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-node -> dbhelper -> openssl-sys)"),
        "{text}"
    );
}

#[test]
fn another_crate_enabling_the_sqlcipher_feature_fails() {
    let report = run("bad-transitive-feature", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::TransitiveCrypto, "pigeon-node")],
        "{text}"
    );
    assert!(
        text.contains("pigeon-node: Cargo.toml: enables feature `bundled-sqlcipher-vendored-openssl` of rusqlite (normal), which links openssl-src, openssl-sys; only pigeon-store may"),
        "{text}"
    );
}

#[test]
fn without_an_allow_list_the_sqlcipher_path_is_refused() {
    let report = run("bad-transitive-no-exception", false);
    let (pairs, text) = summary(&report);
    assert_eq!(
        pairs,
        vec![(Rule::TransitiveCrypto, "pigeon-store")],
        "{text}"
    );
    assert!(
        text.contains("(pigeon-store -> rusqlite -> libsqlite3-sys -> openssl-sys)"),
        "{text}"
    );
}

/// What the `pigeon-guards` binary must do on one fixture workspace.
struct BinaryExpectation {
    /// Directory name under `fixtures/`.
    fixture: &'static str,
    /// Expected exit code: 0 pass, 1 violations (`src/main.rs`).
    exit_code: i32,
    /// The rule that must appear in the report of a failing run, as its
    /// `[rule]` tag; `None` for a passing run.
    rule: Option<&'static str>,
}

const fn passes(fixture: &'static str) -> BinaryExpectation {
    BinaryExpectation {
        fixture,
        exit_code: 0,
        rule: None,
    }
}

const fn fails_with(fixture: &'static str, rule: &'static str) -> BinaryExpectation {
    BinaryExpectation {
        fixture,
        exit_code: 1,
        rule: Some(rule),
    }
}

/// Every workspace fixture directly under `fixtures/`. A new directory
/// needs a row here; [`every_fixture_directory_has_a_binary_expectation`]
/// fails until it has one. This is the only exit-code table: `tests/edges.rs`
/// checks the `edge-*` fixtures through the library, not the binary.
const BINARY_EXPECTATIONS: &[BinaryExpectation] = &[
    passes("pass"),
    passes("edge-crypto-platform"),
    passes("edge-node-platform"),
    passes("edge-core-image"),
    passes("edge-platform-win32"),
    passes("edge-new-device"),
    fails_with("bad-direction", "direction"),
    fails_with("bad-platform-edges", "direction"),
    fails_with("bad-image-edges", "direction"),
    fails_with("bad-win32-edges", "direction"),
    fails_with("bad-new-device-edges", "direction"),
    fails_with("bad-unsafe-leaf-member-table", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-root-lowered", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-table", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-features", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-fake-inheritance", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-fake-forbid", "unsafe-leaf"),
    fails_with("bad-unsafe-leaf-fake-entry", "unsafe-leaf"),
    fails_with("bad-codec-dependency", "codec-dependency"),
    fails_with("bad-crypto", "crypto"),
    fails_with("bad-platform-cfg", "platform-cfg"),
    fails_with("bad-path-dep", "path-dep"),
    fails_with("bad-sources", "source-scope"),
    fails_with("bad-crypto-rand", "crypto-rand"),
    fails_with("bad-rand09-outside-crypto", "rand09-outside-crypto"),
    fails_with("bad-crypto-rename", "crypto-rename"),
    fails_with("bad-security-random", "security-random"),
    fails_with("bad-security-random-nonos", "security-random"),
    fails_with("bad-security-random-crypto", "security-random"),
    fails_with("bad-draw-sites", "draw-site"),
    fails_with("bad-rng-impls", "rng-impl"),
    passes("pass-macro-rng"),
    fails_with("bad-macro-rng", "macro-rng"),
    passes("pass-generated-code"),
    fails_with("bad-generated-code", "generated-code"),
    fails_with("bad-platform-test-support", "platform-test-support"),
    fails_with("bad-crypto-test-support", "crypto-test-support"),
    fails_with("bad-sdk-test-support", "sdk-test-support"),
    passes("pass-dev-only-crypto-edges"),
    fails_with("bad-dev-only-crypto-edges", "direction"),
    fails_with("bad-lint-suppression", "lint-suppression"),
    fails_with("bad-clippy-cfg", "clippy-cfg"),
    passes("pass-clippy-cfg"),
    passes("pass-store-sqlcipher"),
    passes("pass-codec-lookalikes"),
    passes("pass-two-members-one-gateway"),
    fails_with("bad-transitive-feature-table", "transitive-crypto"),
    fails_with("bad-transitive-feature-table-weak", "transitive-crypto"),
    fails_with("bad-transitive-direct", "transitive-crypto"),
    fails_with("bad-transitive-indirect", "transitive-crypto"),
    fails_with("bad-transitive-feature", "transitive-crypto"),
    fails_with("bad-transitive-no-exception", "transitive-crypto"),
];

/// Directories of `fixtures/` that are not workspaces themselves but hold
/// more of them; `tests/adversarial.rs` runs the ones inside. `lint-gates` is the exception: it holds
/// probe sources that `tests/lint_gates.rs` builds in `temp_dir`, not workspaces.
const FIXTURE_CONTAINERS: &[&str] = &[
    "adversarial",
    "bad-crypto-exceptions",
    "clippy-bans",
    "lint-gates",
];

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// The names `fixtures/` is expected to hold: the table plus the containers.
fn expected_fixture_names() -> BTreeSet<String> {
    let table = common::unique_names(
        "BINARY_EXPECTATIONS",
        BINARY_EXPECTATIONS.iter().map(|row| row.fixture),
    );
    let containers = common::unique_names("FIXTURE_CONTAINERS", FIXTURE_CONTAINERS.iter().copied());
    let both: Vec<&str> = table
        .intersection(&containers)
        .map(String::as_str)
        .collect();
    assert!(
        both.is_empty(),
        "both a workspace and a container: {both:?}"
    );
    table.union(&containers).cloned().collect()
}

#[test]
fn every_fixture_directory_has_a_binary_expectation() {
    let on_disk = common::directory_names(&fixtures_root());
    if let Err(problem) = common::compare_in_both_directions(
        "BINARY_EXPECTATIONS",
        &on_disk,
        &expected_fixture_names(),
    ) {
        panic!("{problem}");
    }
}

#[test]
fn fixture_containers_are_not_workspaces() {
    for container in FIXTURE_CONTAINERS {
        let manifest = fixtures_root().join(container).join("Cargo.toml");
        assert!(
            !manifest.exists(),
            "{container} holds a Cargo.toml: move it to BINARY_EXPECTATIONS"
        );
    }
}

#[test]
fn a_fixture_missing_from_the_table_is_named_in_the_failure() {
    let on_disk: BTreeSet<String> = ["pass", "bad-new"].map(str::to_owned).into();
    let listed: BTreeSet<String> = ["pass"].map(str::to_owned).into();
    let message = common::compare_in_both_directions("TABLE", &on_disk, &listed)
        .expect_err("an unlisted fixture must fail");
    assert_eq!(message, "fixture directories missing from TABLE: bad-new");
}

#[test]
fn a_table_entry_missing_on_disk_is_named_in_the_failure() {
    let on_disk: BTreeSet<String> = ["pass"].map(str::to_owned).into();
    let listed: BTreeSet<String> = ["pass", "bad-gone"].map(str::to_owned).into();
    let message = common::compare_in_both_directions("TABLE", &on_disk, &listed)
        .expect_err("a listed fixture without a directory must fail");
    assert_eq!(
        message,
        "entries of TABLE with no fixture directory: bad-gone"
    );
}

#[test]
fn both_directions_are_reported_together() {
    let on_disk: BTreeSet<String> = ["a", "b"].map(str::to_owned).into();
    let listed: BTreeSet<String> = ["b", "c"].map(str::to_owned).into();
    let message = common::compare_in_both_directions("TABLE", &on_disk, &listed)
        .expect_err("both differences must fail");
    assert!(message.contains("missing from TABLE: a"), "{message}");
    assert!(message.contains("no fixture directory: c"), "{message}");
}

#[test]
fn identical_lists_compare_equal() {
    let names: BTreeSet<String> = ["a", "b"].map(str::to_owned).into();
    assert_eq!(
        common::compare_in_both_directions("TABLE", &names, &names),
        Ok(())
    );
}

#[test]
fn binary_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_pigeon-guards");
    for expectation in BINARY_EXPECTATIONS {
        let mut command = Command::new(bin);
        // A workspace with registry packages keeps a trimmed copy of
        // `cargo metadata` next to it (it cannot be resolved offline here).
        let kinds = fixtures_root()
            .join(expectation.fixture)
            .join("dependency-metadata.json");
        if kinds.is_file() {
            command.arg("--dependency-metadata").arg(&kinds);
        }
        let output = command
            .arg("--manifest-path")
            .arg(manifest(expectation.fixture))
            .output()
            .expect("run pigeon-guards");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(expectation.exit_code),
            "{}:\n{stderr}",
            expectation.fixture
        );
        if let Some(rule) = expectation.rule {
            assert!(
                stderr.contains(&format!("guards: [{rule}] ")),
                "{}: no [{rule}] violation reported:\n{stderr}",
                expectation.fixture
            );
        }
    }
}

#[test]
fn binary_exits_with_two_when_the_check_cannot_run() {
    let fixture = "does-not-exist";
    assert!(
        !fixtures_root().join(fixture).exists(),
        "{fixture} must stay absent for this test to mean anything"
    );
    let status = Command::new(env!("CARGO_BIN_EXE_pigeon-guards"))
        .arg("--manifest-path")
        .arg(manifest(fixture))
        .output()
        .expect("run pigeon-guards")
        .status;
    assert_eq!(status.code(), Some(2));
}
