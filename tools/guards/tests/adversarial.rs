// SPDX-License-Identifier: AGPL-3.0-only
//! Every bypass a review found in the guard, kept as a fixture under
//! `fixtures/adversarial/` (handbook: "Every escape a reviewer finds in a
//! guard becomes a permanent adversarial fixture"). Each test states what
//! the guard must report; the one known limitation is pinned as a pass, so
//! closing it means updating its test on purpose.

mod common;

use pigeon_guards::{Options, Report, Rule, check_workspace};
use std::path::{Path, PathBuf};
use std::process::Command;

const FIXTURES: &[&str] = &[
    "renamed-include",
    "inline-mod-path",
    "patch-path",
    "assembled-build-probe",
    "symlink",
    "include-concat",
    "node-modules-path",
    "macro-mod-name",
    "macro-meta-attribute",
    "macro-include-callsite",
    "macro-mod-token",
    "macro-mod-token-named",
    "cfg-test-positions",
    "paste-built-rand-path",
    "macro-rules-rand-path",
    "sysrng-lookalikes",
    "cross-file-rand-alias",
    "randomness-escapes",
    "cfg-test-in-macro-tree",
    "git-gateway-name",
    "draw-site-escapes",
    "shebang-comment",
    "cfg-invisible-space",
    "cfg-select-escapes",
    "lint-renamed-names",
    "lint-hyphenated-flags",
    "lint-inline-tables",
    "lint-split-flags",
    "lint-macro-fragment",
    "lint-negative-control-feature",
    "lint-negative-control-sdk-definition",
    "renamed-codec-package",
    "optional-codec-dependency",
    "target-codec-dependency",
    "git-codec-dependency",
    "rng-impl-escapes",
    "macro-rng-escapes",
    "generated-code-escapes",
    "string-channel-type-position",
    "test-tree-reach",
    "test-tree-clean",
    "case-folded-path",
];

/// The fixtures that are controls: the guard must accept them, so the binary test
/// of the bypasses skips them (their own test expects no violation).
const CLEAN_CONTROLS: &[&str] = &["test-tree-clean"];

fn adversarial_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/adversarial")
}

fn manifest(fixture: &str) -> PathBuf {
    adversarial_root().join(fixture).join("Cargo.toml")
}

#[test]
fn every_adversarial_directory_is_listed_and_every_entry_exists() {
    let on_disk = common::directory_names(&adversarial_root());
    let listed = common::unique_names("FIXTURES", FIXTURES.iter().copied());
    if let Err(problem) = common::compare_in_both_directions("FIXTURES", &on_disk, &listed) {
        panic!("{problem}");
    }
}

fn run(fixture: &str) -> Report {
    check_workspace(&manifest(fixture), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"))
}

/// The violations as `(rule, crate)` pairs and as text. The draw-site rule
/// (PS-242) is left out except in its own test: the fixtures of the other
/// rules name the OS generator in files that are not draw sites. The
/// generator-trait rule (PS-243) is left out too: lookalike fixtures alias
/// names such as `Generator`, and the rule has its own tests in
/// `tests/rng_impls.rs`. The macro-package and build-script rules (PS-376)
/// are left out as well: they have `tests/macro_rng.rs` and
/// `tests/generated_code.rs`. The clippy-cfg rule (PS-845) is left out too: `tests/clippy_cfg.rs`.
fn summary(report: &Report) -> (Vec<(Rule, String)>, String) {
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
        .map(|violation| (violation.rule, violation.crate_name.clone()))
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

fn assert_reports(fixture: &str, expected: &[(Rule, &str)], needles: &[&str]) {
    let (pairs, text) = summary(&run(fixture));
    let expected: Vec<(Rule, String)> = expected
        .iter()
        .map(|(rule, crate_name)| (*rule, (*crate_name).to_owned()))
        .collect();
    assert_eq!(pairs, expected, "{fixture}:\n{text}");
    for needle in needles {
        assert!(
            text.contains(needle),
            "{fixture}: missing `{needle}` in:\n{text}"
        );
    }
}

#[test]
fn renamed_include_is_reported() {
    assert_reports(
        "renamed-include",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:4: `include` named without `!`"],
    );
}

#[test]
fn path_inside_an_inline_module_resolves_like_rustc() {
    assert_reports(
        "inline-mod-path",
        &[
            (Rule::SourceScope, "pigeon-client"),
            (Rule::SourceScope, "pigeon-client"),
        ],
        &[
            "src/main.rs:9: #[path] mod \"ghost.rs\" names no existing file",
            "src/main.rs:5: #[path] mod pulls in \"../../../apps/client/x.rs\", outside the crate directory",
        ],
    );
}

#[test]
fn patched_path_crate_is_a_local_package() {
    assert_reports(
        "patch-path",
        &[(Rule::LocalPackage, "serde")],
        &["Cargo.lock:15: local package serde 1.0.228 (no source) is not a workspace member"],
    );
}

#[test]
fn assembled_build_probe_is_a_known_limitation() {
    // See tools/guards/src/cfgscan.rs, "Known limitations". If the guard
    // learns to see this, expect a [platform-cfg] violation for pigeon-net.
    let report = run("assembled-build-probe");
    // Since PS-376 the build script itself needs a row of the generated-code
    // rule, so the run is no longer clean; the limitation is that no
    // platform-cfg violation is reported for the assembled probe.
    let rules: Vec<Rule> = report.violations.iter().map(|v| v.rule).collect();
    assert_eq!(rules, [Rule::GeneratedCode], "{:?}", report.violations);
    assert_eq!(
        report.files_scanned, 2,
        "build.rs and src/lib.rs are both read"
    );
}

#[test]
fn symbolic_link_out_of_the_crate_is_reported() {
    assert_reports(
        "symlink",
        &[
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
        ],
        &[
            "src/plat: symbolic link inside the crate directory",
            "src/lib.rs:4: mod pulls in",
        ],
    );
}

#[test]
fn include_of_a_concat_of_pieces_is_unresolvable() {
    assert_reports(
        "include-concat",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:4: include!: argument `concat!(\"../../\", \"x.rs\")` cannot be located"],
    );
}

#[test]
fn path_into_node_modules_is_still_scanned() {
    assert_reports(
        "node-modules-path",
        &[(Rule::PlatformCfg, "pigeon-sdk")],
        &["src/node_modules/plat.rs:2: platform cfg `#[cfg(unix)]`"],
    );
}

#[test]
fn path_on_a_module_named_by_a_metavariable_is_unresolvable() {
    assert_reports(
        "macro-mod-name",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:6: #[path] mod: out-of-line `mod` inside a `macro_rules!` body"],
    );
}

#[test]
fn module_with_an_attribute_from_a_metavariable_is_unresolvable() {
    assert_reports(
        "macro-meta-attribute",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:7: mod: out-of-line `mod` inside a `macro_rules!` body"],
    );
}

#[test]
fn include_inside_a_macro_body_is_unresolvable() {
    assert_reports(
        "macro-include-callsite",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/a/b/c/m.rs:6: include!: inside a `macro_rules!` body"],
    );
}

#[test]
fn bare_mod_token_passed_to_a_macro_is_unresolvable() {
    assert_reports(
        "macro-mod-token",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:5: mod: `mod` that is neither `mod name;` nor `mod name { … }`"],
    );
}

#[test]
fn named_mod_passed_to_a_macro_without_its_semicolon_is_unresolvable() {
    assert_reports(
        "macro-mod-token-named",
        &[(Rule::SourceScope, "pigeon-sdk")],
        &["src/lib.rs:5: mod: `mod` that is neither `mod name;` nor `mod name { … }`"],
    );
}

#[test]
fn cfg_test_on_less_than_an_item_does_not_hide_normal_code() {
    // SL-PS130 E1, E2, C4: every draw after the attribute is reported.
    let lines = [6, 10, 14, 20, 25, 33, 44];
    let expected = vec![(Rule::SecurityRandom, "pigeon-node"); lines.len()];
    let needles: Vec<String> = lines
        .iter()
        .map(|line| {
            format!("pigeon-node: src/lib.rs:{line}: `rand::random` draws from `ThreadRng`")
        })
        .collect();
    let needles: Vec<&str> = needles.iter().map(String::as_str).collect();
    assert_reports("cfg-test-positions", &expected, &needles);
}

#[test]
fn paste_built_rand_path_is_a_known_limitation() {
    // See tools/guards/src/randscan.rs, "Known limitations": the scan never
    // expands macros, so `rand::[<ran dom>]()` inside `paste!` is invisible.
    // Only the plain spelling on line 11 is reported. If the guard learns to
    // see through `paste!`, expect a second finding on line 6 and update
    // this test on purpose.
    assert_reports(
        "paste-built-rand-path",
        &[(Rule::SecurityRandom, "pigeon-node")],
        &["pigeon-node: src/lib.rs:11: `rand::random` draws from `ThreadRng`"],
    );
    let (_, text) = summary(&run("paste-built-rand-path"));
    assert!(
        !text.contains("src/lib.rs:6:"),
        "limitation closed:\n{text}"
    );
}

#[test]
fn macro_rules_rand_fragment_is_reported_in_the_macro_body() {
    // PS-146: `rand::$function()` (line 8) is refused where the macro is
    // defined, whatever the invocation passes. The plain draw on line 31 is
    // reported too.
    assert_reports(
        "macro-rules-rand-path",
        &[
            (Rule::SecurityRandom, "pigeon-node"),
            (Rule::SecurityRandom, "pigeon-node"),
        ],
        &[
            "pigeon-node: src/lib.rs:8: `rand::$…`: a macro fragment names the function",
            "pigeon-node: src/lib.rs:31: `rand::random` draws from `ThreadRng`",
        ],
    );
}

#[test]
fn macro_rules_crate_path_fragment_is_a_known_limitation() {
    // `$krate::random()` (line 20, invoked as `draw_from!(rand)` on line 26)
    // names no `rand` crate in the source the guard reads, and it does not
    // expand macros. If the guard learns to see it, expect a finding on
    // line 20 and update this test on purpose.
    let (_, text) = summary(&run("macro-rules-rand-path"));
    for hidden in ["src/lib.rs:20:", "src/lib.rs:26:"] {
        assert!(!text.contains(hidden), "limitation closed:\n{text}");
    }
}

#[test]
fn sysrng_lookalikes_do_not_count_as_the_os_generator() {
    // SL-PS146: a decoy block (5), a decoy `if` (9), a local `struct SysRng`
    // (12), `use … as SysRng` (18), a parameter named `SysRng` (20, and the
    // call it feeds, 21), two bindings (25, 26) and a local `struct OsRng`
    // used as the argument (32). The genuine `&mut rand::rngs::SysRng` on
    // line 36 and the `&mut SysRng` on line 15 (the name is already refused
    // where it is defined) add nothing.
    let lines = [5, 9, 12, 18, 20, 21, 25, 26, 32];
    let expected = vec![(Rule::SecurityRandom, "pigeon-node"); lines.len()];
    let needles: Vec<String> = lines
        .iter()
        .map(|line| format!("pigeon-node: src/lib.rs:{line}: "))
        .collect();
    let needles: Vec<&str> = needles.iter().map(String::as_str).collect();
    assert_reports("sysrng-lookalikes", &expected, &needles);
    let (_, text) = summary(&run("sysrng-lookalikes"));
    for quiet in ["src/lib.rs:15:", "src/lib.rs:29:", "src/lib.rs:36:"] {
        assert!(!text.contains(quiet), "{quiet} reported:\n{text}");
    }
}

#[test]
fn raw_identifiers_turbofish_and_lookalikes_do_not_hide_randomness_in_any_crate() {
    // PS-236: pigeon-crypto (`rand09`) and a crate on `rand` 0.10 are scanned
    // alike. Crypto: a raw function name (5), a raw crate name (9), a raw
    // type name (12), a spaced turbofish (15), a raw constructor (19), a
    // constructor with a turbofish (23), a lookalike `OsRng` path (27), a
    // decoy block (31), a local `struct OsRng` (34) and a macro fragment
    // after the crate name (37). Node: the same raw and spaced spellings,
    // `r#thread_rng` and `r#SmallRng`, and a rooted turbofish (27).
    // Review SL-R-PS236 added, in both: the OS generator's name as a tuple
    // variant (crypto 47, node 37) and as a struct variant (50, 40), and
    // `rngs::mock::StepRng` (52, 42).
    let crypto_lines = [5, 9, 12, 15, 19, 23, 27, 31, 34, 37, 47, 50, 52];
    let node_lines = [5, 8, 11, 15, 19, 22, 27, 37, 40, 42];
    let mut expected = vec![(Rule::SecurityRandom, "pigeon-crypto"); crypto_lines.len()];
    expected.extend(vec![
        (Rule::SecurityRandom, "pigeon-node");
        node_lines.len()
    ]);
    let mut needles: Vec<String> = crypto_lines
        .iter()
        .map(|line| format!("pigeon-crypto: src/lib.rs:{line}: "))
        .collect();
    needles.extend(
        node_lines
            .iter()
            .map(|line| format!("pigeon-node: src/lib.rs:{line}: ")),
    );
    let needles: Vec<&str> = needles.iter().map(String::as_str).collect();
    assert_reports("randomness-escapes", &expected, &needles);
    // `r#OsRng` and `r#SysRng` are the OS generators' own names: accepted.
    let (_, text) = summary(&run("randomness-escapes"));
    for quiet in [
        "pigeon-crypto: src/lib.rs:42:",
        "pigeon-node: src/lib.rs:32:",
    ] {
        assert!(!text.contains(quiet), "{quiet} reported:\n{text}");
    }
}

#[test]
fn a_cfg_test_inside_a_macro_token_tree_does_not_hide_the_file_or_its_modules() {
    // SL-R-PS236: `hide!(#![cfg(test)])`, `hide![…]` and the paren-bodied
    // `macro_rules! m ( () => ( #![cfg(test)] ) )` are not the file's own
    // leading inner attribute. The draw in `src/lib.rs` (11) and in the
    // module it declares (`src/sub.rs`, 5) are reported in pigeon-crypto and
    // in a crate on `rand` 0.10; `src/leading.rs`, whose own first tokens are
    // `#![cfg(test)]` and which is reached only under `#[cfg(test)]`, is not.
    let mut expected = vec![(Rule::SecurityRandom, "pigeon-crypto"); 2];
    expected.extend(vec![(Rule::SecurityRandom, "pigeon-node"); 2]);
    assert_reports(
        "cfg-test-in-macro-tree",
        &expected,
        &[
            "pigeon-crypto: src/lib.rs:11: `rand09::random` draws from `ThreadRng`",
            "pigeon-crypto: src/sub.rs:5: `rand09::random` draws from `ThreadRng`",
            "pigeon-node: src/lib.rs:11: `rand::random` draws from `ThreadRng`",
            "pigeon-node: src/sub.rs:5: `rand::random` draws from `ThreadRng`",
        ],
    );
    let (_, text) = summary(&run("cfg-test-in-macro-tree"));
    assert!(!text.contains("leading.rs"), "{text}");
}

#[test]
fn the_os_generator_and_getrandom_cannot_hide_behind_an_alias_a_raw_name_or_a_rename() {
    // PS-242: `use … as` (6, 7, 8, 9), raw identifiers (12, 16), a manifest
    // rename of getrandom (8, 20), rustix's getrandom (24) and a path through
    // another module (28). Lines 34 and 35 (a name built by a macro) and 39 (an
    // alias made inside the approved site) are known limits, pinned as
    // passes. `src/nonce_source.rs` was the approved site of the node until
    // PS-774; it is none now, so its three names of `SysRng` (5, 7, 10) are
    // reported like any other and the rule has no approved file in this crate.
    let report = run("draw-site-escapes");
    let mut found: Vec<usize> = Vec::new();
    let mut in_nonce_source: Vec<usize> = Vec::new();
    for violation in report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::DrawSite)
    {
        let place = violation.detail.split(": ").next().unwrap_or_default();
        assert_eq!(violation.crate_name, "pigeon-node");
        let (file, line) = place.split_once(':').expect("a file and a line");
        let line: usize = line.parse().expect("a line number");
        match file {
            "src/lib.rs" => found.push(line),
            "src/nonce_source.rs" => in_nonce_source.push(line),
            _ => panic!("{violation}"),
        }
    }
    found.sort_unstable();
    found.dedup();
    in_nonce_source.sort_unstable();
    in_nonce_source.dedup();
    assert_eq!(in_nonce_source, [5, 7, 10], "{:?}", report.violations);
    // The constructors that seed from the OS without naming a generator
    // (43 to 45) are refused too.
    assert_eq!(
        found,
        [6, 7, 8, 9, 12, 16, 20, 24, 28, 43, 44, 45],
        "{:?}",
        report.violations
    );
}

#[test]
fn a_hand_written_generator_cannot_hide_in_a_header_a_macro_a_rename_or_a_widened_test_exemption() {
    // PS-243. headers.rs: comments inside the header (5), a header over
    // lines (8, the trait line), array and const-generic arguments (10, 11),
    // higher-ranked bounds (12, 13), a raw identifier (14), `unsafe impl`
    // (15), an `impl` on a line of its own after a derive (16), a where
    // clause with commas (17), a const argument with `>` in a bound before the
    // trait (25). Not reported: a trait argument that names the trait (18), a
    // const argument with `>` after the trait (19), and text in strings and
    // comments (22 to 24). fragments.rs: the trait comes from a fragment (7),
    // from `$crate::$fragment` (13) or from a `paste!` group (19); the
    // bodies of `plain_traits!` (25 to 28) are fine; the call that passes
    // `rand_core::RngCore` to `by_path_fragment!` (32) is refused (PS-367). alias_source.rs:4 is the
    // rename; `alias_user.rs` uses it and is not reported, because the rename
    // is. cut_off.rs:5 is a header that never ends. exemption.rs: only the
    // exact `#[cfg(test)]` exempts, so `all(test, …)` (6), `any(test, …)`
    // (9), `not(test)` (12), `cfg_attr` (15), a `#[test]` function (20) and
    // an attribute hidden in a macro call (24) are all reported, and so is
    // the item after the exempt ones (38); the exempt module (28, 29), item
    // (33) and unsafe item (36) are not.
    // PS-367. `macro_defs.rs`: a `#[macro_export]` macro written in one file
    // is refused where its body holds the `impl` (8) or takes the trait as a
    // fragment (17); `macro_users.rs` calls them without a trait name and is
    // clean. `derive_source.rs`: a `quote!` body of a procedural macro (8,
    // once for the `impl`, once for the trait name in the call; 9, the trait
    // is a `quote!` interpolation `#tr`).
    // `macro_arguments.rs`: a trait passed to a macro defined elsewhere, as
    // an identifier (5), a path (6), in a `{}` call (7), as a string (8), a
    // raw string (9), nested (10), as a path in a string (11), in a string
    // with other words (12, 13, an accepted false positive), in a function
    // body (16) and in a `macro_rules!` body (21); the lookalikes and the
    // negated group (25 to 31) are clean. `derives.rs`: `derive` and
    // attribute macros that name a trait (5, 8, 13 over lines, 17 under
    // `cfg_attr`, 20, 23 as a string, 26 as a path in a string, 30 doc text,
    // an accepted false positive); a derive of another name and doc text with
    // no trait (33 to 39) are clean. `limits.rs` is the documented limit,
    // pinned as a pass: a dependency macro or derive that spells the trait in
    // its own body, a `build.rs`-style writer with an `include!` of its
    // output (PS-376), and byte or undecoded-escape strings in a macro call,
    // name nothing here.
    let report = run("rng-impl-escapes");
    let mut found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::RngImpl)
        .map(|violation| {
            assert_eq!(violation.crate_name, "pigeon-node");
            violation
                .detail
                .splitn(3, ':')
                .take(2)
                .collect::<Vec<_>>()
                .join(":")
        })
        .collect();
    found.sort();
    let mut expected: Vec<String> = [
        ("alias_source", &[4][..]),
        ("cut_off", &[5]),
        ("derive_source", &[8, 8, 9]),
        ("derives", &[5, 8, 13, 17, 20, 23, 26, 30]),
        ("exemption", &[6, 9, 12, 15, 20, 24, 38]),
        ("fragments", &[7, 13, 19, 32]),
        ("headers", &[5, 8, 10, 11, 12, 13, 14, 15, 16, 17, 25]),
        ("macro_arguments", &[5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 21]),
        ("macro_defs", &[8, 17]),
    ]
    .iter()
    .flat_map(|(file, lines)| {
        lines
            .iter()
            .map(move |line| format!("src/{file}.rs:{line}"))
    })
    .collect();
    expected.sort();
    assert_eq!(found, expected, "{:?}", report.violations);
    assert!(
        report
            .violations
            .iter()
            .any(|violation| violation.detail.contains("never ends")),
        "{:?}",
        report.violations
    );
}

#[test]
fn a_shebang_that_opens_a_comment_hides_nothing_and_inner_attributes_are_not_shebangs() {
    // PS-242 review: line 1 of `src/lib.rs` is `#!/usr/bin/env pigeon /*`.
    // rustc strips it, so the draw (11), the generator (15) and the OS
    // seeding (19) below it are code and must be reported. The three
    // `attribute_*` files start with `#![cfg(test)]`, `#! [cfg(test)]` and
    // `#!/*c*/[cfg(test)]`: inner attributes, so test-only and not reported.
    // Two more must be reported: `nbsp_shebang.rs` (7) starts with `#!` and a
    // no-break space, which is no whitespace for rustc, so line 1 is a
    // shebang and the `/*` on it opens nothing; `bidi_attribute.rs` (1) starts
    // with `#!` and a left-to-right mark, which is whitespace for rustc, so
    // line 1 is an inner attribute followed by code.
    let report = run("shebang-comment");
    let mut places: Vec<String> = report
        .violations
        .iter()
        .map(|violation| {
            let place: Vec<&str> = violation.detail.splitn(3, ':').take(2).collect();
            format!("{}: {}", violation.rule, place.join(":"))
        })
        .collect();
    places.sort();
    assert_eq!(
        places,
        [
            "draw-site: src/bidi_attribute.rs:1",
            "draw-site: src/lib.rs:15",
            "draw-site: src/lib.rs:19",
            "draw-site: src/nbsp_shebang.rs:7",
            "security-random: src/lib.rs:11",
        ],
        "{:?}",
        report.violations
    );
}

#[test]
fn an_invisible_space_inside_a_platform_cfg_does_not_hide_it() {
    // PS-242 review r3: `#[cfg<U+200E>(unix)]` (4), `#[cfg_attr<U+200E>(windows,
    // inline)]` (7) and `cfg<U+200E>!(unix)` (11) compile (a left-to-right
    // mark is whitespace for rustc) and must be reported as platform cfgs.
    assert_reports(
        "cfg-invisible-space",
        &[(Rule::PlatformCfg, "pigeon-node"); 3],
        &[
            "pigeon-node: src/lib.rs:4: platform cfg",
            "pigeon-node: src/lib.rs:7: platform cfg",
            "pigeon-node: src/lib.rs:11: platform cfg",
        ],
    );
}

#[test]
fn cfg_select_escapes_are_refused() {
    // PS-802 review: the renamed import (9), the expression arm with a bare
    // `unix` (13), the `$p:meta` predicate (19), the macro forwarding the
    // call (27), the unclosed body (32), the re-export (34), the renamed
    // prelude-path import (35) and the macro argument (36) are all platform
    // hits.
    assert_reports(
        "cfg-select-escapes",
        &[(Rule::PlatformCfg, "pigeon-node"); 8],
        &[
            "pigeon-node: src/lib.rs:9: platform cfg",
            "pigeon-node: src/lib.rs:13: platform cfg",
            "pigeon-node: src/lib.rs:19: platform cfg",
            "pigeon-node: src/lib.rs:27: platform cfg",
            "pigeon-node: src/lib.rs:32: platform cfg",
            "pigeon-node: src/lib.rs:34: platform cfg",
            "pigeon-node: src/lib.rs:35: platform cfg",
            "pigeon-node: src/lib.rs:36: platform cfg",
        ],
    );
}

#[test]
fn a_git_package_named_like_the_gateway_is_not_the_gateway() {
    // SL-R-PS237: pigeon-node depends on a git package named `rusqlite`
    // that links openssl-sys; the entry of pigeon-store excuses only the
    // crates.io package its own lock entry names.
    assert_reports(
        "git-gateway-name",
        &[(Rule::TransitiveCrypto, "pigeon-node")],
        &[
            "pigeon-node: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-node -> rusqlite -> openssl-sys)",
        ],
    );
}

#[test]
fn cross_file_rand_alias_is_reported_where_it_is_made() {
    // The use in src/user.rs (`crate::alias::r::random()`) is a known
    // limitation: the scan is per file and resolves no imports. The alias
    // in src/alias.rs is refused, which closes the escape for any use.
    assert_reports(
        "cross-file-rand-alias",
        &[(Rule::SecurityRandom, "pigeon-node")],
        &["pigeon-node: src/alias.rs:4: alias `as r` in a `use` from rand"],
    );
    let report = run("cross-file-rand-alias");
    let (_, text) = summary(&report);
    assert!(!text.contains("user.rs"), "limitation closed:\n{text}");
    // lib.rs, alias.rs and user.rs are all read: the silence on user.rs is
    // the limitation, not a file the guard never reached.
    assert_eq!(report.files_scanned, 3, "{text}");
}

/// SL-PS098 finding 1a: the old names of the lints are aliases, and
/// `renamed_and_removed_lints` hides the rename warning.
#[test]
fn old_lint_names_are_suppressions_in_source_and_in_a_manifest() {
    assert_reports(
        "lint-renamed-names",
        &[(Rule::LintSuppression, "pigeon-proto"); 4],
        &[
            "pigeon-proto: crates/proto/Cargo.toml:13: `lints.clippy.disallowed_type` is set to `allow`",
            "pigeon-proto: crates/proto/Cargo.toml:14: `lints.clippy.disallowed_method` is set to `allow`",
            "pigeon-proto: src/lib.rs:5: `allow(clippy::disallowed_types)`",
            "pigeon-proto: src/lib.rs:8: `expect(clippy::disallowed_methods)`",
        ],
    );
}

/// SL-PS098 finding 1b and 3: rustc reads `-` as `_` in a lint name; the
/// `./dev` script and the dev image `Dockerfile` carry flags too.
#[test]
fn hyphenated_lint_names_in_flags_are_found_in_every_build_file() {
    assert_reports(
        "lint-hyphenated-flags",
        &[(Rule::LintSuppression, "(workspace)"); 3],
        &[
            "(workspace): dev:3: `-A clippy::disallowed-methods`",
            "(workspace): justfile:3: `-A clippy::disallowed-types`",
            "(workspace): tools/dev/Dockerfile:3: `-A clippy::disallowed_type`",
        ],
    );
}

/// SL-PS098 finding 1c: inline and dotted lints tables, at every height.
#[test]
fn inline_and_dotted_lints_tables_are_read() {
    assert_reports(
        "lint-inline-tables",
        &[
            (Rule::LintSuppression, "(workspace)"),
            (Rule::LintSuppression, "pigeon-crypto"),
            (Rule::LintSuppression, "pigeon-platform"),
            (Rule::LintSuppression, "pigeon-proto"),
        ],
        &[
            "(workspace): Cargo.toml:12: `workspace.lints.clippy.disallowed_types` is set to `allow`",
            "pigeon-crypto: crates/crypto/Cargo.toml:2: `lints.clippy.disallowed_types` is set to `allow`",
            "pigeon-platform: crates/platform/Cargo.toml:10: `lints.clippy.disallowed_types` is set to `allow`",
            "pigeon-proto: crates/proto/Cargo.toml:10: `lints.clippy.disallowed_methods` is set to `allow`",
        ],
    );
}

/// SL-PS098 finding 1d: a flag and its lint name on different lines.
#[test]
fn flags_split_across_lines_are_found() {
    assert_reports(
        "lint-split-flags",
        &[(Rule::LintSuppression, "(workspace)"); 2],
        &[
            "(workspace): .cargo/config.toml:4: `-A clippy::disallowed_types`",
            "(workspace): justfile:3: `-A clippy::disallowed_methods`",
        ],
    );
}

/// The heuristic: a macro that turns a lint name into an `allow` is not
/// expanded, but the name handed to it is reported.
#[test]
fn a_lint_name_handed_to_a_macro_is_reported() {
    assert_reports(
        "lint-macro-fragment",
        &[(Rule::LintSuppression, "pigeon-proto")],
        &[
            "pigeon-proto: src/lib.rs:11: `clippy::disallowed_types` is named outside a `deny`/`forbid` attribute",
        ],
    );
}

/// The examples behind `lint-negative-controls` must never compile by
/// default: only the own definition and `required-features` of `pigeon-crypto`
/// and `pigeon-sdk` are fine (the sdk's definition as an empty list). The
/// fixture's sdk manifest has the pass lines (the empty definition, line 10,
/// and the example, line 16) and three escapes (a `default` array, another
/// feature, a `[[test]]`), and `pigeon-core` and `pigeon-cli` plant the
/// outside definition and the enabling through a dependency. The non-empty
/// and the multi-line definition cannot share a manifest with the empty one
/// (one key per manifest): the non-empty one has its own fixture,
/// `lint-negative-control-sdk-definition` (test below), and the multi-line one
/// stays a unit test of `negative_control_enabling`.
#[test]
fn the_negative_control_feature_cannot_be_enabled_outside_its_test() {
    assert_reports(
        "lint-negative-control-feature",
        &[
            (Rule::LintSuppression, "(workspace)"),
            (Rule::LintSuppression, "pigeon-cli"),
            (Rule::LintSuppression, "pigeon-core"),
            (Rule::LintSuppression, "pigeon-crypto"),
            (Rule::LintSuppression, "pigeon-platform"),
            (Rule::LintSuppression, "pigeon-sdk"),
            (Rule::LintSuppression, "pigeon-sdk"),
            (Rule::LintSuppression, "pigeon-sdk"),
        ],
        &[
            "(workspace): justfile:3: `lint-negative-controls` is named in a build file",
            "pigeon-cli: crates/cli/Cargo.toml:13: `lint-negative-controls` is enabled or named here",
            "pigeon-core: crates/core/Cargo.toml:10: `lint-negative-controls` is enabled or named here",
            "pigeon-crypto: crates/crypto/Cargo.toml:14: `lint-negative-controls` is enabled or named here",
            "pigeon-platform: crates/platform/Cargo.toml:10: `lint-negative-controls` is enabled or named here",
            "pigeon-sdk: crates/sdk/Cargo.toml:11: `lint-negative-controls` is enabled or named here",
            "pigeon-sdk: crates/sdk/Cargo.toml:12: `lint-negative-controls` is enabled or named here",
            "pigeon-sdk: crates/sdk/Cargo.toml:20: `lint-negative-controls` is enabled or named here",
        ],
    );
}

/// PS-995 (mutant m31 of PS-816): the `pigeon-sdk` definition of
/// `lint-negative-controls` is a finding unless it is exactly `[]`, so it
/// cannot pull another feature along. The fixture holds a non-empty definition
/// (line 11) next to the allowed example requirement; the empty definition is
/// the pass case of `lint-negative-control-feature`. The name matches
/// `negative_control`, the filter the mutation run selects.
#[test]
fn a_non_empty_negative_control_definition_in_the_sdk_manifest_is_a_finding() {
    assert_reports(
        "lint-negative-control-sdk-definition",
        &[(Rule::LintSuppression, "pigeon-sdk")],
        &[
            "pigeon-sdk: crates/sdk/Cargo.toml:11: `lint-negative-controls` is enabled or named here",
        ],
    );
}

#[test]
fn a_codec_library_under_another_name_is_still_a_codec_library() {
    // PS-354: the rule reads the real package of `cargo metadata`, so an alias,
    // a dependency table with `package = …` and a renamed workspace key all
    // count; the image crate renames freely.
    assert_reports(
        "renamed-codec-package",
        &[
            (Rule::CodecDependency, "pigeon-core"),
            (Rule::CodecDependency, "pigeon-net"),
            (Rule::CodecDependency, "pigeon-node"),
        ],
        &[
            "pigeon-core: depends on image-codec library png (as `picture`) (normal)",
            "pigeon-net: depends on image-codec library image-webp (as `decoder`) (normal)",
            "pigeon-node: depends on image-codec library zune-jpeg (as `thumb`) (normal)",
        ],
    );
}

#[test]
fn an_optional_codec_dependency_is_still_a_codec_dependency() {
    // PS-362: `optional = true` does not hide a dependency from `cargo metadata`,
    // and a feature can switch it on, so plain, renamed and prefix-pattern
    // (`libwebp*`, `mozjpeg*`) names all count. pigeon-image holds its own.
    assert_reports(
        "optional-codec-dependency",
        &[
            (Rule::CodecDependency, "pigeon-core"),
            (Rule::CodecDependency, "pigeon-core"),
            (Rule::CodecDependency, "pigeon-node"),
        ],
        &[
            "pigeon-core: depends on image-codec library libwebp-sys2 (normal)",
            "pigeon-core: depends on image-codec library image (as `bitmap`) (normal)",
            "pigeon-node: depends on image-codec library mozjpeg-sys (normal)",
        ],
    );
}

#[test]
fn a_target_specific_codec_dependency_is_still_a_codec_dependency() {
    // PS-362: the codec libraries sit in pigeon-platform, the one crate that may
    // carry `cfg`, under a `cfg(...)` key, a plain triple and a dev table, so the
    // codec rule is the only one that fires. pigeon-image holds its own.
    assert_reports(
        "target-codec-dependency",
        &[
            (Rule::CodecDependency, "pigeon-platform"),
            (Rule::CodecDependency, "pigeon-platform"),
            (Rule::CodecDependency, "pigeon-platform"),
        ],
        &[
            "pigeon-platform: depends on image-codec library turbojpeg (normal)",
            "pigeon-platform: depends on image-codec library webp (normal)",
            "pigeon-platform: depends on image-codec library zune-core (dev)",
        ],
    );
}

#[test]
fn a_git_codec_dependency_is_still_a_codec_dependency() {
    // PS-362: the rule reads the package name, not the registry, so git sources
    // (plain, renamed, pinned by revision) count; pigeon-image takes one too.
    assert_reports(
        "git-codec-dependency",
        &[
            (Rule::CodecDependency, "pigeon-core"),
            (Rule::CodecDependency, "pigeon-net"),
            (Rule::CodecDependency, "pigeon-node"),
        ],
        &[
            "pigeon-core: depends on image-codec library lodepng (normal)",
            "pigeon-net: depends on image-codec library png (normal)",
            "pigeon-node: depends on image-codec library image-webp (as `decoder`) (normal)",
        ],
    );
}

#[test]
fn binary_fails_on_every_reported_bypass() {
    let binary = env!("CARGO_BIN_EXE_pigeon-guards");
    for fixture in FIXTURES
        .iter()
        .filter(|fixture| !CLEAN_CONTROLS.contains(fixture))
    {
        let mut command = Command::new(binary);
        // A workspace with registry packages keeps a trimmed copy of
        // `cargo metadata` next to it (PS-376; see tests/macro_rng.rs).
        let kinds = adversarial_root()
            .join(fixture)
            .join("dependency-metadata.json");
        if kinds.is_file() {
            command.arg("--dependency-metadata").arg(&kinds);
        }
        let output = command
            .arg("--manifest-path")
            .arg(manifest(fixture))
            .output()
            .expect("run pigeon-guards");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{fixture}:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn binary_passes_on_every_clean_control() {
    let binary = env!("CARGO_BIN_EXE_pigeon-guards");
    for fixture in CLEAN_CONTROLS {
        let output = Command::new(binary)
            .arg("--manifest-path")
            .arg(manifest(fixture))
            .output()
            .expect("run pigeon-guards");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{fixture}:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Runs `cargo` with `arguments` (then `--locked --offline`, then `after`) in the tooling workspace of
/// the string-channel fixture, with a
/// target directory of its own so no build output lands in the repository. `CLIPPY_CONF_DIR` is
/// dropped for the reason `tests/clippy_bans.rs` gives.
fn swarm_cargo(arguments: &[&str], after: &[&str], target: &Path) -> std::process::Output {
    Command::new(env!("CARGO"))
        .args(arguments)
        .args(["--locked", "--offline"])
        .args(after)
        .current_dir(adversarial_root().join("string-channel-type-position/tools/swarm"))
        .env("CARGO_TARGET_DIR", target)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("CLIPPY_CONF_DIR")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo can be started")
}

#[test]
fn a_string_a_macro_parses_into_a_type_is_refused_though_stable_clippy_passes() {
    // The guard names the one string of the leaking crate and nothing in the control crate.
    let report = run("string-channel-type-position");
    let found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyCfg)
        .map(|violation| {
            format!(
                "{} {}",
                violation.crate_name,
                violation
                    .detail
                    .split(": a string literal")
                    .next()
                    .unwrap_or_default()
            )
        })
        .collect();
    assert_eq!(
        found,
        ["swarm-leaky tools/swarm/leaky/src/lib.rs:9"],
        "{:?}",
        report.violations
    );
    // The gap is real: stable clippy passes the file, and the product build of the same file fails.
    let target =
        std::env::temp_dir().join(format!("td-ps855-string-channel-{}", std::process::id()));
    let lint_run = swarm_cargo(
        &["clippy", "-p", "swarm-leaky"],
        &["--", "-D", "warnings"],
        &target,
    );
    let product = swarm_cargo(&["check", "-p", "swarm-leaky"], &[], &target);
    let control = swarm_cargo(&["check", "-p", "swarm-clean"], &[], &target);
    let _ = std::fs::remove_dir_all(&target);
    let clippy_stderr = String::from_utf8_lossy(&lint_run.stderr);
    let product_stderr = String::from_utf8_lossy(&product.stderr);
    assert!(
        lint_run.status.success(),
        "stable clippy must pass the fixture:\n{clippy_stderr}"
    );
    assert!(
        !product.status.success() && product_stderr.contains("evaluation panicked"),
        "the product build must differ from the clippy build:\n{product_stderr}"
    );
    assert!(control.status.success(), "the control crate builds");
}

#[test]
fn product_code_reaching_the_test_or_bench_folder_is_refused() {
    assert_reports(
        "test-tree-reach",
        &[
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
        ],
        &[
            "src/lib.rs:4: #[path] mod pulls in \"../tests/reached_by_path.rs\", inside the crate's tests/ or benches/ folder",
            "src/lib.rs:6: #[path] mod pulls in \"../benches/reached_by_path_bench.rs\", inside the crate's tests/ or benches/ folder",
            "src/lib.rs:8: include! pulls in \"../tests/reached_by_include.rs\", inside the crate's tests/ or benches/ folder",
            "src/lib.rs:9: include! pulls in \"../benches/reached_by_include_bench.rs\", inside the crate's tests/ or benches/ folder",
        ],
    );
}

#[test]
fn test_code_and_files_of_the_test_folders_may_reach_their_own_folder() {
    assert_reports("test-tree-clean", &[], &[]);
}

#[test]
fn folded_spellings_of_the_test_and_bench_folders_are_refused() {
    // Where the file system folds case and Unicode (the APFS host, the build
    // container) the reference resolves and the spelling check refuses it;
    // where it does not, the reference names no existing file. One refusal per
    // reference either way, so the expectation holds on both.
    assert_reports(
        "case-folded-path",
        &[
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
            (Rule::SourceScope, "pigeon-sdk"),
        ],
        &[
            "src/lib.rs:4: #[path] mod",
            "src/lib.rs:6: #[path] mod",
            "src/lib.rs:8: include!",
            "src/lib.rs:9: include!",
        ],
    );
}
