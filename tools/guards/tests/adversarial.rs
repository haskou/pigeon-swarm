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
];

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

/// The violations as `(rule, crate)` pairs and as text.
fn summary(report: &Report) -> (Vec<(Rule, String)>, String) {
    let pairs = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.clone()))
        .collect();
    let text = report
        .violations
        .iter()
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
    assert!(report.violations.is_empty(), "{:?}", report.violations);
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

#[test]
fn binary_fails_on_every_reported_bypass() {
    let binary = env!("CARGO_BIN_EXE_pigeon-guards");
    for fixture in FIXTURES {
        let output = Command::new(binary)
            .arg("--manifest-path")
            .arg(manifest(fixture))
            .arg("--no-file-size")
            .output()
            .expect("run pigeon-guards");
        let expected = i32::from(*fixture != "assembled-build-probe");
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{fixture}:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
