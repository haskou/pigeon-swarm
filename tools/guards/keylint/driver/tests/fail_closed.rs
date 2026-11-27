// SPDX-License-Identifier: AGPL-3.0-only
//! Fail-closed controls (SL-PS799 holder, FAIL CLOSED): each condition that would let the lint forbid
//! nothing makes the build fail instead. Every test starts from the clean workspace, which passes.

mod common;

use common::{Run, Scratch, Setup, cargo_check};
use std::fs;
use std::path::Path;

fn run_with(
    scratch: &Scratch,
    workspace: &Path,
    environment: Vec<(&'static str, Option<String>)>,
) -> Run {
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    cargo_check(&Setup {
        workspace,
        reports: &reports,
        target: &target,
        all_features: true,
        environment,
    })
}

fn assert_refused(run: &Run, needle: &str) {
    assert!(!run.success, "the build must fail, but it passed");
    let in_a_message = run
        .errors
        .iter()
        .any(|error| error.message.contains(needle));
    assert!(
        run.stderr.contains(needle) || in_a_message,
        "the output should mention `{needle}`:\n{}\n{:?}",
        run.stderr,
        run.errors
    );
}

#[test]
fn the_clean_workspace_passes_so_the_controls_below_start_from_green() {
    let scratch = Scratch::new("fc-green");
    let run = run_with(&scratch, &scratch.workspace("clean"), Vec::new());
    assert!(run.success, "{}", run.stderr);
}

#[test]
fn a_missing_workspace_root_variable_fails_the_build() {
    let scratch = Scratch::new("fc-root");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_ROOT", None)],
    );
    assert_refused(&run, "KEYLINT_ROOT is not set");
}

#[test]
fn a_missing_or_unknown_macro_origin_mode_fails_the_build() {
    let scratch = Scratch::new("fc-macro-origin");
    let missing = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_MACRO_ORIGIN", None)],
    );
    assert_refused(&missing, "KEYLINT_MACRO_ORIGIN is not set");
    let unknown = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_MACRO_ORIGIN", Some("off".to_owned()))],
    );
    assert_refused(
        &unknown,
        "KEYLINT_MACRO_ORIGIN must be `judge`, `judge-product` or `collect`",
    );
}

#[test]
fn a_missing_report_folder_variable_fails_the_build() {
    let scratch = Scratch::new("fc-reports");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_REPORT_DIR", None)],
    );
    assert_refused(&run, "KEYLINT_REPORT_DIR is not set");
}

#[test]
fn a_report_folder_that_does_not_exist_fails_the_build() {
    let scratch = Scratch::new("fc-reportdir");
    let missing = scratch.folder("missing").join("nowhere");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![(
            "KEYLINT_REPORT_DIR",
            Some(missing.to_string_lossy().into_owned()),
        )],
    );
    assert_refused(&run, "is not a folder");
}

#[test]
fn a_relative_workspace_root_fails_the_build() {
    let scratch = Scratch::new("fc-relative");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_ROOT", Some("crates".to_owned()))],
    );
    assert_refused(&run, "must be an absolute path");
}

#[test]
fn a_missing_suppression_table_variable_fails_the_build() {
    let scratch = Scratch::new("fc-rows-missing");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_SUPPRESSION_ROWS", None)],
    );
    assert_refused(&run, "KEYLINT_SUPPRESSION_ROWS is not set");
}

#[test]
fn a_relative_or_unreadable_suppression_table_fails_the_build() {
    let scratch = Scratch::new("fc-rows-path");
    let relative = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![("KEYLINT_SUPPRESSION_ROWS", Some("table.txt".to_owned()))],
    );
    assert_refused(&relative, "must be an absolute path");
    let missing = scratch.folder("rows").join("nowhere.txt");
    let unreadable = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![(
            "KEYLINT_SUPPRESSION_ROWS",
            Some(missing.to_string_lossy().into_owned()),
        )],
    );
    assert_refused(&unreadable, "cannot read the suppression table");
}

#[test]
fn a_malformed_suppression_table_fails_the_build() {
    let scratch = Scratch::new("fc-rows-malformed");
    let table = scratch.folder("rows").join("table.txt");
    for (name, text) in [
        ("unknown directive", "rows a b c\n"),
        (
            "directory row",
            "row pigeon-crypto src/kdf disallowed_types\nsite f fn_item 0000000000000000000000000000000000000000000000000000000000000000\n",
        ),
        (
            "zero sites",
            "row pigeon-crypto src/a.rs disallowed_types\n",
        ),
    ] {
        fs::write(&table, text).expect("write");
        let run = run_with(
            &scratch,
            &scratch.workspace("clean"),
            vec![(
                "KEYLINT_SUPPRESSION_ROWS",
                Some(table.to_string_lossy().into_owned()),
            )],
        );
        assert!(!run.success, "{name} must fail the build");
        assert!(run.stderr.contains("table.txt"), "{name}: {}", run.stderr);
    }
}

#[test]
fn a_key_list_without_libsignal_rows_fails_the_build() {
    let scratch = Scratch::new("fc-norows");
    let workspace = scratch.workspace("clean");
    fs::write(
        workspace.join("crates/crypto/clippy.toml"),
        "disallowed-types = [{ path = \"argon2::Argon2\", reason = \"x\" }]\n",
    )
    .expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "no `disallowed-types` row for a libsignal key type",
    );
}

#[test]
fn a_missing_key_list_fails_the_build() {
    let scratch = Scratch::new("fc-nofile");
    let workspace = scratch.workspace("clean");
    fs::remove_file(workspace.join("crates/crypto/clippy.toml")).expect("remove");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "cannot read the key list",
    );
}

#[test]
fn a_malformed_key_list_fails_the_build() {
    let scratch = Scratch::new("fc-badtoml");
    let workspace = scratch.workspace("clean");
    fs::write(
        workspace.join("crates/crypto/clippy.toml"),
        "disallowed-types = [\n",
    )
    .expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "not valid TOML",
    );
}

#[test]
fn a_key_path_that_a_dependency_no_longer_defines_fails_the_build() {
    let scratch = Scratch::new("fc-moved");
    let workspace = scratch.workspace("clean");
    let path = workspace.join("crates/crypto/clippy.toml");
    let text = fs::read_to_string(&path).expect("read");
    fs::write(
        &path,
        text.replace(
            "libsignal_core::curve::PrivateKey",
            "libsignal_core::curve::MovedKey",
        ),
    )
    .expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "no longer resolves at `MovedKey`",
    );
}

fn assert_row_refused(replacement: &str, scratch_name: &str, needle: &str) {
    let scratch = Scratch::new(scratch_name);
    let workspace = scratch.workspace("clean");
    let path = workspace.join("crates/crypto/clippy.toml");
    let text = fs::read_to_string(&path).expect("read");
    let changed = text.replace("libsignal_core::curve::PrivateKey", replacement);
    assert_ne!(changed, text, "the control must change a row");
    fs::write(&path, changed).expect("write");
    assert_refused(&run_with(&scratch, &workspace, Vec::new()), needle);
}

#[test]
fn a_key_path_that_names_an_alias_fails_the_build() {
    assert_row_refused(
        "libsignal_core::curve::KeyAlias",
        "fc-alias",
        "names `KeyAlias`, which is not a struct, enum or union",
    );
}

#[test]
fn a_key_path_that_names_a_function_fails_the_build() {
    assert_row_refused(
        "libsignal_core::curve::generate",
        "fc-function",
        "names `generate`, which is not a struct, enum or union",
    );
}

#[test]
fn a_key_path_through_something_that_is_not_a_module_fails_the_build() {
    assert_row_refused(
        "libsignal_core::curve::KeyPair::PrivateKey",
        "fc-notmodule",
        "names `KeyPair`, which is not a module",
    );
}

#[test]
fn an_adapter_crate_without_the_keys_module_fails_the_build() {
    let scratch = Scratch::new("fc-nokeys");
    let workspace = scratch.workspace("clean");
    let lib = workspace.join("crates/crypto/src/lib.rs");
    let text = fs::read_to_string(&lib).expect("read");
    fs::rename(
        workspace.join("crates/crypto/src/keys"),
        workspace.join("crates/crypto/src/vault"),
    )
    .expect("rename");
    fs::write(
        &lib,
        text.replace("mod keys;", "mod vault;")
            .replace("keys::", "vault::"),
    )
    .expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "must declare the module `keys` exactly once, found 0",
    );
}

#[test]
fn an_adapter_crate_where_no_key_type_resolves_fails_the_build() {
    let scratch = Scratch::new("fc-unresolved");
    let workspace = scratch.workspace("clean");
    let rows =
        "disallowed-types = [{ path = \"libsignal_absent::curve::PublicKey\", reason = \"x\" }]\n";
    fs::write(workspace.join("crates/crypto/clippy.toml"), rows).expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "no key type of the key list resolves in the adapter crate",
    );
}

#[test]
fn a_driver_binary_that_does_not_exist_fails_the_build() {
    let scratch = Scratch::new("fc-nodriver");
    let run = run_with(
        &scratch,
        &scratch.workspace("clean"),
        vec![(
            "RUSTC_WORKSPACE_WRAPPER",
            Some("/nonexistent/keylint-driver".to_owned()),
        )],
    );
    assert!(!run.success, "cargo must not pass without the driver");
}

#[test]
fn the_driver_started_outside_cargo_fails() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keylint-driver"))
        .args(["rustc", "--crate-name", "x", "x.rs"])
        .env_remove("CARGO_PKG_NAME")
        .env("KEYLINT_ROOT", "/")
        .env("KEYLINT_REPORT_DIR", "/")
        .output()
        .expect("start the driver");
    assert!(!output.status.success());
}

#[test]
fn the_driver_reports_the_commit_of_the_compiler_it_was_built_with() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_keylint-driver"))
        .arg("--keylint-pin")
        .output()
        .expect("start the driver");
    let reported = String::from_utf8(output.stdout).expect("UTF-8");
    let rustc = std::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("start rustc");
    let version = String::from_utf8(rustc.stdout).expect("UTF-8");
    let commit = version
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
        .expect("commit-hash line");
    assert_eq!(reported.trim(), commit);
}

fn without_the_gate(workspace: &Path) {
    let file = workspace.join("crates/crypto/src/keys/mod.rs");
    let text = fs::read_to_string(&file).expect("read");
    let start = text.find("#![cfg_attr(").expect("the gate");
    let end = start + text[start..].find(")]\n").expect("end of the gate") + 3;
    fs::write(&file, format!("{}{}", &text[..start], &text[end..])).expect("write");
}

#[test]
fn an_adapter_without_the_audit_gate_fails_the_build() {
    let scratch = Scratch::new("fc-nogate");
    let workspace = scratch.workspace("clean");
    without_the_gate(&workspace);
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "must carry the audit gate",
    );
}

#[test]
fn a_second_audit_gate_fails_the_build() {
    let scratch = Scratch::new("fc-twogates");
    let workspace = scratch.workspace("clean");
    let file = workspace.join("crates/crypto/src/keys/mod.rs");
    let text = fs::read_to_string(&file).expect("read");
    let start = text.find("#![cfg_attr(").expect("the gate");
    let end = start + text[start..].find(")]\n").expect("end of the gate") + 3;
    let gate = text[start..end].to_owned();
    fs::write(&file, text.replacen(&gate, &format!("{gate}{gate}"), 1)).expect("write");
    assert_refused(&run_with(&scratch, &workspace, Vec::new()), "found 2");
}

#[test]
fn a_file_of_the_adapter_that_does_not_parse_fails_the_build_even_when_no_module_loads_it() {
    let scratch = Scratch::new("fc-unparsable");
    let workspace = scratch.workspace("clean");
    fs::write(workspace.join("crates/crypto/src/keys/orphan.rs"), "fn (\n").expect("write");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "cannot be parsed",
    );
}

#[test]
fn a_symbolic_link_in_the_adapter_folder_fails_the_build() {
    let scratch = Scratch::new("fc-symlink");
    let workspace = scratch.workspace("clean");
    fs::write(workspace.join("outside.rs"), "pub fn hidden() {}\n").expect("write");
    std::os::unix::fs::symlink(
        workspace.join("outside.rs"),
        workspace.join("crates/crypto/src/keys/link.rs"),
    )
    .expect("create the link");
    assert_refused(
        &run_with(&scratch, &workspace, Vec::new()),
        "is a symbolic link",
    );
}

#[test]
fn a_draw_row_whose_generator_resolves_in_no_loaded_crate_fails_the_build() {
    // `pigeon-crypto` has `random::fill`, a row of `DRAW_SITES` that lists `rand_core::OsRng`, and
    // loads no crate that defines it. The path moved or the crate left while the draw still compiles: the
    // rule would exempt nothing and judge nothing, so the build fails instead.
    let scratch = Scratch::new("fc-draw-generator");
    let run = run_with(
        &scratch,
        &scratch.workspace("random/no-generator"),
        Vec::new(),
    );
    assert_refused(&run, "resolves in no loaded crate");
}
