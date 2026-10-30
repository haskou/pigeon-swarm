// SPDX-License-Identifier: AGPL-3.0-only
use super::{gate_problems, of_package, of_std};
use crate::clippybans::parse_list;
use crate::closure::Graph;
use crate::generated::block::{Block, Closure, Table};
use crate::generated::inventory::Inventory;
use crate::lockfile::{self, LockedPackage};
use std::path::Path;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// `base` is the documented package. `mid` and `top` depend on it (one directly,
/// one through `mid`), `gitlib` depends on it from a git source, `loner` does not,
/// and the workspace member `app` depends on `base` and `top`.
fn lock() -> String {
    let registry = |name: &str, dependencies: &[&str]| {
        let list: String = dependencies.iter().fold(String::new(), |text, dependency| {
            text + &format!(" \"{dependency}\",\n")
        });
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"aa\"\ndependencies = [\n{list}]\n\n"
        )
    };
    format!(
        "version = 4\n\n{}{}{}{}[[package]]\nname = \"gitlib\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/gitlib#abc\"\ndependencies = [\n \"base\",\n]\n\n[[package]]\nname = \"app\"\nversion = \"0.0.0\"\ndependencies = [\n \"base\",\n \"top\",\n]\n",
        registry("base", &[]),
        registry("mid", &["base"]),
        registry("top", &["mid"]),
        registry("loner", &[])
    )
}

const LIST: &str = "[[generated-closure]]\nmember = \"docs-base\"\ndocs-package = \"base\"\ndocs-version = \"1.0.0\"\n\n[[generated]]\nid = \"base-thing\"\nselector = \"methods-of\"\nitem = \"base::Thing\"\npackage = \"base\"\nversion = \"1.0.0\"\nmember = \"docs-base\"\ntriples = \"all\"\napplies-to = \"APPLIES\"\nconsumer = \"PS-760\"\nreason = \"raw call\"\nsource = \"test\"\n";

fn packages() -> Vec<LockedPackage> {
    lockfile::packages(&lock()).expect("the planted lock reads")
}

fn closure_of_base() -> Closure {
    let list = parse_list(&LIST.replace("APPLIES", "none")).expect("reads");
    list.tables
        .into_iter()
        .find_map(|table| match table {
            Table::Closure(closure) => Some(closure),
            _ => None,
        })
        .expect("a closure table")
}

#[test]
fn the_dependents_of_a_package_are_the_registry_and_git_crates_that_reach_it() {
    let packages = packages();
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).expect("graph");
    let found = of_package(&graph, &closure_of_base()).expect("locked");
    assert_eq!(
        found,
        [
            "gitlib 0.1.0 git+https://example.invalid/gitlib#abc",
            "mid 1.0.0 crates.io",
            "top 1.0.0 crates.io",
        ],
        "mid directly, top through mid, gitlib from git; not loner, not the workspace member, not base"
    );
}

#[test]
fn a_package_that_is_not_locked_has_no_dependents_list() {
    let packages = packages();
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).expect("graph");
    let mut closure = closure_of_base();
    closure.docs_version = "9.9.9".to_owned();
    assert!(of_package(&graph, &closure).is_err());
}

#[test]
fn every_registry_and_git_crate_could_extend_a_std_type() {
    let packages = packages();
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).expect("graph");
    let found = of_std(&graph);
    assert_eq!(found.len(), 5, "{found:?}");
    assert!(
        found.iter().all(|line| !line.starts_with("app ")),
        "{found:?}"
    );
}

fn gate(applies: &str, unread: Option<&[&str]>, inventory: &Inventory) -> Vec<String> {
    let mut text = LIST.replace("APPLIES", applies);
    if let Some(unread) = unread {
        let lines: String = unread
            .iter()
            .map(|line| ["    \"", line, "\",\n"].concat())
            .collect();
        text = text.replacen(
            "docs-version = \"1.0.0\"\n",
            &format!("docs-version = \"1.0.0\"\nunread = [\n{lines}]\n"),
            1,
        );
    }
    let list = parse_list(&text).expect("reads");
    let blocks: Vec<&Block> = list
        .tables
        .iter()
        .filter_map(|table| match table {
            Table::Block(block) => Some(&**block),
            _ => None,
        })
        .collect();
    let closures: Vec<&Closure> = list
        .tables
        .iter()
        .filter_map(|table| match table {
            Table::Closure(closure) => Some(closure),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    gate_problems(&blocks, &closures, &[], inventory, &mut out);
    out
}

fn reading(rows: &[&str]) -> Inventory {
    let unread: Vec<String> = rows
        .iter()
        .map(|item| format!("docs-base|{item}|read the source: no impl for a base type"))
        .collect();
    Inventory::parse("", "", &unread.join("\n")).expect("reads")
}

const THREE: [&str; 3] = [
    "gitlib 0.1.0 git+https://example.invalid/gitlib#abc",
    "mid 1.0.0 crates.io",
    "top 1.0.0 crates.io",
];

#[test]
fn a_staged_block_with_unread_dependents_passes() {
    assert_eq!(
        gate("none", Some(&THREE), &Inventory::empty()),
        Vec::<String>::new()
    );
}

#[test]
fn an_applied_block_with_unread_dependents_fails_and_names_them() {
    let found = gate("all", Some(&THREE), &Inventory::empty());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("3 locked crates"), "{found:?}");
    assert!(found[0].contains("gitlib 0.1.0"), "{found:?}");
}

#[test]
fn an_applied_block_whose_dependents_were_all_read_passes() {
    assert_eq!(
        gate("all", Some(&[]), &Inventory::empty()),
        Vec::<String>::new()
    );
}

#[test]
fn an_applied_block_without_a_recorded_unread_list_is_refused() {
    let found = gate("all", None, &Inventory::empty());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("no `unread` list"), "{found:?}");
}

#[test]
fn an_applied_block_passes_when_a_reviewed_row_covers_every_unread_crate() {
    let all = reading(&["gitlib 0.1.0", "mid 1.0.0", "top 1.0.0"]);
    assert_eq!(gate("all", Some(&THREE), &all), Vec::<String>::new());
}

#[test]
fn one_unread_crate_without_a_reviewed_row_keeps_the_block_refused() {
    let found = gate(
        "all",
        Some(&THREE),
        &reading(&["gitlib 0.1.0", "mid 1.0.0"]),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("1 locked crates"), "{found:?}");
    assert!(found[0].contains("top 1.0.0"), "{found:?}");
}

#[test]
fn a_reviewed_row_of_another_closure_does_not_count() {
    let other = Inventory::parse(
        "",
        "",
        "docs-other|mid 1.0.0|x\ndocs-other|top 1.0.0|x\ndocs-other|gitlib 0.1.0|x",
    )
    .expect("reads");
    assert_eq!(gate("all", Some(&THREE), &other).len(), 1);
}

fn std_block(applies: &str, unsourced: &str) -> String {
    format!(
        "[[generated]]\nid = \"std-thing\"\nselector = \"methods-of\"\nitem = \"std::fs::File\"\npackage = \"std\"\nversion = \"1.99.1\"\nmember = \"none\"\ntriples = \"all\"\napplies-to = \"{applies}\"\nconsumer = \"PS-773\"\nreason = \"raw call\"\nsource = \"test\"\nfeatures = \"sysroot\"\ngenerated-triples = \"x86_64-unknown-linux-gnu\"\nnightly = \"2026-10-01\"\nformat-version = 57\nexcluded = \"none\"\nunsourced = \"{unsourced}\"\nentries = 0\nchecksum = \"sha256:x\"\npaths = [\n]\n"
    )
}

fn std_gate(text: &str, unread: &[String], inventory: &Inventory) -> Vec<String> {
    let list = parse_list(text).expect("reads");
    let blocks: Vec<&Block> = list
        .tables
        .iter()
        .filter_map(|table| match table {
            Table::Block(block) => Some(&**block),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    gate_problems(&blocks, &[], unread, inventory, &mut out);
    out
}

fn five() -> Vec<String> {
    let graph_packages = packages();
    let graph = Graph::build(Path::new("Cargo.lock"), &graph_packages, &[]).expect("graph");
    of_std(&graph)
}

#[test]
fn an_applied_std_block_is_refused_while_any_locked_crate_is_unread() {
    let found = std_gate(&std_block("all", "none"), &five(), &Inventory::empty());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("5 locked crates"), "{found:?}");
}

#[test]
fn an_applied_std_block_passes_when_every_locked_crate_was_read() {
    assert_eq!(
        std_gate(&std_block("all", "none"), &[], &Inventory::empty()),
        Vec::<String>::new()
    );
}

#[test]
fn an_applied_std_block_with_a_platform_module_without_source_is_refused() {
    let text = std_block("all", "std::os::android [aarch64-linux-android]");
    let found = std_gate(&text, &[], &Inventory::empty());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("std::os::android"), "{found:?}");
    assert!(found[0].contains("no source"), "{found:?}");
}

#[test]
fn a_reviewed_row_accepts_a_platform_module_without_source() {
    let reviewed = Inventory::parse(
        "",
        "",
        "std|std::os::android|read std/src/os/android of the pinned toolchain: no impl for a File",
    )
    .expect("reads");
    let text = std_block("all", "std::os::android [aarch64-linux-android]");
    assert_eq!(std_gate(&text, &[], &reviewed), Vec::<String>::new());
}

#[test]
fn a_staged_std_block_with_a_platform_module_without_source_passes() {
    let text = std_block("none", "std::os::android [aarch64-linux-android]");
    assert_eq!(
        std_gate(&text, &five(), &Inventory::empty()),
        Vec::<String>::new()
    );
}
