// SPDX-License-Identifier: AGPL-3.0-only
use super::{Reading, documented, expected, manifest, missing, pins};
use crate::generated::testsupport::{Builder, Scratch};
use serde_json::json;
use std::collections::BTreeMap;

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const GIT: &str = "git+https://example.invalid/repo.git?rev=abc123#abc123def";

fn package(name: &str, version: &str, source: Option<&str>, library: bool) -> serde_json::Value {
    json!({
        "id": format!("{name} {version}"), "name": name, "version": version, "source": source,
        "targets": [{"kind": [if library { "lib" } else { "bin" }]}]
    })
}

fn node(name: &str, version: &str, features: &[&str]) -> serde_json::Value {
    json!({"id": format!("{name} {version}"), "features": features, "deps": []})
}

/// A resolve node with edges: `(package id, kind)`, kind `null` for a normal one.
fn node_with(name: &str, version: &str, deps: &[(&str, Option<&str>)]) -> serde_json::Value {
    let deps: Vec<serde_json::Value> = deps
        .iter()
        .map(|(pkg, kind)| json!({"pkg": pkg, "dep_kinds": [{"kind": kind, "target": null}]}))
        .collect();
    json!({"id": format!("{name} {version}"), "features": [], "deps": deps})
}

fn metadata() -> String {
    json!({
        "packages": [
            package("member", "0.0.0", None, true),
            package("tokio", "1.54.1", Some(REGISTRY), true),
            package("rand", "0.9.5", Some(REGISTRY), true),
            package("rand", "0.10.3", Some(REGISTRY), true),
            package("forked", "0.1.0", Some(GIT), true),
            package("tool", "1.0.0", Some(REGISTRY), false),
        ],
        "resolve": {"nodes": [
            node_with("member", "0.0.0", &[
                ("tokio 1.54.1", None), ("rand 0.9.5", None), ("rand 0.10.3", None),
                ("forked 0.1.0", None), ("tool 1.0.0", None),
            ]),
            node("tokio", "1.54.1", &["default", "fs", "process"]),
            node("rand", "0.9.5", &[]),
            node("rand", "0.10.3", &["std"]),
            node("forked", "0.1.0", &[]),
            node("tool", "1.0.0", &[]),
        ]}
    })
    .to_string()
}

#[test]
fn expected_lists_registry_and_git_packages_and_not_the_workspace() {
    let found = expected(&metadata()).expect("reads");
    assert!(found.contains(&("tokio".to_owned(), "1.54.1".to_owned())));
    assert!(found.contains(&("forked".to_owned(), "0.1.0".to_owned())));
    assert!(found.contains(&("tool".to_owned(), "1.0.0".to_owned())));
    assert!(!found.iter().any(|(name, _)| name == "member"));
}

#[test]
fn metadata_that_is_not_cargo_metadata_is_refused() {
    assert!(expected("not json").is_err());
    assert!(expected("{}").is_err());
    assert!(pins("{\"packages\": []}").is_err());
}

#[test]
fn pins_skip_binary_only_packages_and_drop_the_default_feature() {
    let found = pins(&metadata()).expect("reads");
    assert!(found.iter().all(|pin| pin.package != "tool"));
    let tokio = found
        .iter()
        .find(|pin| pin.package == "tokio")
        .expect("tokio");
    assert_eq!(tokio.features, ["fs", "process"]);
}

#[test]
fn the_manifest_pins_two_versions_of_a_name_under_distinct_keys() {
    let text = manifest(&metadata()).expect("writes");
    assert!(
        text.contains("rand_0_9_5 = { package = \"rand\", version = \"=0.9.5\""),
        "{text}"
    );
    assert!(
        text.contains("rand_0_10_3 = { package = \"rand\", version = \"=0.10.3\""),
        "{text}"
    );
    assert!(text.contains("features = [\"fs\", \"process\"]"), "{text}");
    assert!(text.ends_with("[workspace]\n"));
}

#[test]
fn the_manifest_pins_a_git_source_by_its_reference() {
    let text = manifest(&metadata()).expect("writes");
    assert!(
        text.contains("git = \"https://example.invalid/repo.git\", rev = \"abc123\""),
        "{text}"
    );
}

#[test]
fn a_source_the_manifest_cannot_pin_is_refused() {
    let odd = json!({
        "packages": [package("odd", "1.0.0", Some("sparse+https://x/"), true)],
        "resolve": {"nodes": [node("odd", "1.0.0", &[])]}
    })
    .to_string();
    assert!(manifest(&odd).is_err());
}

fn store_with(scratch: &Scratch, name: &str, crates: &[(&str, &str)]) -> std::path::PathBuf {
    let dir = scratch.0.join(name);
    for (crate_name, version) in crates {
        Builder::new(crate_name, version).root(&[]).store(
            &dir,
            &format!("h{crate_name}{}", version.replace('.', "")),
            "src/lib.rs",
            "default",
            &[],
        );
    }
    dir
}

#[test]
fn documented_and_missing_read_the_units_of_a_store() {
    let scratch = Scratch::new("readers-store");
    let dir = store_with(
        &scratch,
        "linux",
        &[("tokio", "1.54.1"), ("rand", "0.10.3")],
    );
    assert_eq!(documented(&dir).expect("reads").len(), 2);
    assert_eq!(
        missing(&metadata(), &dir).expect("reads"),
        ["forked@0.1.0", "rand@0.9.5"]
    );
}

fn reading(scratch: &Scratch, with_store: bool) -> Reading {
    let linux = "x86_64-unknown-linux-gnu";
    let root = scratch.0.join("readers");
    store_with(
        scratch,
        "readers/x86_64-unknown-linux-gnu",
        &[("tokio", "1.54.1")],
    );
    let metadata = BTreeMap::from([(linux.to_owned(), metadata())]);
    Reading::load(with_store.then_some(root.as_path()), &metadata).expect("loads")
}

fn lines() -> Vec<String> {
    vec![
        "tokio 1.54.1 registry".to_owned(),
        "rand 0.10.3 registry".to_owned(),
        "windows-sys 0.59.0 registry".to_owned(),
    ]
}

#[test]
fn a_crate_expected_and_not_read_is_unread() {
    let scratch = Scratch::new("readers-unread");
    let found = reading(&scratch, true).unread(&lines(), &["x86_64-unknown-linux-gnu".to_owned()]);
    assert_eq!(found, ["rand 0.10.3 registry"]);
}

#[test]
fn a_crate_the_triple_does_not_resolve_is_not_unread_there() {
    let scratch = Scratch::new("readers-other-triple");
    let found = reading(&scratch, true).unread(&lines(), &["wasm32-unknown-unknown".to_owned()]);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn without_a_readers_store_every_candidate_is_unread() {
    let scratch = Scratch::new("readers-none");
    let reading = reading(&scratch, false);
    assert!(!reading.available());
    assert_eq!(
        reading
            .unread(&lines(), &["x86_64-unknown-linux-gnu".to_owned()])
            .len(),
        3
    );
}

fn with_macro_and_build_edges() -> String {
    let mut proc_macro = package("derive", "1.0.0", Some(REGISTRY), true);
    proc_macro["targets"] = json!([{"kind": ["proc-macro"]}]);
    json!({
        "packages": [
            package("member", "0.0.0", None, true),
            package("serde", "1.0.0", Some(REGISTRY), true),
            proc_macro,
            package("syn", "2.0.0", Some(REGISTRY), true),
            package("cc", "1.0.0", Some(REGISTRY), true),
            package("shared", "1.0.0", Some(REGISTRY), true),
            package("dev-only", "1.0.0", Some(REGISTRY), true),
        ],
        "resolve": {"nodes": [
            node_with("member", "0.0.0", &[
                ("serde 1.0.0", None), ("cc 1.0.0", Some("build")), ("dev-only 1.0.0", Some("dev")),
            ]),
            node_with("serde", "1.0.0", &[("derive 1.0.0", None), ("shared 1.0.0", None)]),
            node_with("derive", "1.0.0", &[("syn 2.0.0", None)]),
            node_with("syn", "2.0.0", &[]),
            node_with("cc", "1.0.0", &[("shared 1.0.0", None)]),
            node_with("shared", "1.0.0", &[]),
            node_with("dev-only", "1.0.0", &[]),
        ]}
    })
    .to_string()
}

fn names_of(found: &std::collections::BTreeSet<(String, String)>) -> Vec<&str> {
    found.iter().map(|(name, _)| name.as_str()).collect()
}

#[test]
fn a_proc_macro_crate_and_what_only_it_uses_are_not_expected() {
    let found = expected(&with_macro_and_build_edges()).expect("reads");
    let names = names_of(&found);
    assert!(!names.contains(&"derive"), "{names:?}");
    assert!(!names.contains(&"syn"), "{names:?}");
    assert!(names.contains(&"serde"), "{names:?}");
}

#[test]
fn a_crate_only_a_build_edge_reaches_is_not_expected_and_a_shared_one_is() {
    let found = expected(&with_macro_and_build_edges()).expect("reads");
    let names = names_of(&found);
    assert!(!names.contains(&"cc"), "{names:?}");
    assert!(
        names.contains(&"shared"),
        "reached again through a normal edge: {names:?}"
    );
}

#[test]
fn a_dev_dependency_of_a_workspace_crate_is_expected() {
    let found = expected(&with_macro_and_build_edges()).expect("reads");
    assert!(names_of(&found).contains(&"dev-only"));
}
