// SPDX-License-Identifier: AGPL-3.0-only
//! The generator and its stable-side rule against planted documents. Each test
//! is one shape of SL-PS771H conditions C1 to C10: the reader and selectors on
//! small rustdoc JSON documents, the whole regeneration on a store written
//! the way the wrapper writes it, and the stable rule on the generated text.

use super::block::Closure;
use super::corpus::Corpus;
use super::exclusions::Row;
use super::inventory::{Inventory, unread_digest};
use super::regen::{Inputs, differences, regenerate};
use super::rustdoc::Doc;
use super::select::{Depth, Selector, Version};
use super::split;
use super::stable::{Files, check, closure_lines};
use super::stamp::Sources;
use super::testsupport::{Builder, Scratch, stable, unstable};
use crate::clippybans::parse_list;
use crate::closure::Graph;
use crate::lockfile::{self, PinRow, PinSource};
use std::path::Path;

mod reach;

const BOUND: Version = Version(1, 99, 1);
/// The exclusion rows of the planted documents: the `dig` crate meets `Clone` only.
const ROWS: &[Row] = &[("core::clone::Clone", "copies a value that exists")];
const LOCK: &str = r#"version = 4

[[package]]
name = "dig"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"

[[package]]
name = "other"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"
dependencies = [
 "dig",
]

[[package]]
name = "member"
version = "0.0.0"
dependencies = [
 "dig",
 "other",
]
"#;
const METADATA: &str = r#"{
  "packages": [
    {"id": "dig 1.0.0", "name": "dig", "version": "1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"id": "other 2.0.0", "name": "other", "version": "2.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"id": "member 0.0.0", "name": "member", "version": "0.0.0", "source": null}
  ],
  "resolve": {"nodes": [
    {"id": "dig 1.0.0", "features": ["alloc", "std"]},
    {"id": "other 2.0.0", "features": []},
    {"id": "member 0.0.0", "features": []}
  ]}
}"#;
const TOOLCHAIN: &str = "[toolchain]\nchannel = \"1.99.1\"\n";
const DOCKERFILE: &str = "ARG NIGHTLY=nightly-2026-10-01\nRUN rustup toolchain install \"${NIGHTLY}\" --component rust-docs-json --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --target x86_64-pc-windows-msvc --target aarch64-pc-windows-msvc --target x86_64-apple-darwin --target aarch64-apple-darwin --target aarch64-linux-android --target aarch64-apple-ios --target wasm32-unknown-unknown\n";

const HOST: &str = "x86_64-unknown-linux-gnu";
const WEB: &str = "wasm32-unknown-unknown";

/// A crate `dig`: `Hash` lives in a private module and is re-exported, has an
/// inherent `new`, a `Clone` impl (excluded) and a trait `Update` with `update`.
/// With `host_only` it also has a method that exists on the host triple only.
fn dig(host_only: bool) -> Builder {
    let children: &[u64] = if host_only { &[21, 23] } else { &[21] };
    Builder::new("dig", "1.0.0")
        .root(&[1, 3, 10])
        .module(1, "private", false, &[2])
        .strukt(2, "Hash", &["private", "Hash"], &[20, 22])
        .use_item(3, "private::Hash", "Hash", Some(2), false)
        .impl_block(20, None, 2, children)
        .function(21, "new", "public", serde_json::Value::Null)
        .function(23, "host_only", "public", serde_json::Value::Null)
        .impl_block(22, Some(90), 2, &[])
        .foreign(90, 1, &["core", "clone", "Clone"])
        .external(1, "core", "c0re")
        .trait_(10, "Update", &["Update"], &[11])
        .function(11, "update", "default", serde_json::Value::Null)
}

/// A crate `other` that implements `dig::Update` for `dig::Hash` (condition C4, N11).
fn other() -> Builder {
    Builder::new("other", "2.0.0")
        .root(&[])
        .foreign(50, 1, &["dig", "private", "Hash"])
        .foreign(51, 1, &["dig", "Update"])
        .external(1, "dig", "d16")
        .impl_block(60, Some(51), 50, &[])
}

fn store(scratch: &Scratch) -> std::path::PathBuf {
    for (triple, host_only) in [(HOST, true), (WEB, false)] {
        let dir = scratch.0.join("stores/member").join(triple);
        dig(host_only).store(&dir, "h1", "/src/dig/lib.rs", "alloc,std", &[]);
        other().store(
            &dir,
            "h2",
            "/src/other/lib.rs",
            "none",
            &[("d16", "/src/dig/lib.rs")],
        );
    }
    scratch.0.join("stores")
}

fn corpus(scratch: &Scratch) -> Corpus {
    store(scratch);
    Corpus::open(
        Some(&scratch.0.join("stores/member").join(HOST)),
        &scratch.0.join("sysroot"),
    )
    .expect("open")
}

fn paths(selection: &super::select::Selection) -> Vec<String> {
    selection
        .entries
        .iter()
        .map(|entry| format!("{} {}", entry.kind.name(), entry.path))
        .collect()
}

fn path(text: &str) -> Vec<String> {
    text.split("::").map(str::to_owned).collect()
}

#[test]
fn a_type_in_a_private_module_is_named_by_its_public_path() {
    let doc = Doc::from_json(dig(true).json()).expect("parses");
    assert!(doc.names().by_path.contains_key(&path("dig::Hash")));
    assert!(
        !doc.names()
            .by_path
            .contains_key(&path("dig::private::Hash"))
    );
    assert_eq!(doc.public_path(2).expect("public"), path("dig::Hash"));
}

#[test]
fn a_glob_reexport_names_every_public_member_of_the_module() {
    let built = Builder::new("g", "1.0.0")
        .root(&[1, 4])
        .module(1, "inner", true, &[2, 3])
        .strukt(2, "Seen", &["inner", "Seen"], &[])
        .strukt(3, "Other", &["inner", "Other"], &[])
        .use_item(4, "inner", "inner", Some(1), true);
    let doc = Doc::from_json(built.json()).expect("parses");
    assert_eq!(
        doc.public_path(2).expect("public"),
        path("g::Seen"),
        "the glob gives the shorter name"
    );
    assert!(doc.names().by_path.contains_key(&path("g::inner::Seen")));
}

#[test]
fn a_renamed_reexport_is_a_public_name_of_the_item() {
    let built = Builder::new("r", "1.0.0")
        .root(&[1, 3])
        .module(1, "m", true, &[2])
        .strukt(2, "Real", &["m", "Real"], &[])
        .use_item(3, "m::Real", "Alias", Some(2), false);
    let doc = Doc::from_json(built.json()).expect("parses");
    assert!(doc.names().by_path.contains_key(&path("r::Alias")));
    assert_eq!(doc.names().by_path[&path("r::Alias")], 2);
}

#[test]
fn a_glob_of_another_crate_is_named_when_an_item_has_no_public_path() {
    let built = Builder::new("x", "1.0.0")
        .root(&[1, 4])
        .module(1, "private", false, &[2])
        .strukt(2, "Lost", &["private", "Lost"], &[])
        .use_item(4, "other::*", "other", Some(900), true);
    let doc = Doc::from_json(built.json()).expect("parses");
    let message = doc.public_path(2).expect_err("no public path").to_string();
    assert!(
        message.contains("glob") && message.contains("other::*"),
        "{message}"
    );
}

#[test]
fn a_document_built_without_private_items_is_refused() {
    let message = Doc::from_json(dig(true).without_private().json())
        .expect_err("refused")
        .to_string();
    assert!(message.contains("includes_private"), "{message}");
}

#[test]
fn another_format_version_is_refused() {
    let mut json = dig(true).json();
    json["format_version"] = serde_json::json!(62);
    let message = Doc::from_json(json).expect_err("refused").to_string();
    assert!(message.contains("format_version"), "{message}");
}

#[test]
fn methods_of_a_type_include_inherent_methods_foreign_trait_impls_and_the_excluded_list() {
    let scratch = Scratch::new("methods");
    let corpus = corpus(&scratch);
    let selector = Selector {
        corpus: &corpus,
        bound: BOUND,
        exclusions: ROWS,
    };
    let index = corpus.find("dig", "1.0.0").expect("dig");
    let selection = selector
        .methods_of(index, &path("dig::Hash"))
        .expect("selects");
    assert_eq!(
        paths(&selection),
        [
            "method dig::Hash::host_only",
            "method dig::Hash::new",
            "trait-method dig::Update::update"
        ]
    );
    assert_eq!(
        selection.excluded.iter().collect::<Vec<_>>(),
        ["core::clone::Clone"]
    );
}

#[test]
fn a_crate_loaded_only_through_a_dependency_resolves_by_its_unit_hash() {
    let scratch = Scratch::new("transitive");
    let dir = scratch.0.join("stores/member");
    dig(true).store(&dir, "h1", "/src/dig/lib.rs", "none", &[]);
    Builder::new("mid", "1.0.0").root(&[]).store(
        &dir,
        "h2",
        "/src/mid/lib.rs",
        "none",
        &[("d16", "/src/dig/lib.rs")],
    );
    Builder::new("top", "1.0.0")
        .root(&[])
        .external(1, "dig", "d16")
        .store(
            &dir,
            "h3",
            "/src/top/lib.rs",
            "none",
            &[("m17", "/src/mid/lib.rs")],
        );
    let corpus = Corpus::open(Some(&dir), &scratch.0.join("sysroot")).expect("open");
    let top = corpus.find("top", "1.0.0").expect("top");
    let dig_index = corpus.find("dig", "1.0.0").expect("dig");
    assert_eq!(
        corpus.resolve(top, 1).expect("resolves"),
        Some(dig_index),
        "top never had dig as an extern: another unit of the run did"
    );
}

#[test]
fn a_trait_impl_that_is_not_on_the_exclusion_list_is_emitted_not_dropped() {
    let scratch = Scratch::new("emitted");
    let dir = scratch.0.join("stores/member");
    dig(true).store(&dir, "h1", "/src/dig/lib.rs", "none", &[]);
    let corpus = Corpus::open(Some(&dir), &scratch.0.join("sysroot")).expect("open");
    let selector = Selector {
        corpus: &corpus,
        bound: BOUND,
        exclusions: ROWS,
    };
    let index = corpus.find("dig", "1.0.0").expect("dig");
    let selection = selector
        .methods_of(index, &path("dig::Update"))
        .expect("selects");
    assert_eq!(paths(&selection), ["trait-method dig::Update::update"]);
}

#[test]
fn a_type_alias_and_an_empty_selection_are_refused() {
    let scratch = Scratch::new("alias");
    let dir = scratch.0.join("stores/member");
    let built = Builder::new("al", "1.0.0")
        .root(&[1, 2])
        .strukt(1, "Empty", &["Empty"], &[])
        .use_item(2, "Empty", "Empty", Some(1), false);
    built.store(&dir, "h1", "/src/al/lib.rs", "none", &[]);
    let corpus = Corpus::open(Some(&dir), &scratch.0.join("sysroot")).expect("open");
    let selector = Selector {
        corpus: &corpus,
        bound: BOUND,
        exclusions: ROWS,
    };
    let index = corpus.find("al", "1.0.0").expect("al");
    let message = selector
        .methods_of(index, &path("al::Empty"))
        .expect_err("empty")
        .to_string();
    assert!(message.contains("forbid nothing"), "{message}");
    let message = selector
        .methods_of(index, &path("al::Missing"))
        .expect_err("missing")
        .to_string();
    assert!(message.contains("not a public path"), "{message}");
}

#[test]
fn a_crate_documented_as_two_units_stops_the_read() {
    let scratch = Scratch::new("units");
    let dir = scratch.0.join("stores/member");
    dig(true).store(&dir, "h1", "/src/dig/lib.rs", "alloc", &[]);
    dig(true).store(&dir, "h9", "/src/dig/lib.rs", "std", &[]);
    let message = Corpus::open(Some(&dir), &scratch.0.join("sysroot"))
        .err()
        .expect("refused")
        .to_string();
    assert!(message.contains("two units"), "{message}");
}

fn std_doc(scratch: &Scratch, functions: &[(u64, &str, serde_json::Value)]) {
    let mut built = Builder::new("std", "1.101.0-nightly").root(&[1]);
    let ids: Vec<u64> = functions.iter().map(|(id, _, _)| *id).collect();
    built = built.module(1, "fs", true, &ids).define(1, 0, &["fs"]);
    for (id, name, stability) in functions {
        built = built
            .function(*id, name, "public", stability.clone())
            .define(*id, 0, &["fs", name]);
    }
    std::fs::create_dir_all(scratch.0.join("sysroot")).expect("sysroot");
    std::fs::write(scratch.0.join("sysroot/std.json"), built.json().to_string()).expect("write");
}

#[test]
fn the_stability_filter_keeps_only_what_the_pinned_stable_compiler_can_call() {
    let scratch = Scratch::new("stability");
    std_doc(
        &scratch,
        &[
            (2, "read", stable("1.8.0")),
            (3, "newer", stable("1.100.0")),
            (4, "nightly_only", unstable()),
            (5, "pending", stable("CURRENT_RUSTC_VERSION")),
        ],
    );
    let corpus = Corpus::open(None, &scratch.0.join("sysroot")).expect("open");
    let selector = Selector {
        corpus: &corpus,
        bound: BOUND,
        exclusions: ROWS,
    };
    let index = corpus.find("std", "").expect("std");
    let selection = selector
        .module_surface(index, &path("std::fs"), Depth::Functions)
        .expect("selects");
    assert_eq!(paths(&selection), ["function std::fs::read"]);
}

#[test]
fn a_sysroot_item_without_any_stability_record_stops_the_run() {
    let scratch = Scratch::new("no-record");
    std_doc(&scratch, &[(2, "read", serde_json::Value::Null)]);
    let corpus = Corpus::open(None, &scratch.0.join("sysroot")).expect("open");
    let selector = Selector {
        corpus: &corpus,
        bound: BOUND,
        exclusions: ROWS,
    };
    let index = corpus.find("std", "").expect("std");
    let message = selector
        .module_surface(index, &path("std::fs"), Depth::Functions)
        .expect_err("stops")
        .to_string();
    assert!(message.contains("no stability record"), "{message}");
}

fn list_text() -> String {
    let spec = |id: &str,
                selector: &str,
                item: &str,
                package: &str,
                version: &str,
                applies: &str| {
        format!(
            "[[generated]]\nid = \"{id}\"\nselector = \"{selector}\"\nitem = \"{item}\"\npackage = \"{package}\"\nversion = \"{version}\"\nmember = \"member\"\ntriples = \"{HOST},{WEB}\"\napplies-to = \"{applies}\"\nconsumer = \"PS-760\"\nreason = \"raw call\"\nsource = \"test\"\n"
        )
    };
    format!(
        "# header\n\n[[generated-closure]]\nmember = \"member\"\ndocs-package = \"dig\"\ndocs-version = \"1.0.0\"\ntriples = \"{HOST},{WEB}\"\ntriples-reason = \"test\"\n\n[[generated-stamp]]\n\n{}\n{}",
        spec(
            "dig-hash",
            "methods-of",
            "dig::Hash",
            "dig",
            "1.0.0",
            "none"
        ),
        spec(
            "dig-update",
            "methods-of",
            "dig::Update",
            "dig",
            "1.0.0",
            "all"
        )
    )
}

fn tool_files(text: &str) -> Vec<(String, Vec<u8>)> {
    vec![("generator.rs".to_owned(), text.as_bytes().to_vec())]
}

fn regenerated(scratch: &Scratch) -> String {
    let stores = store(scratch);
    let list = list_text();
    regenerate(&Inputs {
        list: &list,
        lock: LOCK,
        toolchain: TOOLCHAIN,
        nightly: "2026-10-01",
        stores: &stores,
        sysroot: &scratch.0.join("sysroot"),
        metadata: METADATA,
        tool_files: &tool_files("x"),
        exclusions: ROWS,
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    })
    .expect("regenerates")
}

#[test]
fn regeneration_is_stable_and_a_second_pass_changes_nothing() {
    let scratch = Scratch::new("regen");
    let first = regenerated(&scratch);
    let stores = scratch.0.join("stores");
    let second = regenerate(&Inputs {
        list: &first,
        lock: LOCK,
        toolchain: TOOLCHAIN,
        nightly: "2026-10-01",
        stores: &stores,
        sysroot: &scratch.0.join("sysroot"),
        metadata: METADATA,
        tool_files: &tool_files("x"),
        exclusions: ROWS,
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    })
    .expect("again");
    assert_eq!(first, second);
    assert_eq!(differences(&first, &second), Vec::<String>::new());
    assert!(
        first.contains("    \"trait-method dig::Update::update\","),
        "{first}"
    );
}

#[test]
fn a_hand_deleted_line_of_a_block_differs_from_its_regeneration() {
    let scratch = Scratch::new("deleted");
    let regenerated = regenerated(&scratch);
    let tampered = regenerated.replacen("    \"method dig::Hash::new\",\n", "", 1);
    assert_ne!(tampered, regenerated);
    assert_eq!(differences(&tampered, &regenerated), ["block `dig-hash`"]);
}

/// The reviewed inventory of `list_text`: both blocks, the closure table and
/// a person's reading of `other`, the one dependent of `dig` in the lock.
fn inventory() -> Inventory {
    let triples = format!("{HOST},{WEB}");
    let unread = unread_digest(&["other 2.0.0 crates.io".to_owned()]);
    let mut inventory = Inventory::parse(
        &format!(
            "dig-hash|methods-of|dig::Hash|dig|1.0.0|member|{triples}|none\ndig-update|methods-of|dig::Update|dig|1.0.0|member|{triples}|all"
        ),
        &format!("member|dig|1.0.0|-|{triples}|-|{unread}"),
        "member|other 2.0.0|read the source: no impl for a dig type",
    )
    .expect("the planted inventory reads");
    inventory.std_unread = unread_digest(&STD_UNREAD.map(str::to_owned));
    inventory
}

/// The crates the planted `std` blocks leave unread: no readers store here.
const STD_UNREAD: [&str; 2] = ["dig 1.0.0 crates.io", "other 2.0.0 crates.io"];

fn pins() -> Vec<PinRow> {
    vec![PinRow {
        package: "dig",
        versions: &["1.0.0"],
        source: PinSource::CratesIo,
    }]
}

fn problems_for(text: &str, lock: &str, nightly_dockerfile: &str) -> (Vec<String>, usize, usize) {
    problems_with(text, lock, nightly_dockerfile, METADATA, "x")
}

/// The stable rule with the stamp sources of the test: `metadata` is what
/// cargo resolves now and `generator` is the text of the generator now.
fn problems_with(
    text: &str,
    lock: &str,
    dockerfile: &str,
    metadata: &str,
    generator: &str,
) -> (Vec<String>, usize, usize) {
    problems_with_pins(text, lock, dockerfile, metadata, generator, &pins())
}

fn problems_with_pins(
    text: &str,
    lock: &str,
    dockerfile: &str,
    metadata: &str,
    generator: &str,
    pins: &[PinRow],
) -> (Vec<String>, usize, usize) {
    problems_checked(
        text,
        lock,
        dockerfile,
        metadata,
        generator,
        (pins, &inventory()),
    )
}

fn problems_checked(
    text: &str,
    lock: &str,
    dockerfile: &str,
    metadata: &str,
    generator: &str,
    (pins, reviewed): (&[PinRow], &Inventory),
) -> (Vec<String>, usize, usize) {
    let list = parse_list(text).expect("the list parses");
    let packages = lockfile::packages(lock).expect("lock");
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).expect("graph");
    let outcome = check(
        &list.tables,
        &packages,
        pins,
        reviewed,
        &graph,
        &Files {
            toolchain: TOOLCHAIN,
            dockerfile,
            stamp: Sources {
                toolchain: TOOLCHAIN,
                dockerfile,
                tool_files: Ok(tool_files(generator)),
                metadata: Ok(metadata.to_owned()),
            },
        },
    );
    (outcome.problems, outcome.staged, outcome.applied)
}

#[test]
fn the_stable_rule_passes_a_fresh_regeneration_and_counts_staged_blocks_apart() {
    let scratch = Scratch::new("fresh");
    let text = regenerated(&scratch);
    let (problems, staged, applied) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!((staged, applied), (1, 1));
}

#[test]
fn a_hand_replaced_entry_with_the_same_count_fails_the_stable_rule() {
    let scratch = Scratch::new("stable-replaced");
    let text = regenerated(&scratch).replacen(
        "    \"method dig::Hash::new\",\n",
        "    \"method dig::Hash::newx\",\n",
        1,
    );
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("edited by hand")),
        "{problems:?}"
    );
}

#[test]
fn a_hand_deleted_entry_fails_the_stable_rule() {
    let scratch = Scratch::new("stable-deleted");
    let text = regenerated(&scratch).replacen("    \"method dig::Hash::new\",\n", "", 1);
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("edited by hand")),
        "{problems:?}"
    );
}

#[test]
fn a_version_bump_without_regeneration_fails_the_stable_rule() {
    let scratch = Scratch::new("bump");
    let text = regenerated(&scratch);
    let bumped = LOCK.replace("version = \"1.0.0\"", "version = \"1.0.1\"");
    let (problems, _, _) = problems_for(&text, &bumped, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("is not locked")),
        "{problems:?}"
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("closure of `member`")
                && problem.contains("is not locked")),
        "the recorded closure no longer matches the lock: {problems:?}"
    );
}

#[test]
fn a_locked_version_without_a_block_fails_the_stable_rule() {
    let scratch = Scratch::new("new-version");
    let text = regenerated(&scratch);
    let extra = format!(
        "{}\n[[package]]\nname = \"dig\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"cc\"\n",
        LOCK.replace(" \"dig\",", " \"dig 1.0.0\",")
    );
    let (problems, _, _) = problems_for(&text, &extra, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("locked at [1.0.0, 2.0.0]")),
        "{problems:?}"
    );
}

#[test]
fn a_new_crate_in_the_closure_fails_the_stable_rule() {
    let scratch = Scratch::new("closure");
    let text = regenerated(&scratch);
    let grown = LOCK.replace(
        "checksum = \"aa\"\n",
        "checksum = \"aa\"\ndependencies = [\n \"fresh\",\n]\n",
    ) + "\n[[package]]\nname = \"fresh\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"dd\"\n";
    let (problems, _, _) = problems_for(&text, &grown, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("fresh 0.1.0")
                && problem.contains("is locked now but was not read by the generator")),
        "{problems:?}"
    );
}

#[test]
fn another_nightly_date_fails_the_stable_rule() {
    let scratch = Scratch::new("nightly");
    let text = regenerated(&scratch);
    let (problems, _, _) =
        problems_for(&text, LOCK, &DOCKERFILE.replace("2026-10-01", "2026-11-01"));
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("pins 2026-11-01")),
        "{problems:?}"
    );
}

#[test]
fn a_block_not_generated_yet_fails_the_stable_rule() {
    let (problems, _, _) = problems_for(&list_text(), LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("not generated yet")),
        "{problems:?}"
    );
}

/// `text` without the table that starts at `header_and_id`, up to the next table.
fn without_table(text: &str, header_and_id: &str) -> String {
    let start = text.find(header_and_id).expect("the table is there");
    let end = text[start + 1..]
        .find("\n[[")
        .map_or(text.len(), |at| start + 1 + at + 1);
    format!("{}{}", &text[..start], &text[end..])
}

fn has(problems: &[String], needle: &str) -> bool {
    problems.iter().any(|problem| problem.contains(needle))
}

#[test]
fn a_deleted_block_fails_the_stable_rule() {
    let scratch = Scratch::new("deleted-block");
    let text = without_table(&regenerated(&scratch), "[[generated]]\nid = \"dig-hash\"");
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(has(&problems, "reviewed block `dig-hash`"), "{problems:?}");
}

#[test]
fn deleting_every_generated_table_fails_the_stable_rule_with_a_row_each() {
    let scratch = Scratch::new("deleted-all");
    let text = regenerated(&scratch);
    let bare = &text[..text.find("[[generated-closure]]").expect("tables")];
    let (problems, staged, applied) = problems_for(bare, LOCK, DOCKERFILE);
    assert_eq!((staged, applied), (0, 0));
    assert!(has(&problems, "reviewed block `dig-hash`"), "{problems:?}");
    assert!(
        has(&problems, "reviewed block `dig-update`"),
        "{problems:?}"
    );
    assert!(
        has(&problems, "reviewed closure table of `member`"),
        "{problems:?}"
    );
    assert!(
        has(&problems, "exactly one [[generated-stamp]]"),
        "{problems:?}"
    );
}

#[test]
fn an_extra_block_fails_the_stable_rule() {
    let scratch = Scratch::new("extra-block");
    let text = regenerated(&scratch);
    let copy_start = text
        .find("[[generated]]\nid = \"dig-hash\"")
        .expect("a block");
    let copy_end = text[copy_start + 1..]
        .find("\n[[")
        .map_or(text.len(), |at| copy_start + 1 + at + 1);
    let extra = text[copy_start..copy_end].replace("dig-hash", "dig-extra");
    let (problems, _, _) = problems_for(&format!("{text}\n{extra}"), LOCK, DOCKERFILE);
    assert!(
        has(
            &problems,
            "block `dig-extra` is not in the reviewed inventory"
        ),
        "{problems:?}"
    );
}

#[test]
fn an_edited_item_fails_the_stable_rule_even_when_the_block_is_regenerated() {
    let scratch = Scratch::new("edited-item");
    let text = regenerated(&scratch).replacen("item = \"dig::Hash\"", "item = \"dig::Update\"", 1);
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(has(&problems, "`item` is `dig::Update`"), "{problems:?}");
}

#[test]
fn a_new_dependent_in_the_lock_fails_the_stable_rule() {
    let scratch = Scratch::new("new-dependent");
    let text = regenerated(&scratch);
    let grown = LOCK.replace(
        "[[package]]\nname = \"member\"",
        "[[package]]\nname = \"late\"\nversion = \"0.3.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"ee\"\ndependencies = [\n \"dig\",\n]\n\n[[package]]\nname = \"member\"",
    );
    let (problems, _, _) = problems_for(&text, &grown, DOCKERFILE);
    assert!(
        has(&problems, "`late 0.3.0 crates.io` depends on `dig` now"),
        "{problems:?}"
    );
    assert!(
        has(&problems, "std-dependents"),
        "the std list moves with every locked crate: {problems:?}"
    );
}

#[test]
fn a_hand_removed_dependent_fails_the_stable_rule() {
    let scratch = Scratch::new("removed-dependent");
    let text = regenerated(&scratch);
    assert!(
        text.contains("dependents = [\n    \"other 2.0.0 crates.io\",\n]"),
        "{text}"
    );
    let edited = text.replace("    \"other 2.0.0 crates.io\",\n]", "]");
    let (problems, _, _) = problems_for(&edited, LOCK, DOCKERFILE);
    assert!(
        has(&problems, "`other 2.0.0 crates.io` depends on `dig` now"),
        "{problems:?}"
    );
}

#[test]
fn a_closure_table_without_dependents_fails_the_stable_rule() {
    let scratch = Scratch::new("no-dependents");
    let text = regenerated(&scratch);
    let edited = text.replace("dependents = [\n    \"other 2.0.0 crates.io\",\n]\n", "");
    assert_ne!(edited, text);
    let (problems, _, _) = problems_for(&edited, LOCK, DOCKERFILE);
    assert!(has(&problems, "no `dependents` list"), "{problems:?}");
}

#[test]
fn an_applied_block_with_an_unread_dependent_fails_the_stable_rule() {
    let scratch = Scratch::new("unread-dependent");
    let text = regenerated(&scratch);
    let mut unreviewed = inventory();
    unreviewed.unread.clear();
    let (problems, _, applied) = problems_checked(
        &text,
        LOCK,
        DOCKERFILE,
        METADATA,
        "x",
        (&pins(), &unreviewed),
    );
    assert_eq!(applied, 1);
    assert!(
        has(&problems, "`applies-to = \"all\"` while 1 locked crates"),
        "{problems:?}"
    );
    assert!(has(&problems, "other 2.0.0"), "{problems:?}");
}

#[test]
fn a_regeneration_records_the_dependents_of_each_documentation_package() {
    let scratch = Scratch::new("records-dependents");
    let text = regenerated(&scratch);
    assert!(
        text.contains("dependents = [\n    \"other 2.0.0 crates.io\",\n]\n"),
        "{text}"
    );
    assert!(text.contains("std-dependents = \"2 sha256:"), "{text}");
    assert!(text.contains("unsourced = \"none\""), "{text}");
}

#[test]
fn an_exclusion_row_that_no_block_hits_stops_the_regeneration() {
    let scratch = Scratch::new("dead-row");
    let stores = store(&scratch);
    let list = list_text();
    let rows: &[Row] = &[
        ("core::clone::Clone", "copies a value that exists"),
        ("std::io::Read", "spelled as std 1.99 does not print it"),
    ];
    let message = regenerate(&Inputs {
        list: &list,
        lock: LOCK,
        toolchain: TOOLCHAIN,
        nightly: "2026-10-01",
        stores: &stores,
        sysroot: &scratch.0.join("sysroot"),
        metadata: METADATA,
        tool_files: &tool_files("x"),
        exclusions: rows,
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    })
    .expect_err("a row that names nothing")
    .to_string();
    assert!(
        message.contains("hit by no block: std::io::Read"),
        "{message}"
    );
    assert!(!message.contains("core::clone::Clone"), "{message}");
}

#[test]
fn the_exclusion_rows_name_each_trait_once_and_none_by_a_path_rustdoc_does_not_print() {
    let mut seen = std::collections::BTreeSet::new();
    for (path, reason) in super::exclusions::EXCLUDED_TRAITS {
        assert!(seen.insert(*path), "`{path}` is listed twice");
        assert!(!reason.is_empty(), "`{path}` has no reason");
    }
    for dead in [
        "std::io::Read",
        "std::io::Write",
        "std::io::Seek",
        "std::io::BufRead",
    ] {
        assert!(
            !seen.contains(dead),
            "`{dead}` is not a definition path of the pinned nightly (alloc::io, core::io)"
        );
    }
}

#[test]
fn only_an_applied_block_reaches_the_ban_list() {
    let scratch = Scratch::new("applied");
    let list = parse_list(&regenerated(&scratch)).expect("parses");
    let paths: Vec<&str> = list.bans.iter().map(|ban| ban.path.as_str()).collect();
    assert_eq!(
        paths,
        ["dig::Update::update"],
        "the staged block `dig-hash` bans nothing"
    );
    assert_eq!(list.bans[0].kind.lint(), crate::clippybans::Lint::Methods);
    assert_eq!(list.bans[0].version.as_deref(), Some("1.0.0"));
    assert!(list.bans[0].pinned);
}

#[test]
fn closure_lines_name_every_locked_package_of_the_documentation_package() {
    let packages = lockfile::packages(LOCK).expect("lock");
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[]).expect("graph");
    assert_eq!(
        closure_lines(&graph, &closure_of("other", "2.0.0")).expect("closure"),
        ["dig 1.0.0 crates.io", "other 2.0.0 crates.io"]
    );
    assert_eq!(
        closure_lines(&graph, &closure_of("dig", "1.0.0")).expect("closure"),
        ["dig 1.0.0 crates.io"]
    );
    assert!(closure_lines(&graph, &closure_of("nobody", "1.0.0")).is_err());
    assert!(
        closure_lines(&graph, &closure_of("dig", "9.9.9")).is_err(),
        "a version the lock does not hold"
    );
}

fn closure_of(package: &str, version: &str) -> Closure {
    let text = format!(
        "[[generated-closure]]\nmember = \"docs\"\ndocs-package = \"{package}\"\ndocs-version = \"{version}\"\n"
    );
    match split(&text).expect("reads").1.remove(0).table {
        super::block::Table::Closure(closure) => closure,
        other => panic!("a closure, got {other:?}"),
    }
}

#[test]
fn a_documentation_package_without_its_version_is_refused() {
    let text = "[[generated-closure]]\nmember = \"docs-other\"\ndocs-package = \"other\"\n";
    assert!(
        split(text)
            .expect_err("refused")
            .reason
            .contains("`docs-version`")
    );
}

#[test]
fn an_item_on_one_triple_only_is_tagged_with_that_triple() {
    let scratch = Scratch::new("tagged");
    let text = regenerated(&scratch);
    assert!(
        text.contains(&format!("    \"method dig::Hash::host_only @{HOST}\",\n")),
        "{text}"
    );
    assert!(
        text.contains("    \"method dig::Hash::new\",\n"),
        "an item on every triple has no tag: {text}"
    );
}

#[test]
fn a_block_names_the_triples_it_was_generated_for() {
    let scratch = Scratch::new("block-triples");
    let text = regenerated(&scratch);
    assert!(
        text.contains(&format!("generated-triples = \"{HOST},{WEB}\"")),
        "{text}"
    );
}

#[test]
fn a_block_asking_for_a_triple_the_closure_is_not_documented_for_stops_the_run() {
    let scratch = Scratch::new("closure-triples");
    let stores = store(&scratch);
    let list = list_text().replace(
        &format!("docs-version = \"1.0.0\"\ntriples = \"{HOST},{WEB}\"\ntriples-reason"),
        &format!("docs-version = \"1.0.0\"\ntriples = \"{HOST}\"\ntriples-reason"),
    );
    let message = regenerate(&Inputs {
        list: &list,
        lock: LOCK,
        toolchain: TOOLCHAIN,
        nightly: "2026-10-01",
        stores: &stores,
        sysroot: &scratch.0.join("sysroot"),
        metadata: METADATA,
        tool_files: &tool_files("x"),
        exclusions: ROWS,
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    })
    .expect_err("stops")
    .to_string();
    assert!(message.contains("is not a triple the closure"), "{message}");
}

#[test]
fn a_missing_store_for_a_triple_stops_the_run() {
    let scratch = Scratch::new("missing-triple");
    let stores = store(&scratch);
    std::fs::remove_dir_all(stores.join("member").join(WEB)).expect("remove");
    let list = list_text();
    let result = regenerate(&Inputs {
        list: &list,
        lock: LOCK,
        toolchain: TOOLCHAIN,
        nightly: "2026-10-01",
        stores: &stores,
        sysroot: &scratch.0.join("sysroot"),
        metadata: METADATA,
        tool_files: &tool_files("x"),
        exclusions: ROWS,
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    });
    assert!(
        result.is_err(),
        "a triple without documents must not be skipped"
    );
}

#[test]
fn a_tagged_entry_in_an_applied_block_fails_the_stable_rule() {
    let scratch = Scratch::new("applied-tag");
    let text = regenerated(&scratch).replace("applies-to = \"none\"", "applies-to = \"all\"");
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("per-target config")),
        "{problems:?}"
    );
}

#[test]
fn a_tag_that_names_every_triple_of_the_block_fails_the_stable_rule() {
    let scratch = Scratch::new("full-tag");
    let text = regenerated(&scratch).replace(
        &format!("host_only @{HOST}\""),
        &format!("host_only @{HOST},{WEB}\""),
    );
    let (problems, _, _) = problems_for(&text, LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("strict subset")),
        "{problems:?}"
    );
}

#[test]
fn a_feature_change_without_regeneration_fails_the_stable_rule() {
    let scratch = Scratch::new("feature-change");
    let text = regenerated(&scratch);
    let metadata = METADATA.replace("[\"alloc\", \"std\"]", "[\"alloc\", \"std\", \"extra\"]");
    let (problems, _, _) = problems_with(&text, LOCK, DOCKERFILE, &metadata, "x");
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("a feature changed")),
        "{problems:?}"
    );
}

#[test]
fn a_generator_change_without_regeneration_fails_the_stable_rule() {
    let scratch = Scratch::new("generator-change");
    let text = regenerated(&scratch);
    let (problems, _, _) = problems_with(&text, LOCK, DOCKERFILE, METADATA, "a new generator");
    assert!(
        problems.iter().any(|problem| problem.contains("tool-sha")),
        "{problems:?}"
    );
}

#[test]
fn an_edited_stamp_fails_the_stable_rule() {
    let scratch = Scratch::new("stamp-edit");
    let text = regenerated(&scratch);
    let edited = text.replace(
        "nightly = \"2026-10-01\"\nformat-version = 61\ntool-sha",
        "nightly = \"2026-09-01\"\nformat-version = 61\ntool-sha",
    );
    assert_ne!(edited, text, "the stamp holds the nightly date");
    let (problems, _, _) = problems_for(&edited, LOCK, DOCKERFILE);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("the inputs stamp says nightly")),
        "{problems:?}"
    );
}

#[test]
fn a_list_with_blocks_but_no_stamp_fails_the_stable_rule() {
    let scratch = Scratch::new("no-stamp");
    let text = regenerated(&scratch);
    let start = text.find("[[generated-stamp]]").expect("stamp");
    let end = start + text[start..].rfind("\n]\n").expect("end") + 3;
    let (problems, _, _) = problems_for(
        &format!("{}{}", &text[..start], &text[end..]),
        LOCK,
        DOCKERFILE,
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("exactly one [[generated-stamp]]")),
        "{problems:?}"
    );
}

#[test]
fn a_document_nested_deeper_than_serde_json_allows_by_default_still_reads() {
    // The type trees of generic-array crates nest far past 128 levels.
    let depth = 2_000;
    let text = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    assert!(serde_json::from_str::<serde_json::Value>(&text).is_err());
    let parsed = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || super::rustdoc::parse_unbounded(text.as_bytes()).is_ok())
        .expect("spawn")
        .join()
        .expect("join");
    assert!(parsed);
}

#[test]
fn a_dockerfile_without_the_rust_std_of_a_matrix_triple_fails_the_stable_rule() {
    let scratch = Scratch::new("no-std-target");
    let text = regenerated(&scratch);
    let (problems, _, _) = problems_for(
        &text,
        LOCK,
        &DOCKERFILE.replace(" --target wasm32-unknown-unknown", ""),
    );
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("rust-std of `wasm32-unknown-unknown`")),
        "{problems:?}"
    );
}

#[test]
fn a_version_missing_from_the_reviewed_pin_table_fails_the_stable_rule() {
    let scratch = Scratch::new("pin-table");
    let text = regenerated(&scratch);
    let other_pins = [PinRow {
        package: "dig",
        versions: &["0.9.0"],
        source: PinSource::CratesIo,
    }];
    let (problems, _, _) = problems_with_pins(&text, LOCK, DOCKERFILE, METADATA, "x", &other_pins);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("not in the reviewed pin table")),
        "{problems:?}"
    );
}
