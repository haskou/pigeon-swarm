// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
//! The regeneration and the stable rule of a block that reads a member closure
//! (selector `returning`, PS-793): the negative controls of its criteria 4 and
//! 6 on planted documents. The closure is `app`, which locks `user` (a
//! function that returns `clock::Clock`) and `extra` (a crate with nothing
//! of interest).

use super::{Scratch, tool_files};
use crate::clippybans::parse_list;
use crate::generated::block::Table;
use crate::generated::exclusions::Row;
use crate::generated::inventory::{Inventory, unread_digest};
use crate::generated::regen::{Inputs, differences, regenerate};
use crate::generated::testsupport::Builder;
use crate::lockfile::{PinRow, PinSource};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

const HOST: &str = "x86_64-unknown-linux-gnu";
const WEB: &str = "wasm32-unknown-unknown";
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const NO_GENERICS: fn() -> Value = || json!({"params": [], "where_predicates": []});
const LOCK: &str = r#"version = 4

[[package]]
name = "clock"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"

[[package]]
name = "rc"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "dd"

[[package]]
name = "extra"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"

[[package]]
name = "user"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cc"
dependencies = [
 "clock",
 "rc",
]

[[package]]
name = "app"
version = "0.0.0"
dependencies = [
 "clock",
 "extra",
 "rc",
 "user",
]
"#;

fn package(name: &str, version: &str, source: Option<&str>) -> Value {
    json!({"id": format!("{name} {version}"), "name": name, "version": version, "source": source, "targets": [{"kind": ["lib"]}]})
}

fn node(name: &str, version: &str) -> Value {
    json!({"id": format!("{name} {version}"), "features": []})
}

/// The workspace crate, which links every other crate by a normal edge (the
/// `linked` rule of the readers store counts only what it reaches).
fn app_node() -> Value {
    let deps: Vec<Value> = ["clock", "extra", "rc", "user"]
        .iter()
        .map(|name| json!({"pkg": format!("{name} 1.0.0"), "dep_kinds": [{"kind": null, "target": null}]}))
        .collect();
    json!({"id": "app 0.0.0", "features": [], "deps": deps})
}

fn metadata() -> String {
    json!({
        "packages": [
            package("clock", "1.0.0", Some(REGISTRY)),
            package("extra", "1.0.0", Some(REGISTRY)),
            package("rc", "1.0.0", Some(REGISTRY)),
            package("user", "1.0.0", Some(REGISTRY)),
            package("app", "0.0.0", None),
        ],
        "resolve": {"nodes": [
            node("clock", "1.0.0"), node("extra", "1.0.0"), node("rc", "1.0.0"), node("user", "1.0.0"), app_node(),
        ]}
    })
    .to_string()
}

fn function(output: Option<Value>) -> Value {
    json!({"sig": {"inputs": [], "output": output, "is_c_variadic": false}, "generics": NO_GENERICS(), "header": {}, "has_body": true})
}

fn clock() -> Builder {
    Builder::new("clock", "1.0.0")
        .root(&[1])
        .strukt(1, "Clock", &["Clock"], &[])
}

/// The generator trait `rc::RngCore`.
fn rc() -> Builder {
    Builder::new("rc", "1.0.0")
        .root(&[1])
        .raw_item(1, Some("RngCore"), "public", "trait", json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [], "generics": NO_GENERICS(), "bounds": [], "implementations": []}))
        .define(1, 0, &["RngCore"])
}

/// The signature of `fn <name><R: rc::RngCore>(rng: &mut R)`.
fn taking_generator() -> Value {
    let bound = json!({"trait_bound": {"trait": {"path": "RngCore", "id": 51, "args": null}, "generic_params": [], "modifier": "none"}});
    json!({"sig": {"inputs": [["rng", {"borrowed_ref": {"lifetime": null, "is_mutable": true, "type": {"generic": "R"}}}]], "output": null, "is_c_variadic": false},
        "generics": {"params": [{"name": "R", "kind": {"type": {"bounds": [bound], "default": null, "is_synthetic": false}}}], "where_predicates": []},
        "header": {}, "has_body": true})
}

/// `user::now` returns a `Clock`; `later` (when `planted`) is a second one;
/// `Timer` implements `Source` with `Out = Clock` (when `indirect`).
fn user(planted: bool, indirect: bool) -> Builder {
    let clock_type = json!({"resolved_path": {"path": "Clock", "id": 50, "args": null}});
    let mut root = vec![10, 11, 13];
    if planted {
        root.extend([12, 14]);
    }
    if indirect {
        root.extend([30, 80]);
    }
    let mut builder = Builder::new("user", "1.0.0")
        .external(1, "clock", "c1k")
        .external(2, "rc", "r1c")
        .foreign(50, 1, &["clock", "Clock"])
        .foreign(51, 2, &["rc", "RngCore"])
        .root(&root)
        .raw_item(13, Some("draw"), "public", "function", taking_generator())
        .define(13, 0, &["draw"])
        .raw_item(
            10,
            Some("now"),
            "public",
            "function",
            function(Some(clock_type.clone())),
        )
        .define(10, 0, &["now"])
        .raw_item(
            11,
            Some("unrelated"),
            "public",
            "function",
            function(Some(json!({"primitive": "u32"}))),
        )
        .define(11, 0, &["unrelated"]);
    if planted {
        builder = builder
            .raw_item(
                12,
                Some("later"),
                "public",
                "function",
                function(Some(clock_type)),
            )
            .define(12, 0, &["later"])
            .raw_item(
                14,
                Some("draw_more"),
                "public",
                "function",
                taking_generator(),
            )
            .define(14, 0, &["draw_more"]);
    }
    if indirect {
        let out = json!({"qualified_path": {"name": "Out", "args": null, "self_type": {"generic": "Self"}, "trait": null}});
        builder = builder
            .strukt(30, "Timer", &["Timer"], &[82])
            .raw_item(80, Some("Source"), "public", "trait", json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [81], "generics": NO_GENERICS(), "bounds": [], "implementations": []}))
            .define(80, 0, &["Source"])
            .raw_item(81, Some("read"), "default", "function", function(Some(out.clone())))
            .raw_item(82, None, "default", "impl", json!({"is_unsafe": false, "generics": NO_GENERICS(), "provided_trait_methods": [], "trait": {"path": "Source", "id": 80, "args": null}, "for": {"resolved_path": {"path": "Timer", "id": 30, "args": null}}, "items": [83, 84], "is_negative": false, "is_synthetic": false, "blanket_impl": null}))
            .raw_item(83, Some("Out"), "default", "assoc_type", json!({"generics": NO_GENERICS(), "bounds": [], "type": {"resolved_path": {"path": "Clock", "id": 50, "args": null}}, "default_unstable": null}))
            .raw_item(84, Some("read"), "default", "function", function(Some(out)));
    }
    builder
}

fn extra() -> Builder {
    Builder::new("extra", "1.0.0").root(&[])
}

/// What the readers store holds: `extra` is left out of `without` triples.
struct Readers<'a> {
    planted: bool,
    indirect: bool,
    without_extra: &'a [&'a str],
}

fn write_readers(scratch: &Scratch, readers: &Readers<'_>) {
    for triple in [HOST, WEB] {
        let dir = scratch.0.join("readers").join(triple);
        clock().store(&dir, "h1", "/src/clock/lib.rs", "default", &[]);
        user(readers.planted, readers.indirect).store(
            &dir,
            "h2",
            "/src/user/lib.rs",
            "default",
            &[("c1k", "/src/clock/lib.rs"), ("r1c", "/src/rc/lib.rs")],
        );
        rc().store(&dir, "h4", "/src/rc/lib.rs", "default", &[]);
        if !readers.without_extra.contains(&triple) {
            extra().store(&dir, "h3", "/src/extra/lib.rs", "default", &[]);
        }
    }
    std::fs::create_dir_all(scratch.0.join("stores")).expect("stores");
    std::fs::create_dir_all(scratch.0.join("sysroot")).expect("sysroot");
}

fn list(applies: &str) -> String {
    format!(
        "[[generated-closure]]\nmember = \"closure-app\"\ndocs-package = \"app\"\ndocs-version = \"0.0.0\"\nstore = \"readers\"\ntriples = \"{HOST},{WEB}\"\ntriples-reason = \"test\"\n\n[[generated-stamp]]\n\n[[generated]]\nid = \"app-returning-clock\"\nselector = \"returning\"\nitem = \"clock::Clock\"\npackage = \"clock\"\nversion = \"1.0.0\"\nmember = \"closure-app\"\ntriples = \"{HOST},{WEB}\"\napplies-to = \"{applies}\"\nconsumer = \"PS-765\"\nreason = \"a function that returns a clock\"\nsource = \"test\"\n"
    )
}

fn taking_list() -> String {
    list("none")
        .replace("app-returning-clock", "app-taking-rngcore")
        .replace("selector = \"returning\"", "selector = \"taking-bound\"")
        .replace("item = \"clock::Clock\"", "item = \"rc::RngCore\"")
        .replace("package = \"clock\"", "package = \"rc\"")
}

fn run(
    scratch: &Scratch,
    list: &str,
    indirect: &[Row],
) -> Result<String, crate::generated::error::GenError> {
    let triple_metadata: BTreeMap<String, String> = [HOST, WEB]
        .iter()
        .map(|triple| ((*triple).to_owned(), metadata()))
        .collect();
    let metadata = metadata();
    regenerate(&Inputs {
        list,
        lock: LOCK,
        toolchain: "[toolchain]\nchannel = \"1.99.1\"\n",
        nightly: "2026-10-01",
        stores: &scratch.0.join("stores"),
        sysroot: &scratch.0.join("sysroot"),
        readers: Some(Path::new(&scratch.0.join("readers"))),
        triple_metadata: &triple_metadata,
        metadata: &metadata,
        tool_files: &tool_files("x"),
        exclusions: &[],
        indirect,
    })
}

fn regenerated(name: &str, readers: &Readers<'_>, applies: &str) -> (Scratch, String) {
    let scratch = Scratch::new(name);
    write_readers(&scratch, readers);
    let text = run(&scratch, &list(applies), &[]).expect("regenerates");
    (scratch, text)
}

const PLAIN: Readers<'static> = Readers {
    planted: false,
    indirect: false,
    without_extra: &[],
};

fn inventory(applies: &str, reviewed_unread: &str) -> Inventory {
    inventory_with_unread(applies, reviewed_unread, &[])
}

/// The inventory of a store that leaves `unread` unread: both the closure
/// table and `std` carry the reviewed digest of that list.
fn inventory_with_unread(applies: &str, reviewed_unread: &str, unread: &[&str]) -> Inventory {
    let lines: Vec<String> = unread.iter().map(|line| (*line).to_owned()).collect();
    let digest = unread_digest(&lines);
    let mut inventory = Inventory::parse(
        &format!("app-returning-clock|returning|clock::Clock|clock|1.0.0|closure-app|{HOST},{WEB}|{applies}"),
        &format!("closure-app|app|0.0.0|-|{HOST},{WEB}|readers|{digest}"),
        reviewed_unread,
    )
    .expect("the planted inventory reads");
    inventory.std_unread = digest;
    inventory
}

fn problems(text: &str, inventory: &Inventory) -> Vec<String> {
    let pins = [PinRow {
        package: "clock",
        versions: &["1.0.0"],
        source: PinSource::CratesIo,
    }];
    super::problems_checked(
        text,
        LOCK,
        super::DOCKERFILE,
        &metadata(),
        "x",
        (&pins, inventory),
    )
    .0
}

fn has(found: &[String], needle: &str) -> bool {
    found.iter().any(|problem| problem.contains(needle))
}

fn closure_unread(text: &str) -> Vec<String> {
    let list = parse_list(text).expect("parses");
    list.tables
        .iter()
        .find_map(|table| match table {
            Table::Closure(closure) => closure.unread.clone(),
            _ => None,
        })
        .expect("the closure records an unread list")
}

#[test]
fn a_returning_block_lists_every_function_of_the_closure_that_returns_the_type() {
    let (_scratch, text) = regenerated("reach-lists", &PLAIN, "none");
    assert!(text.contains("\"function user::now\""), "{text}");
    assert!(!text.contains("unrelated"), "{text}");
}

#[test]
fn a_new_returning_function_in_the_documents_appears_after_regeneration() {
    let (scratch, before) = regenerated("reach-planted", &PLAIN, "none");
    assert!(!before.contains("user::later"));
    write_readers(
        &scratch,
        &Readers {
            planted: true,
            ..PLAIN
        },
    );
    let after = run(&scratch, &before, &[]).expect("regenerates");
    assert!(after.contains("\"function user::later\""), "{after}");
    assert_eq!(
        differences(&before, &after),
        ["block `app-returning-clock`"]
    );
}

#[test]
fn a_hand_deleted_line_of_a_returning_block_differs_and_fails_the_stable_rule() {
    let (scratch, text) = regenerated("reach-deleted", &PLAIN, "none");
    let tampered = text.replacen("    \"function user::now\",\n", "", 1);
    assert_ne!(tampered, text);
    let again = run(&scratch, &tampered, &[]).expect("regenerates");
    assert_eq!(
        differences(&tampered, &again),
        ["block `app-returning-clock`"]
    );
    let found = problems(&tampered, &inventory("none", ""));
    assert!(has(&found, "entries"), "{found:?}");
}

#[test]
fn an_unreviewed_indirect_match_stops_the_regeneration_and_a_dead_row_does_too() {
    let scratch = Scratch::new("reach-indirect");
    write_readers(
        &scratch,
        &Readers {
            indirect: true,
            ..PLAIN
        },
    );
    let message = run(&scratch, &list("none"), &[])
        .expect_err("stops")
        .to_string();
    assert!(
        message.contains("user::Source::read") && message.contains("INDIRECT_RETURNS"),
        "{message}"
    );
    let reviewed: &[Row] = &[(
        "user::Source::read for user::Timer",
        "Timer's Out is a Clock; reviewed",
    )];
    let text = run(&scratch, &list("none"), reviewed).expect("a reviewed row lets it run");
    assert!(
        text.contains("excluded = \"user::Source::read for user::Timer\""),
        "{text}"
    );
    let dead = Scratch::new("reach-dead-row");
    write_readers(&dead, &PLAIN);
    let message = run(&dead, &list("none"), reviewed)
        .expect_err("a row nothing hits stops the run")
        .to_string();
    assert!(message.contains("user::Source::read"), "{message}");
}

#[test]
fn when_every_crate_is_read_nothing_is_unread_and_applies_to_all_needs_no_reviewed_row() {
    let (_scratch, text) = regenerated("reach-all-read", &PLAIN, "all");
    assert_eq!(closure_unread(&text), Vec::<String>::new());
    let found = problems(&text, &inventory("all", ""));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_crate_the_readers_store_misses_on_a_triple_stays_unread_and_keeps_applies_to_all_refused() {
    let readers = Readers {
        without_extra: &[WEB],
        ..PLAIN
    };
    let (_scratch, text) = regenerated("reach-unread", &readers, "all");
    assert_eq!(closure_unread(&text), ["extra 1.0.0 crates.io"]);
    let unread = ["extra 1.0.0 crates.io"];
    let found = problems(&text, &inventory_with_unread("all", "", &unread));
    assert!(has(&found, "`applies-to = \"all\"`"), "{found:?}");
    assert!(has(&found, "extra 1.0.0"), "{found:?}");
    let reviewed = problems(
        &text,
        &inventory_with_unread(
            "all",
            "closure-app|extra 1.0.0|read the source: no function returns a clock",
            &unread,
        ),
    );
    assert!(reviewed.is_empty(), "{reviewed:?}");
}

/// The tampered texts a hand edit of an `unread` list produces must fail the
/// stable rule alone, without a regeneration (F6 of the PS-793 review).
#[test]
fn a_hand_emptied_unread_list_fails_the_reviewed_digest() {
    let readers = Readers {
        without_extra: &[WEB],
        ..PLAIN
    };
    let (_scratch, text) = regenerated("reach-emptied-unread", &readers, "all");
    let reviewed = inventory_with_unread("all", "", &["extra 1.0.0 crates.io"]);
    let tampered = text.replacen(
        "unread = [\n    \"extra 1.0.0 crates.io\",\n]\n",
        "unread = [\n]\n",
        1,
    );
    assert_ne!(tampered, text);
    let found = problems(&tampered, &reviewed);
    assert!(
        has(
            &found,
            "closure table of `closure-app`: the `unread` list digests to `-`"
        ),
        "{found:?}"
    );
}

#[test]
fn a_regeneration_that_adds_an_unread_crate_fails_until_its_digest_is_reviewed() {
    let readers = Readers {
        without_extra: &[WEB],
        ..PLAIN
    };
    let (_scratch, text) = regenerated("reach-grown-unread", &readers, "none");
    let found = problems(&text, &inventory("none", ""));
    assert!(
        has(&found, "the `unread` list digests to `sha256:"),
        "{found:?}"
    );
    let reviewed = problems(
        &text,
        &inventory_with_unread("none", "", &["extra 1.0.0 crates.io"]),
    );
    assert!(reviewed.is_empty(), "{reviewed:?}");
}

#[test]
fn a_hand_edited_std_unread_list_fails_the_reviewed_digest() {
    let readers = Readers {
        without_extra: &[WEB],
        ..PLAIN
    };
    let (_scratch, text) = regenerated("reach-std-unread", &readers, "none");
    assert!(text.contains("std-unread = ["), "{text}");
    let reviewed = inventory_with_unread("none", "", &["extra 1.0.0 crates.io"]);
    let emptied = text.replacen(
        "std-unread = [\n    \"extra 1.0.0 crates.io\",\n]\n",
        "std-unread = [\n]\n",
        1,
    );
    assert_ne!(emptied, text, "{text}");
    let found = problems(&emptied, &reviewed);
    assert!(
        has(&found, "std: the `unread` list digests to `-`"),
        "{found:?}"
    );
    assert_eq!(
        unread_digest(&["b".to_owned(), "a".to_owned()]),
        unread_digest(&["a".to_owned(), "b".to_owned()]),
        "the order of the lines is not part of the digest"
    );
}

#[test]
fn a_hand_edited_unread_list_differs_from_its_regeneration() {
    let readers = Readers {
        without_extra: &[WEB],
        ..PLAIN
    };
    let (scratch, text) = regenerated("reach-edited-unread", &readers, "none");
    let tampered = text.replacen("    \"extra 1.0.0 crates.io\",\n", "", 1);
    assert_ne!(tampered, text);
    let again = run(&scratch, &tampered, &[]).expect("regenerates");
    assert_eq!(differences(&tampered, &again), ["closure of `closure-app`"]);
}

#[test]
fn a_deleted_returning_block_fails_the_inventory() {
    let (_scratch, text) = regenerated("reach-deleted-block", &PLAIN, "none");
    let start = text.find("[[generated]]").expect("block");
    let found = problems(&text[..start], &inventory("none", ""));
    assert!(
        has(&found, "reviewed block `app-returning-clock`"),
        "{found:?}"
    );
}

const DARWIN: &str = "aarch64-apple-darwin";

/// A sysroot with `std::time::Instant` and the platform modules the pinned
/// JSON shows (`platform::SHOWN`); `macos` is not among them.
fn write_std(scratch: &Scratch) {
    let built = Builder::new("std", "1.101.0-nightly")
        .root(&[1, 3])
        .module(1, "time", true, &[2])
        .define(1, 0, &["time"])
        .strukt(2, "Instant", &["time", "Instant"], &[])
        .module(3, "os", true, &[4, 5, 6])
        .define(3, 0, &["os"])
        .module(4, "linux", true, &[])
        .define(4, 0, &["os", "linux"])
        .module(5, "unix", true, &[])
        .define(5, 0, &["os", "unix"])
        .module(6, "windows", true, &[])
        .define(6, 0, &["os", "windows"]);
    std::fs::create_dir_all(scratch.0.join("sysroot")).expect("sysroot");
    std::fs::write(scratch.0.join("sysroot/std.json"), built.json().to_string()).expect("write");
}

fn std_list() -> String {
    format!(
        "[[generated-closure]]\nmember = \"closure-app\"\ndocs-package = \"app\"\ndocs-version = \"0.0.0\"\nstore = \"readers\"\ntriples = \"{HOST},{DARWIN}\"\ntriples-reason = \"test\"\n\n[[generated-stamp]]\n\n[[generated]]\nid = \"app-returning-std-instant\"\nselector = \"returning\"\nitem = \"std::time::Instant\"\npackage = \"std\"\nversion = \"1.99.1\"\nmember = \"closure-app\"\ntriples = \"{HOST},{DARWIN}\"\napplies-to = \"none\"\nconsumer = \"PS-765\"\nreason = \"a function that returns a std instant\"\nsource = \"test\"\n"
    )
}

fn regenerate_std(scratch: &Scratch) -> String {
    let instant = json!({"resolved_path": {"path": "Instant", "id": 50, "args": null}});
    let user = Builder::new("user", "1.0.0")
        .external(1, "std", "5td")
        .foreign(50, 1, &["std", "time", "Instant"])
        .root(&[10])
        .raw_item(
            10,
            Some("tick"),
            "public",
            "function",
            function(Some(instant)),
        )
        .define(10, 0, &["tick"]);
    for triple in [HOST, DARWIN] {
        let dir = scratch.0.join("readers").join(triple);
        user.store(&dir, "h2", "/src/user/lib.rs", "default", &[]);
        clock().store(&dir, "h1", "/src/clock/lib.rs", "default", &[]);
        extra().store(&dir, "h3", "/src/extra/lib.rs", "default", &[]);
    }
    std::fs::create_dir_all(scratch.0.join("stores")).expect("stores");
    write_std(scratch);
    let triple_metadata: BTreeMap<String, String> = [HOST, DARWIN]
        .iter()
        .map(|triple| ((*triple).to_owned(), metadata()))
        .collect();
    let metadata = metadata();
    regenerate(&Inputs {
        list: &std_list(),
        lock: LOCK,
        toolchain: "[toolchain]\nchannel = \"1.99.1\"\n",
        nightly: "2026-10-01",
        stores: &scratch.0.join("stores"),
        sysroot: &scratch.0.join("sysroot"),
        readers: Some(Path::new(&scratch.0.join("readers"))),
        triple_metadata: &triple_metadata,
        metadata: &metadata,
        tool_files: &tool_files("x"),
        exclusions: &[],
        indirect: &[],
    })
    .expect("regenerates")
}

fn std_problems(text: &str) -> Vec<String> {
    let inventory = Inventory::parse(
        &format!("app-returning-std-instant|returning|std::time::Instant|std|1.99.1|closure-app|{HOST},{DARWIN}|none"),
        &format!("closure-app|app|0.0.0|-|{HOST},{DARWIN}|readers|-"),
        "",
    )
    .expect("the planted inventory reads");
    super::problems_checked(
        text,
        LOCK,
        super::DOCKERFILE,
        &metadata(),
        "x",
        (&[], &inventory),
    )
    .0
}

#[test]
fn a_std_block_that_reads_a_closure_records_the_platform_modules_the_json_lacks() {
    let scratch = Scratch::new("reach-std");
    let text = regenerate_std(&scratch);
    assert!(text.contains("\"function user::tick\""), "{text}");
    assert!(
        text.contains(&format!("unsourced = \"std::os::macos [{DARWIN}]\"")),
        "{text}"
    );
    let found = std_problems(&text);
    assert!(!has(&found, "unsourced"), "{found:?}");
}

#[test]
fn a_std_block_edited_to_unsourced_none_fails_the_stable_rule_without_a_regeneration() {
    let scratch = Scratch::new("reach-std-edited");
    let text = regenerate_std(&scratch);
    let edited = text.replace(
        &format!("unsourced = \"std::os::macos [{DARWIN}]\""),
        "unsourced = \"none\"",
    );
    assert_ne!(edited, text);
    let found = std_problems(&edited);
    assert!(
        has(&found, "unsourced") && has(&found, "std::os::macos"),
        "{found:?}"
    );
}

#[test]
fn a_taking_bound_block_lists_every_function_of_the_closure_that_takes_the_bound() {
    let scratch = Scratch::new("take-lists");
    write_readers(&scratch, &PLAIN);
    let text = run(&scratch, &taking_list(), &[]).expect("regenerates");
    assert!(text.contains("\"function user::draw\""), "{text}");
    assert!(!text.contains("user::now"), "{text}");
}

#[test]
fn a_new_function_that_takes_the_bound_appears_after_regeneration() {
    let scratch = Scratch::new("take-planted");
    write_readers(&scratch, &PLAIN);
    let before = run(&scratch, &taking_list(), &[]).expect("regenerates");
    assert!(!before.contains("draw_more"));
    write_readers(
        &scratch,
        &Readers {
            planted: true,
            ..PLAIN
        },
    );
    let after = run(&scratch, &before, &[]).expect("regenerates");
    assert!(after.contains("\"function user::draw_more\""), "{after}");
    assert_eq!(differences(&before, &after), ["block `app-taking-rngcore`"]);
}

#[test]
fn a_hand_deleted_line_of_a_taking_bound_block_differs_from_its_regeneration() {
    let scratch = Scratch::new("take-deleted");
    write_readers(&scratch, &PLAIN);
    let text = run(&scratch, &taking_list(), &[]).expect("regenerates");
    let tampered = text.replacen("    \"function user::draw\",\n", "", 1);
    assert_ne!(tampered, text);
    let again = run(&scratch, &tampered, &[]).expect("regenerates");
    assert_eq!(
        differences(&tampered, &again),
        ["block `app-taking-rngcore`"]
    );
}
