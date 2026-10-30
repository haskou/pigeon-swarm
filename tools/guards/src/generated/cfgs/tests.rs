// SPDX-License-Identifier: AGPL-3.0-only
use super::{Predicate, conjunction_holds};
use crate::generated::corpus::Corpus;
use crate::generated::select::{Depth, Selector, Version};
use crate::generated::testsupport::{Builder, Scratch, stable};

const LINUX: &str = "x86_64-unknown-linux-gnu";
const WINDOWS: &str = "x86_64-pc-windows-msvc";
const DARWIN: &str = "aarch64-apple-darwin";
const WEB: &str = "wasm32-unknown-unknown";

fn holds(text: &str, triple: &str) -> bool {
    Predicate::parse(text)
        .expect("parses")
        .holds_on(triple)
        .expect("decides")
}

#[test]
fn a_target_os_pair_holds_on_its_triples_only() {
    assert!(holds(r#"target_os = "linux""#, LINUX));
    assert!(!holds(r#"target_os = "linux""#, WINDOWS));
}

#[test]
fn apple_vendor_covers_darwin_and_not_linux() {
    assert!(holds(r#"target_vendor = "apple""#, DARWIN));
    assert!(!holds(r#"target_vendor = "apple""#, LINUX));
}

#[test]
fn the_unix_and_windows_flags_follow_the_family() {
    assert!(holds("unix", LINUX) && holds("unix", DARWIN));
    assert!(!holds("unix", WINDOWS) && !holds("unix", WEB));
    assert!(holds("windows", WINDOWS) && !holds("windows", LINUX));
}

#[test]
fn all_any_and_not_combine() {
    let text = r#"all(unix, not(target_os = "macos"), any(target_arch = "x86_64", target_arch = "aarch64"))"#;
    assert!(holds(text, LINUX));
    assert!(!holds(text, DARWIN), "macos is excluded");
    assert!(!holds(text, WEB));
}

#[test]
fn an_unknown_cfg_name_stops_instead_of_holding_everywhere() {
    let error = Predicate::parse(r#"target_feature = "x""#)
        .expect("parses")
        .holds_on(LINUX)
        .expect_err("undecidable");
    assert!(error.contains("unknown cfg"), "{error}");
    let flag = Predicate::parse("miri").expect("parses").holds_on(LINUX);
    assert!(flag.is_err());
}

#[test]
fn text_that_is_not_a_predicate_is_refused() {
    for text in [
        "",
        "all(unix",
        "target_os = linux",
        "unix windows",
        "xor(a, b)",
    ] {
        assert!(Predicate::parse(text).is_err(), "{text}");
    }
}

#[test]
fn a_triple_outside_the_matrix_is_refused() {
    assert!(
        Predicate::parse("unix")
            .expect("parses")
            .holds_on("riscv64")
            .is_err()
    );
}

#[test]
fn a_conjunction_needs_every_condition() {
    let all_of = vec!["unix".to_owned(), r#"target_vendor = "apple""#.to_owned()];
    assert!(conjunction_holds(&all_of, DARWIN).expect("decides"));
    assert!(!conjunction_holds(&all_of, LINUX).expect("decides"));
    assert!(
        conjunction_holds(&[], WEB).expect("decides"),
        "no condition holds everywhere"
    );
}

/// `std::os::windows` (module condition), `std::os::unix_only` (function
/// condition) and `std::os::everywhere`, all stable. The empty modules `linux`
/// and `unix` stand for the ones the pinned sysroot JSON shows
/// (`platform::SHOWN`); `macos` is not there, as in the real JSON.
fn platform_std(scratch: &Scratch) {
    let built = Builder::new("std", "1.101.0-nightly")
        .root(&[1])
        .module(1, "os", true, &[2, 4, 5, 6, 7])
        .define(1, 0, &["os"])
        .module(2, "windows", true, &[3])
        .define(2, 0, &["os", "windows"])
        .doc_cfg(2, "windows")
        .function(3, "only_windows", "public", stable("1.8.0"))
        .define(3, 0, &["os", "windows", "only_windows"])
        .function(4, "only_unix", "public", stable("1.8.0"))
        .define(4, 0, &["os", "only_unix"])
        .doc_cfg(4, "unix")
        .function(5, "everywhere", "public", stable("1.8.0"))
        .define(5, 0, &["os", "everywhere"])
        .module(6, "linux", true, &[])
        .define(6, 0, &["os", "linux"])
        .module(7, "unix", true, &[])
        .define(7, 0, &["os", "unix"]);
    std::fs::create_dir_all(scratch.0.join("sysroot")).expect("sysroot");
    std::fs::write(scratch.0.join("sysroot/std.json"), built.json().to_string()).expect("write");
}

fn surface(scratch: &Scratch) -> crate::generated::select::Selection {
    platform_std(scratch);
    let corpus = Corpus::open(None, &scratch.0.join("sysroot")).expect("open");
    let index = corpus.find("std", "").expect("std");
    Selector {
        corpus: &corpus,
        bound: Version(1, 99, 1),
        exclusions: &[],
    }
    .module_surface(
        index,
        &["std".to_owned(), "os".to_owned()],
        Depth::Recursive,
    )
    .expect("selects")
}

fn names(selection: &crate::generated::select::Selection) -> Vec<String> {
    selection
        .entries
        .iter()
        .map(|entry| entry.path.clone())
        .collect()
}

#[test]
fn a_platform_module_and_a_platform_item_keep_the_condition_they_exist_under() {
    let scratch = Scratch::new("cfg-conditions");
    let selection = surface(&scratch);
    assert_eq!(
        names(&selection),
        [
            "std::os::everywhere",
            "std::os::only_unix",
            "std::os::windows::only_windows"
        ]
    );
    assert!(
        selection
            .conditions
            .keys()
            .all(|entry| entry.path != "std::os::everywhere"),
        "an item with no condition exists on every triple"
    );
}

#[test]
fn restricting_to_a_triple_drops_what_does_not_exist_there() {
    let scratch = Scratch::new("cfg-restrict");
    let selection = surface(&scratch);
    assert_eq!(
        names(&selection.restrict_to(WINDOWS).expect("restricts")),
        ["std::os::everywhere", "std::os::windows::only_windows"]
    );
    assert_eq!(
        names(&selection.restrict_to(LINUX).expect("restricts")),
        ["std::os::everywhere", "std::os::only_unix"]
    );
    assert_eq!(
        names(&selection.restrict_to(WEB).expect("restricts")),
        ["std::os::everywhere"]
    );
}

#[test]
fn an_undecidable_condition_stops_the_restriction() {
    let mut selection = crate::generated::select::Selection::default();
    let entry = crate::generated::select::Entry {
        path: "std::os::odd".to_owned(),
        kind: crate::generated::select::EntryKind::Function,
    };
    selection.insert(entry, vec![r#"target_feature = "sse""#.to_owned()]);
    let message = selection.restrict_to(LINUX).expect_err("stops");
    assert!(message.contains("unknown cfg"), "{message}");
}

#[test]
fn an_entry_reached_by_a_route_with_no_condition_exists_everywhere() {
    let mut selection = crate::generated::select::Selection::default();
    let entry = crate::generated::select::Entry {
        path: "std::x".to_owned(),
        kind: crate::generated::select::EntryKind::Function,
    };
    selection.insert(entry.clone(), vec!["windows".to_owned()]);
    selection.insert(entry, Vec::new());
    assert_eq!(
        names(&selection.restrict_to(LINUX).expect("restricts")),
        ["std::x"]
    );
}

fn regenerated_platform_block(name: &str, triples: &str) -> String {
    use crate::generated::regen::{Inputs, regenerate};
    let scratch = Scratch::new(name);
    platform_std(&scratch);
    let list = format!(
        "[[generated]]\nid = \"std-os\"\nselector = \"module-surface\"\nitem = \"std::os\"\npackage = \"std\"\nversion = \"1.99.1\"\nmember = \"none\"\ntriples = \"{triples}\"\napplies-to = \"none\"\nconsumer = \"PS-773\"\nreason = \"test\"\nsource = \"test\"\n\n[[generated-stamp]]\n"
    );
    regenerate(&Inputs {
        list: &list,
        lock: "version = 4\n",
        toolchain: "[toolchain]\nchannel = \"1.99.1\"\n",
        nightly: "2026-10-01",
        stores: &scratch.0.join("stores"),
        sysroot: &scratch.0.join("sysroot"),
        metadata: r#"{"packages": [], "resolve": {"nodes": []}}"#,
        tool_files: &[("generator.rs".to_owned(), b"x".to_vec())],
        exclusions: &[],
        indirect: &[],
        readers: None,
        triple_metadata: &std::collections::BTreeMap::new(),
    })
    .expect("regenerates")
}

#[test]
fn a_sysroot_block_lists_platform_items_only_on_the_triples_they_exist_on() {
    let text = regenerated_platform_block("cfg-regen", &format!("{LINUX},{WINDOWS}"));
    assert!(text.contains("\"function std::os::everywhere\","), "{text}");
    assert!(
        text.contains(&format!("\"function std::os::only_unix @{LINUX}\",")),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "\"function std::os::windows::only_windows @{WINDOWS}\","
        )),
        "{text}"
    );
}

#[test]
fn a_std_block_records_the_platform_modules_the_sysroot_json_does_not_show() {
    let text = regenerated_platform_block("cfg-unsourced", &format!("{LINUX},{WINDOWS},{DARWIN}"));
    assert!(
        text.contains(&format!("unsourced = \"std::os::macos [{DARWIN}]\"")),
        "macos is not in the planted sysroot, linux, unix and windows are: {text}"
    );
}
