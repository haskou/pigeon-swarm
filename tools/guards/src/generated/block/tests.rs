// SPDX-License-Identifier: AGPL-3.0-only
use super::{Applies, SelectorKind, Table, checksum};
use crate::generated::split;

const SPEC: &str = "[[generated]]\nid = \"a\"\nselector = \"methods-of\"\nitem = \"dig::Hash\"\npackage = \"dig\"\nversion = \"1.0.0\"\nmember = \"m\"\ntriples = \"all\"\napplies-to = \"none\"\nconsumer = \"PS-760\"\nreason = \"raw call\"\nsource = \"test\"\n";
const GENERATED: &str = "features = \"none\"\ngenerated-triples = \"x86_64-unknown-linux-gnu\"\nnightly = \"2026-10-01\"\nformat-version = 61\nexcluded = \"none\"\nunsourced = \"none\"\nentries = 1\nchecksum = \"sha256:0000\"\npaths = [\n    \"method dig::Hash::new\",\n]\n";

fn error_of(text: &str) -> String {
    split(text).expect_err("refused").reason
}

#[test]
fn a_generated_table_renders_back_to_the_text_it_was_read_from() {
    let text = format!("{SPEC}{GENERATED}");
    let (rest, segments) =
        split(&format!("# top\n\n{text}\n[[ban]]\npath = \"x\"\n")).expect("reads");
    assert_eq!(segments.len(), 1);
    let Table::Block(block) = &segments[0].table else {
        panic!("a block");
    };
    assert_eq!(block.render(), text);
    assert_eq!(block.spec.selector, SelectorKind::MethodsOf);
    assert_eq!(block.spec.applies, Applies::None);
    assert!(
        rest.contains("[[ban]]") && !rest.contains("generated"),
        "the rest keeps the other tables: {rest}"
    );
}

#[test]
fn a_table_missing_its_generated_half_reads_as_not_generated() {
    let (_, segments) = split(SPEC).expect("reads");
    let Table::Block(block) = &segments[0].table else {
        panic!("a block");
    };
    assert!(block.generated.is_none());
}

#[test]
fn half_generated_unknown_duplicate_and_commented_tables_are_refused() {
    assert!(error_of(&format!("{SPEC}features = \"none\"\n")).contains("half-generated"));
    assert!(error_of(&format!("{SPEC}surprise = \"x\"\n")).contains("unknown key"));
    assert!(error_of(&format!("{SPEC}id = \"b\"\n")).contains("given twice"));
    assert!(
        error_of(&format!("{SPEC}# a note\nfeatures = \"none\"\n"))
            .contains("expected `key = value`")
    );
    assert!(error_of(&SPEC.replace("\"methods-of\"", "\"by-magic\"")).contains("unknown selector"));
    assert!(error_of(&SPEC.replace("\"none\"", "\"all-except\"")).contains("only `none`"));
    assert!(error_of(&format!("{SPEC}paths = [\n    \"a\",\n")).contains("not closed"));
    assert!(
        error_of(&SPEC.replace("reason = \"raw call\"", "reason = \"say \\\"x\\\"\""))
            .contains("plain string")
    );
}

#[test]
fn the_checksum_changes_with_the_entries() {
    let one = vec!["method a::b".to_owned()];
    let two = vec!["method a::b".to_owned(), "method a::c".to_owned()];
    assert_ne!(checksum(&one), checksum(&two));
    assert_eq!(checksum(&one), checksum(&one));
}

#[test]
fn the_checksum_is_the_sha256_of_the_entries_joined_by_newlines() {
    assert_eq!(
        checksum(&[]),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        checksum(&["abc".to_owned()]),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        checksum(&["a".to_owned(), "b".to_owned()]),
        checksum(&["a\nb".to_owned()]),
        "the join is what is hashed; an entry never holds a newline (the reader refuses it)"
    );
}

#[test]
fn a_closure_table_with_dependents_renders_back_to_the_text_it_was_read_from() {
    let text = "[[generated-closure]]\nmember = \"docs-dig\"\ndocs-package = \"dig\"\ndocs-version = \"1.0.0\"\ncrates = [\n    \"dig 1.0.0 crates.io\",\n]\ndependents = [\n    \"mid 1.0.0 crates.io\",\n]\n";
    let (_, segments) = split(text).expect("reads");
    let Table::Closure(closure) = &segments[0].table else {
        panic!("a closure table");
    };
    assert_eq!(
        closure.dependents.as_deref(),
        Some(&["mid 1.0.0 crates.io".to_owned()][..])
    );
    assert_eq!(closure.render(), text);
}

#[test]
fn a_block_without_the_unsourced_key_is_half_generated() {
    let without = GENERATED.replace("unsourced = \"none\"\n", "");
    assert!(error_of(&format!("{SPEC}{without}")).contains("half-generated"));
}
