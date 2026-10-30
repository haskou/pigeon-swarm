// SPDX-License-Identifier: AGPL-3.0-only
use super::{Inventory, unread_digest};
use crate::clippybans::parse_list;
use crate::generated::block::{Block, Closure, Table};

fn block_table(id: &str, item: &str, version: &str) -> String {
    format!(
        "[[generated]]\nid = \"{id}\"\nselector = \"methods-of\"\nitem = \"{item}\"\npackage = \"dig\"\nversion = \"{version}\"\nmember = \"docs-dig\"\ntriples = \"all\"\napplies-to = \"none\"\nconsumer = \"PS-760\"\nreason = \"raw call\"\nsource = \"test\"\n\n"
    )
}

const CLOSURE: &str = "[[generated-closure]]\nmember = \"docs-dig\"\ndocs-package = \"dig\"\ndocs-version = \"1.0.0\"\n\n";

fn list() -> String {
    format!(
        "{CLOSURE}{}{}",
        block_table("dig-hash", "dig::Hash", "1.0.0"),
        block_table("dig-update", "dig::Update", "1.0.0")
    )
}

fn inventory() -> Inventory {
    Inventory::parse(
        "dig-hash|methods-of|dig::Hash|dig|1.0.0|docs-dig|all|none\ndig-update|methods-of|dig::Update|dig|1.0.0|docs-dig|all|none",
        "docs-dig|dig|1.0.0|-|all|-|-",
        "",
    )
    .expect("the planted inventory reads")
}

fn problems(inventory: &Inventory, list: &str) -> Vec<String> {
    let list = parse_list(list).expect("the list reads");
    let mut blocks: Vec<&Block> = Vec::new();
    let mut closures: Vec<&Closure> = Vec::new();
    for table in &list.tables {
        match table {
            Table::Block(block) => blocks.push(block),
            Table::Closure(closure) => closures.push(closure),
            Table::Stamp(_) => {}
        }
    }
    inventory.problems(&blocks, &closures)
}

fn mentions(found: &[String], needle: &str) -> bool {
    found.iter().any(|problem| problem.contains(needle))
}

#[test]
fn tables_that_match_the_inventory_give_no_problem() {
    assert_eq!(problems(&inventory(), &list()), Vec::<String>::new());
}

#[test]
fn a_deleted_block_is_reported_by_name() {
    let without = list().replace(&block_table("dig-update", "dig::Update", "1.0.0"), "");
    let found = problems(&inventory(), &without);
    assert!(mentions(&found, "reviewed block `dig-update`"), "{found:?}");
    assert!(
        mentions(&found, "a deleted block bans nothing"),
        "{found:?}"
    );
}

#[test]
fn deleting_every_block_of_a_package_reports_each_of_them() {
    let found = problems(&inventory(), CLOSURE);
    assert!(mentions(&found, "reviewed block `dig-hash`"), "{found:?}");
    assert!(mentions(&found, "reviewed block `dig-update`"), "{found:?}");
    assert!(mentions(&found, "read by no block"), "{found:?}");
}

#[test]
fn deleting_every_generated_table_reports_every_row() {
    let found = problems(&inventory(), "");
    assert_eq!(found.len(), 3, "{found:?}");
}

#[test]
fn an_extra_block_is_reported() {
    let extra = format!(
        "{}{}",
        list(),
        block_table("dig-extra", "dig::Extra", "1.0.0")
    );
    let found = problems(&inventory(), &extra);
    assert!(
        mentions(&found, "block `dig-extra` is not in the reviewed inventory"),
        "{found:?}"
    );
}

#[test]
fn an_edited_row_is_reported_per_key() {
    for (from, to, key) in [
        (
            "\nitem = \"dig::Hash\"\n",
            "\nitem = \"dig::Other\"\n",
            "item",
        ),
        (
            "selector = \"methods-of\"\nitem = \"dig::Hash\"",
            "selector = \"module-surface\"\nitem = \"dig::Hash\"",
            "selector",
        ),
        ("\npackage = \"dig\"\n", "\npackage = \"dug\"\n", "package"),
        (
            "\nversion = \"1.0.0\"\n",
            "\nversion = \"1.0.1\"\n",
            "version",
        ),
        (
            "\nmember = \"docs-dig\"\ntriples",
            "\nmember = \"docs-other\"\ntriples",
            "member",
        ),
        ("\ntriples = \"all\"\n", "\ntriples = \"web\"\n", "triples"),
    ] {
        let edited = list().replacen(from, to, 1);
        assert_ne!(edited, list(), "{key}");
        let found = problems(&inventory(), &edited);
        assert!(
            mentions(&found, &format!("`{key}` is")),
            "an edited `{key}` must be reported: {found:?}"
        );
    }
}

#[test]
fn a_deleted_extra_or_edited_closure_table_is_reported() {
    let found = problems(&inventory(), &list().replace(CLOSURE, ""));
    assert!(
        mentions(&found, "reviewed closure table of `docs-dig`"),
        "{found:?}"
    );
    let extra = format!(
        "{}[[generated-closure]]\nmember = \"docs-extra\"\ndocs-package = \"dig\"\ndocs-version = \"1.0.0\"\n\n",
        list()
    );
    let found = problems(&inventory(), &extra);
    assert!(
        mentions(
            &found,
            "closure table of `docs-extra` is not in the reviewed inventory"
        ),
        "{found:?}"
    );
    for (from, to, key) in [
        (
            "docs-version = \"1.0.0\"",
            "docs-version = \"1.0.1\"",
            "docs-version",
        ),
        (
            "docs-package = \"dig\"",
            "docs-package = \"dug\"",
            "docs-package",
        ),
        (
            "docs-version = \"1.0.0\"\n",
            "docs-version = \"1.0.0\"\nextra-features = \"std\"\n",
            "extra-features",
        ),
        (
            "docs-version = \"1.0.0\"\n",
            "docs-version = \"1.0.0\"\ntriples = \"web\"\n",
            "triples",
        ),
    ] {
        let found = problems(&inventory(), &list().replacen(from, to, 1));
        assert!(mentions(&found, &format!("`{key}` is")), "{key}: {found:?}");
    }
}

#[test]
fn a_malformed_inventory_does_not_read() {
    assert!(Inventory::parse("a|b", "", "").is_err());
    assert!(Inventory::parse("a|b|c|d|e|f|g|", "", "").is_err());
    assert!(Inventory::parse("", "m|p|1|-", "").is_err());
    assert!(Inventory::parse("", "", "owner|item").is_err());
    let twice = "a|methods-of|x::Y|x|1|m|all|none\na|methods-of|x::Z|x|1|m|all|none";
    assert!(Inventory::parse(twice, "", "").is_err());
    let twice = "m|p|1|-|all|-|-\nm|q|1|-|all|-|-";
    assert!(Inventory::parse("", twice, "").is_err());
}

#[test]
fn the_committed_inventory_reads_and_every_block_has_its_closure_row() {
    let committed = Inventory::committed().expect("reads");
    assert_eq!(committed.blocks.len(), 51);
    assert_eq!(committed.closures.len(), 14);
    for block in committed
        .blocks
        .iter()
        .filter(|block| block.member != "none")
    {
        assert!(
            committed
                .closures
                .iter()
                .any(|row| row.member == block.member),
            "{}",
            block.id
        );
    }
    assert!(
        committed.blocks.iter().all(|block| block.applies == "none"),
        "no consumer card has applied a block yet; the card that does edits the row in the same reviewed change"
    );
    assert!(
        committed.unread.is_empty(),
        "a row of the unread list is a reviewed decision, added with its reason"
    );
}

fn closure_with_unread(lines: &[&str]) -> String {
    let rendered: String = lines
        .iter()
        .map(|line| {
            [
                "    \"", line, "\",
",
            ]
            .concat()
        })
        .collect();
    format!("{CLOSURE}unread = [\n{rendered}]\n\n")
}

#[test]
fn an_empty_unread_list_digests_to_a_dash_and_the_order_of_lines_does_not_matter() {
    assert_eq!(unread_digest(&[]), "-");
    let a = unread_digest(&[
        "x 1.0.0 crates.io".to_owned(),
        "y 1.0.0 crates.io".to_owned(),
    ]);
    let b = unread_digest(&[
        "y 1.0.0 crates.io".to_owned(),
        "x 1.0.0 crates.io".to_owned(),
    ]);
    assert_eq!(a, b);
    assert!(a.starts_with("sha256:"), "{a}");
    assert_ne!(a, unread_digest(&["x 1.0.0 crates.io".to_owned()]));
}

#[test]
fn an_unread_list_the_inventory_did_not_review_fails() {
    let text = format!(
        "{}{}{}",
        closure_with_unread(&["x 1.0.0 crates.io"]),
        block_table("dig-hash", "dig::Hash", "1.0.0"),
        block_table("dig-update", "dig::Update", "1.0.0")
    );
    let found = problems(&inventory(), &text);
    assert!(
        mentions(&found, "the `unread` list digests to `sha256:"),
        "{found:?}"
    );
    let digest = unread_digest(&["x 1.0.0 crates.io".to_owned()]);
    let reviewed = Inventory::parse(
        "dig-hash|methods-of|dig::Hash|dig|1.0.0|docs-dig|all|none\ndig-update|methods-of|dig::Update|dig|1.0.0|docs-dig|all|none",
        &format!("docs-dig|dig|1.0.0|-|all|-|{digest}"),
        "",
    )
    .expect("reads");
    assert_eq!(problems(&reviewed, &text), Vec::<String>::new());
}

#[test]
fn a_reviewed_list_that_a_table_no_longer_has_fails() {
    let reviewed = Inventory::parse(
        "dig-hash|methods-of|dig::Hash|dig|1.0.0|docs-dig|all|none\ndig-update|methods-of|dig::Update|dig|1.0.0|docs-dig|all|none",
        "docs-dig|dig|1.0.0|-|all|-|sha256:abc",
        "",
    )
    .expect("reads");
    let text = format!(
        "{}{}{}",
        closure_with_unread(&[]),
        block_table("dig-hash", "dig::Hash", "1.0.0"),
        block_table("dig-update", "dig::Update", "1.0.0")
    );
    let found = problems(&reviewed, &text);
    assert!(
        mentions(&found, "the `unread` list digests to `-`"),
        "{found:?}"
    );
}
