// SPDX-License-Identifier: AGPL-3.0-only
//! The table of reviewed lint-suppression sites (PS-833): the one source of truth for which
//! `#[expect(clippy::disallowed_methods)]` and `#[expect(clippy::disallowed_types)]` attributes the
//! workspace may carry, read by the keylint driver and its helper (through `KEYLINT_SUPPRESSION_ROWS`)
//! and by the `tools/guards` lint-suppression scan (through `include_str!`). The file is
//! `tools/guards/keylint/suppression-sites.txt`.
//!
//! This module uses only the standard library, because `tools/guards` includes this very file with
//! `#[path]`: one parser, one table, in both workspaces.
//!
//! # File format
//!
//! One directive per line; blank lines and lines starting with `#` are ignored.
//!
//! ```text
//! row <package> <file> <lint>
//! site <owner path> <node kind> <digest>
//! gated <package> <file> <lint> <owner path>
//! ```
//!
//! A `row` is a package, a source file (never a directory) and a guarded lint; the `site` lines that
//! follow it are its exact site list: where the attribute sits (the nearest HIR owner and the kind of
//! node it covers) and the SHA-256 of that node (see `suppressions::node_digest`). A `gated` line is
//! one of the entries of the key adapter's `#![cfg_attr(not(pigeon_keys_audit), allow(...))]`, which
//! the keys digest and the audit pass hold.

// `#[path]` keeps the file layout the same whether this file is a module of the support crate or is
// included by `#[path]` from `tools/guards` (a nested `mod` of an included file is otherwise looked up
// next to the file, not in the folder of the module).
#[path = "pinned_sites/kinds.rs"]
mod kinds;
#[path = "pinned_sites/table.rs"]
mod table;

pub use kinds::{GuardedLint, NodeKind};
pub use table::{GatedEntry, Row, Site, Table, TableError, is_file_path};

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn one_row(extra: &str) -> String {
        format!(
            "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement {DIGEST}\n{extra}"
        )
    }

    #[test]
    fn a_well_formed_table_is_read() {
        let text = format!(
            "# comment\n\n{}row pigeon-crypto src/kdf/derivation.rs disallowed_types\nsite kdf::derivation::argon2id fn_item {DIGEST}\ngated pigeon-crypto src/keys/mod.rs disallowed_types keys\n",
            one_row("")
        );
        let table = Table::parse(&text).expect("table");
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.gated.len(), 1);
        assert!(table.allows("pigeon-sdk", "src/a.rs", GuardedLint::Methods, false));
        assert!(!table.allows("pigeon-sdk", "src/a.rs", GuardedLint::Types, false));
        assert!(!table.allows("pigeon-sdk", "src/b.rs", GuardedLint::Methods, false));
        assert!(table.allows("pigeon-crypto", "src/keys/mod.rs", GuardedLint::Types, true));
        assert!(!table.allows(
            "pigeon-crypto",
            "src/keys/mod.rs",
            GuardedLint::Types,
            false
        ));
        assert_eq!(table.files_of("pigeon-sdk"), vec!["src/a.rs"]);
    }

    #[test]
    fn every_node_kind_has_a_unique_name_that_reads_back() {
        for kind in NodeKind::ALL {
            assert_eq!(NodeKind::parse(kind.name()), Some(kind));
        }
        let mut names: Vec<&str> = NodeKind::ALL.iter().map(|kind| kind.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), NodeKind::ALL.len());
        assert_eq!(NodeKind::parse("fn"), None);
    }

    #[test]
    fn only_statements_carry_the_methods_lint_and_functions_with_bodies_carry_the_types_lint() {
        let methods: Vec<NodeKind> = NodeKind::ALL
            .into_iter()
            .filter(|kind| kind.admits(GuardedLint::Methods))
            .collect();
        assert_eq!(
            methods,
            vec![NodeKind::LetStatement, NodeKind::ExpressionStatement]
        );
        let types: Vec<NodeKind> = NodeKind::ALL
            .into_iter()
            .filter(|kind| kind.admits(GuardedLint::Types))
            .collect();
        assert_eq!(
            types,
            vec![
                NodeKind::LetStatement,
                NodeKind::ExpressionStatement,
                NodeKind::FnItem,
                NodeKind::ImplFn,
                NodeKind::TraitFnWithBody
            ]
        );
    }

    #[test]
    fn a_table_that_is_read_wrongly_is_refused() {
        let cases: [(&str, String); 12] = [
            ("unknown directive", "rows a b c".to_owned()),
            ("wrong field count", "row pigeon-sdk src/a.rs".to_owned()),
            (
                "unknown lint",
                format!("row pigeon-sdk src/a.rs clippy::all\nsite f let_statement {DIGEST}"),
            ),
            ("site before row", format!("site f let_statement {DIGEST}")),
            (
                "unknown kind",
                "row pigeon-sdk src/a.rs disallowed_methods\nsite f statement 00".to_owned(),
            ),
            (
                "short digest",
                "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement abcd".to_owned(),
            ),
            (
                "upper-case digest",
                format!(
                    "row pigeon-sdk src/a.rs disallowed_methods\nsite f let_statement {}",
                    DIGEST.to_uppercase()
                ),
            ),
            (
                "zero sites",
                "row pigeon-sdk src/a.rs disallowed_methods".to_owned(),
            ),
            (
                "directory row",
                format!("row pigeon-crypto src/kdf disallowed_types\nsite f fn_item {DIGEST}"),
            ),
            (
                "duplicate row",
                one_row(&format!(
                    "row pigeon-sdk src/a.rs disallowed_methods\nsite g let_statement {DIGEST}\n"
                )),
            ),
            (
                "duplicate site",
                one_row(&format!("site f let_statement {DIGEST}\n")),
            ),
            (
                "fn item for the methods lint",
                format!("row pigeon-sdk src/a.rs disallowed_methods\nsite f fn_item {DIGEST}"),
            ),
        ];
        for (name, text) in cases {
            assert!(Table::parse(&text).is_err(), "{name} must be refused");
        }
    }

    #[test]
    fn file_rows_are_plain_relative_rs_paths() {
        for good in ["src/a.rs", "tests/support/mod.rs", "src/a-b/c_d.rs"] {
            assert!(is_file_path(good), "{good}");
        }
        for bad in [
            "src",
            "src/kdf",
            "src/",
            "/src/a.rs",
            "../a.rs",
            "src/../a.rs",
            "src/*.rs",
            "src//a.rs",
            "",
            "a.rs/",
            "src/a.rs ",
        ] {
            assert!(!is_file_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_gated_entry_names_one_file_and_is_not_listed_twice() {
        assert!(Table::parse("gated pigeon-crypto src/keys disallowed_types keys").is_err());
        assert!(
            Table::parse(
                "gated pigeon-crypto src/keys/mod.rs disallowed_types keys\ngated pigeon-crypto src/keys/mod.rs disallowed_types keys"
            )
            .is_err()
        );
    }
}
