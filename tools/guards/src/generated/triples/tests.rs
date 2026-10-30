// SPDX-License-Identifier: AGPL-3.0-only
use super::{MATRIX, expand, tag_of, union, untagged};
use crate::generated::select::{Entry, EntryKind, Selection};

fn selection(paths: &[&str]) -> Selection {
    Selection {
        entries: paths
            .iter()
            .map(|path| Entry {
                path: (*path).to_owned(),
                kind: EntryKind::Method,
            })
            .collect(),
        excluded: std::collections::BTreeSet::new(),
        indirect: std::collections::BTreeSet::new(),
        conditions: std::collections::BTreeMap::new(),
    }
}

#[test]
fn all_expands_to_the_nine_triples_in_matrix_order() {
    assert_eq!(expand("all").expect("all"), MATRIX);
    assert_eq!(MATRIX.len(), 9);
}

#[test]
fn groups_and_single_triples_combine_without_repeats() {
    assert_eq!(
        expand("windows, x86_64-pc-windows-msvc, web").expect("expands"),
        [
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
            "wasm32-unknown-unknown"
        ]
    );
}

#[test]
fn an_unknown_triple_or_group_is_refused() {
    assert!(expand("sparc-unknown-linux-gnu").is_err());
    assert!(expand("everything").is_err());
    assert!(expand("").is_err());
}

#[test]
fn an_entry_on_every_triple_has_no_tag() {
    let both = vec![
        ("a".to_owned(), selection(&["c::T::run"])),
        ("b".to_owned(), selection(&["c::T::run"])),
    ];
    let (lines, _) = union(&both);
    assert_eq!(lines, ["method c::T::run"]);
}

#[test]
fn an_entry_missing_on_a_triple_is_tagged_with_the_triples_it_exists_on() {
    let both = vec![
        ("a".to_owned(), selection(&["c::T::run", "c::T::only_a"])),
        ("b".to_owned(), selection(&["c::T::run", "c::T::only_b"])),
    ];
    let (lines, _) = union(&both);
    assert_eq!(
        lines,
        [
            "method c::T::only_a @a",
            "method c::T::only_b @b",
            "method c::T::run"
        ]
    );
}

#[test]
fn the_tag_is_split_off_an_entry_line() {
    assert_eq!(tag_of("method c::T::x @a,b"), Some("a,b"));
    assert_eq!(untagged("method c::T::x @a,b"), "method c::T::x");
    assert_eq!(tag_of("method c::T::x"), None);
}
