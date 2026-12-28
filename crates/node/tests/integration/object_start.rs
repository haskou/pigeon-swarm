// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: the node does not serve beside a store of objects that it cannot read
//! (ADR 0009 section 2.10).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use crate::node_identity::fixture::{Place, refuse};

#[test]
fn a_damaged_object_database_stops_the_start_before_the_node_listens() {
    let place = Place::new();
    fs::write(place.file("objects.db"), "no database ".repeat(400)).unwrap();

    let refusal = refuse(place.node());

    assert_eq!(refusal.status.code(), Some(1), "{}", refusal.stderr);
    assert!(!refusal.stdout.contains("LISTEN"), "{}", refusal.stdout);
    let reason = refusal.reason();
    assert!(
        reason.contains("cannot use the database of the objects"),
        "{reason}"
    );
}
