// SPDX-License-Identifier: AGPL-3.0-only
//! The one listing rule and the shape of a witness (spec section 3.15.5, The witness
//! of a name). The rules of a proven absence are tested with the verdicts, in
//! `keystore/t1_verdicts/tests.rs`.

use super::super::boot::BootTag;
use super::super::locator::StoreTag;
use super::*;
use crate::keystore::{FactorSourceError, TemporaryReason};

const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);
const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

fn a_name() -> ItemName {
    let boot = BootTag::of_this_boot().expect("a canonical boot id");
    ItemName::prepared(&boot, &StoreTag::new_unique(&boot))
}

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text).expect("a valid object path")
}

/// The one listing rule of the item search and of the
/// witness search. Never the first of several.
#[test]
fn one_listing_is_nothing_one_unlocked_path_store_locked_or_unclassified() {
    let a = path("/org/freedesktop/secrets/collection/login/2");
    let b = path("/org/freedesktop/secrets/collection/login/3");
    let none: &[OwnedObjectPath] = &[];
    let only_a = std::slice::from_ref(&a);
    let only_b = std::slice::from_ref(&b);
    let both = &[a.clone(), b.clone()];
    assert_eq!(one_listed(none, none), Ok(None));
    assert_eq!(one_listed(only_a, none), Ok(Some(&a)));
    assert_eq!(
        one_listed(none, only_a),
        Err(BusFailure::Answered(STORE_LOCKED))
    );
    let unclassified: [(&[OwnedObjectPath], &[OwnedObjectPath]); 4] =
        [(both, none), (only_a, only_b), (none, both), (both, only_a)];
    for (unlocked, locked) in unclassified {
        assert_eq!(
            one_listed(unlocked, locked),
            Err(BusFailure::Answered(UNCLASSIFIED)),
            "unlocked {unlocked:?}, locked {locked:?}"
        );
    }
}

/// A witness holds its own service value and the name, the
/// constant label and an empty secret; no item search (`pigeon-swarm`) and no mark
/// search (`pigeon-swarm-store`) shares its service value.
#[test]
fn a_witness_holds_only_its_service_and_the_name_and_an_empty_secret() {
    let name = a_name();
    let attributes = witness_attributes(&name);
    assert_eq!(attributes.len(), 2);
    assert_eq!(attributes["service"], "pigeon-swarm-witness");
    assert_eq!(attributes["account"], name.as_str());
    for other in ["pigeon-swarm", "pigeon-swarm-store"] {
        assert_ne!(attributes["service"], other);
    }
    let witness = the_new_witness(&name);
    assert_eq!(witness.label, "Pigeon Swarm key witness");
    assert_eq!(witness.attributes, attributes);
    assert!(witness.secret.is_empty(), "a witness holds no secret");
}
