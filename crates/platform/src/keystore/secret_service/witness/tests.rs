// SPDX-License-Identifier: AGPL-3.0-only
//! The rule of the witness of a name and the shape of a witness (holder
//! SL-HOLD-PS1480, tests PW1 to PW5; spec section 3.15.5, The witness of a name).
//!
//! Each half of every compound rule has a row that fails through that half alone:
//! the witness half (mark here, no witness), the mark half (witness here, no mark)
//! and, for a removal, the boot half (this boot, both here).

use super::super::boot::BootTag;
use super::super::item_ops::{read_answer_on_proven_absence, removal_on_proven_absence};
use super::super::locator::StoreTag;
use super::*;
use crate::keystore::{FactorSourceError, KeyLossReason, Removal, TemporaryReason};

const KEY_MISSING: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyMissing);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);
const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

fn a_name() -> ItemName {
    let boot = BootTag::of_this_boot().expect("a canonical boot id");
    ItemName::prepared(&boot, &StoreTag::new_unique(&boot))
}

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text).expect("a valid object path")
}

/// PW1 (killers K1 witness half dropped, K2 mark half dropped, K3 a constant).
#[test]
fn a_proven_absence_counts_only_beside_the_witness_in_the_store_of_its_mark() {
    let rows = [
        (true, true, true),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ];
    for (prepared_here, witness_here, counts) in rows {
        assert_eq!(
            a_proven_absence_counts(prepared_here, witness_here),
            counts,
            "mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// PW2: a read of a proven absence is key loss only where the absence counts;
/// every other row is temporary, never a restore.
#[test]
fn a_read_of_a_proven_absence_is_key_loss_only_beside_the_witness() {
    let rows = [
        (true, true, KEY_MISSING),
        (true, false, UNCLASSIFIED),
        (false, true, UNCLASSIFIED),
        (false, false, UNCLASSIFIED),
    ];
    for (prepared_here, witness_here, answer) in rows {
        assert_eq!(
            read_answer_on_proven_absence(prepared_here, witness_here),
            answer,
            "mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// PW3 (killers K4 boot half dropped, K1, K2): all eight rows; the three rows
/// with exactly one conjunct false each fail through that conjunct alone.
#[test]
fn a_removal_of_a_proven_absence_is_final_only_for_another_boot_beside_the_witness() {
    let rows = [
        (false, true, true, Removal::AbsentFinal),
        (true, true, true, Removal::AbsentPending),
        (false, false, true, Removal::AbsentPending),
        (false, true, false, Removal::AbsentPending),
        (true, false, true, Removal::AbsentPending),
        (true, true, false, Removal::AbsentPending),
        (false, false, false, Removal::AbsentPending),
        (true, false, false, Removal::AbsentPending),
    ];
    for (from_this_boot, prepared_here, witness_here, removal) in rows {
        assert_eq!(
            removal_on_proven_absence(from_this_boot, prepared_here, witness_here),
            removal,
            "this boot {from_this_boot}, mark here {prepared_here}, witness here {witness_here}"
        );
    }
}

/// PW4 (killer K5 per arm): the one listing rule of the item search and of the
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

/// PW5 (killer K7): a witness holds its own service value and the name, the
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
