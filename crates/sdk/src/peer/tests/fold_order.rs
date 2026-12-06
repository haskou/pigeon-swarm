// SPDX-License-Identifier: AGPL-3.0-only
//! The order in which one fetch's answers are folded (`contacts::fold_answers`,
//! ADR 0011 section 2.6, merge list, point 6.1): ascending by the version of the
//! list, not by its bytes. The protobuf varint of a version above 127 sorts the
//! other way as bytes (200 is `C8 01`, 256 is `80 02`), so an order by bytes
//! folds 256 first and then 200 as a lower list that teaches nothing. The
//! effect is on the signatures checked: in version order the second answer is a
//! newer list and is verified; in the reverse order it is a lower list that
//! costs no check.

use pigeon_crypto::work_count::{self, WorkCounts};

use super::fixture::{ALICE_SEED, Person};
use crate::contacts::{Folded, KnownTrust, Source, fold_answers};

const LOWER_VERSION: u64 = 200;
const HIGHER_VERSION: u64 = 256;

/// The classical and the post-quantum signature checks of the fold in version
/// order: the document and the list of the first answer, and the list of the
/// second, which is newer. In the reverse order the lower list teaches nothing
/// and the fold costs one check fewer of each.
const CHECKS_IN_VERSION_ORDER: u32 = 3;

/// The `DeviceList` of Alice at `version`: her first device only, so that the
/// two lists differ in their version.
fn list_at(alice: &Person, version: u64) -> Vec<u8> {
    alice.device_list(version, &alice.first_devices())
}

/// Folds the answers at 200 and 256, given in `order`, for a first sight of
/// Alice. Returns the version of the list the contact ends at and the work the
/// fold cost.
fn fold_in(order: [u64; 2]) -> (u64, WorkCounts) {
    let alice = Person::new(ALICE_SEED);
    // One document for both answers: signatures are randomized, so two signed
    // copies of one version would be a fork.
    let identity_doc = alice.identity_doc(1, &[b"public"]);
    let lists: Vec<Vec<u8>> = order
        .iter()
        .map(|version| list_at(&alice, *version))
        .collect();
    let served: Vec<(&[u8], &[u8])> = lists
        .iter()
        .map(|list| (identity_doc.as_slice(), list.as_slice()))
        .collect();

    work_count::reset();
    let folded = fold_answers(
        Source::Served,
        None,
        KnownTrust::default(),
        &alice.account_id(),
        &served,
    )
    .result;
    let counts = work_count::take();

    let Ok(Folded::Changed { contact, refusal }) = folded else {
        panic!("a first sight of two good answers makes a contact");
    };
    assert!(refusal.is_none(), "{refusal:?}");
    (contact.device_list_crypto().version(), counts)
}

#[test]
fn answers_at_versions_200_and_256_are_folded_in_version_order_whatever_the_order_given() {
    for order in [
        [LOWER_VERSION, HIGHER_VERSION],
        [HIGHER_VERSION, LOWER_VERSION],
    ] {
        let (version, counts) = fold_in(order);

        assert_eq!(version, HIGHER_VERSION, "{order:?}");
        assert_eq!(
            (
                counts.classical_signature_checks,
                counts.post_quantum_signature_checks
            ),
            (CHECKS_IN_VERSION_ORDER, CHECKS_IN_VERSION_ORDER),
            "{order:?}: the 256 list is a newer list for the contact and is verified"
        );
    }
}
