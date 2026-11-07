// SPDX-License-Identifier: AGPL-3.0-only
//! What the directory service does with a full verification gate (spec 4.5,
//! holder cases 40 and 41): a request that needs a signature check ends with no
//! answer at all, never `INTERNAL`; a fetch is answered as ever; and the
//! dropped request, sent again once the gate empties, is taken.

use pigeon_net::directory::{DirectoryResponse, RecordKind};

use super::test_support::{Account, Fixture, fetch, open_admission, publish};
use crate::records::gate_tests::support::{Saturated, gate_of};

#[test]
fn handle_returns_none_for_a_publish_that_a_full_gate_drops_and_answers_a_fetch() {
    let gate = gate_of(1, 1);
    let node = Fixture::with_gate(open_admission(10), gate.clone());
    let alice = Account::alice();
    node.admit(&alice);
    let update = alice.profile(1, "Alice");
    let saturated = Saturated::of(&gate, 1, 1, &alice.keys(), &alice.profile(1, "holder"));

    let dropped = node.try_send(publish(RecordKind::Profile, update.clone()));
    let fetched = node.try_send(fetch(RecordKind::IdentityDoc, &alice));

    // No answer, so no `INTERNAL` and no error: the stream ends with no bytes.
    assert_eq!(dropped, None);
    assert!(matches!(
        fetched,
        Some(DirectoryResponse::FetchRecord { .. })
    ));
    drop(saturated);
    assert_eq!(
        node.send(publish(RecordKind::Profile, update)),
        DirectoryResponse::PublishRecord { version: 1 }
    );
}
