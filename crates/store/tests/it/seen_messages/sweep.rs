// SPDX-License-Identifier: AGPL-3.0-only
//! The expiry sweep through the public API, and what it leaves alone: no other record of the
//! profile (the chat history is pruned apart from the set).

use pigeon_core::seen_messages::SWEEP_CHUNK;
use pigeon_store::seen_messages::{SweepReport, sweep};

use super::support::{account_a, account_b, seen, show};
use crate::shared::Profile;

const NOW: u64 = 2_000_000_000;

#[test]
fn a_big_set_is_deleted_in_chunks_of_the_chunk_size() {
    let profile = Profile::new();
    let many = u16::try_from(SWEEP_CHUNK * 2 + 30).unwrap();
    profile
        .database
        .transaction(|transaction| {
            for number in 0..many {
                pigeon_store::seen_messages::insert_shown_in(
                    transaction,
                    &account_b(),
                    &super::support::id(number),
                    0,
                    0,
                )?;
            }
            Ok::<_, pigeon_store::error::StoreError>(())
        })
        .unwrap();
    let report = sweep(&profile.database, NOW * 1_000).unwrap();
    assert_eq!(
        report,
        SweepReport {
            deleted: usize::from(many),
            marks_deleted: 0,
            chunks: 3,
            largest_chunk: SWEEP_CHUNK,
            stopped: false,
        }
    );
    assert_eq!(seen(&profile.database, &account_b(), 0), None);
}

#[test]
fn a_sweep_leaves_every_other_record_of_the_profile() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 0));
    profile
        .database
        .put("contact.like.record", &[1, 2, 3])
        .unwrap();
    sweep(&profile.database, NOW * 1_000).unwrap();
    assert_eq!(
        profile
            .database
            .get("contact.like.record")
            .unwrap()
            .map(|v| v.to_vec()),
        Some(vec![1, 2, 3])
    );
}

#[test]
fn a_counted_entry_deleted_by_the_sweep_leaves_room_for_the_next_insert_of_its_sender() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 0));
    sweep(&profile.database, NOW * 1_000).unwrap();
    assert!(
        show(&profile.database, &account_a(), 1, NOW),
        "the id is new again"
    );
}
