// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: the store reads the record in a transaction, a rule decides the verdict
//! and the store applies it in the same transaction. The control of the
//! `store_cannot_make_a_round_verdict`, `store_cannot_make_a_due_round` and
//! `round_verdict_applied_twice` failures.
use pigeon_core::rotation::rounds::{RoundTime, complete, due};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::Database,
    error::StoreError,
    rotation_mark::{apply_in, read_in},
};

fn probe(database: &Database, mailboxes: &[NetworkId]) {
    let _: Result<(), StoreError> = database.transaction(|transaction| {
        let read = read_in(transaction)?;
        let (verdict, handles) = due(
            &read,
            mailboxes,
            RoundTime {
                now: 1_000,
                maximum: 172_800,
            },
        )?;
        if let Some(verdict) = verdict {
            apply_in(transaction, verdict)?;
        }
        for round in handles {
            let read = read_in(transaction)?;
            apply_in(transaction, complete(&read, round)?)?;
        }
        Ok(())
    });
}

fn main() {}
