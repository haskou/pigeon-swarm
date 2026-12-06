// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: the SDK reads the record, a rule decides the verdict and the store applies
//! it in one transaction. The control of the `round_verdict_made_by_hand` and
//! `due_round_made_by_hand` failures.
use pigeon_core::rotation::rounds::{RoundTime, due, link};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::Database,
    error::StoreError,
    rotation_mark::{apply_in, read_in},
};

fn probe(database: &Database, mailboxes: &[NetworkId]) {
    let _: Result<(), StoreError> = database.transaction(|transaction| {
        let (verdict, handles) = due(
            &read_in(transaction)?,
            mailboxes,
            RoundTime {
                now: 1_000,
                maximum: 172_800,
            },
        )?;
        if let Some(verdict) = verdict {
            apply_in(transaction, verdict)?;
        }
        for round in &handles {
            apply_in(transaction, link(&read_in(transaction)?, round, 2)?)?;
        }
        Ok(())
    });
}

fn main() {}
