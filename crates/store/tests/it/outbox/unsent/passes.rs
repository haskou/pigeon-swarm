// SPDX-License-Identifier: AGPL-3.0-only
//! The passes and the reads over the copies: none lists, holds, ends or changes an unsent text.

use pigeon_core::history::retention::{RetentionSetting, SkipReason};
use pigeon_core::outbox::inbox_read::OwnMailboxes;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::DropReason;
use pigeon_store::database::Database;
use pigeon_store::history::{self, PruneStep};
use pigeon_store::outbox::{
    PruneRun, accounts_to_send, drop_every_copy_in, drop_outside_in, expire_account_in,
    left_of_account, prune_terminal_in, queued_accounts, state_of_copy,
};

use super::super::support::{
    NOW, SEED_A, SEED_B, account, address, awaiting_first, copy, enqueue, id, keep, key,
    pending_copy,
};
use super::{RowId, row, rows, store_short};
use crate::history::support::store_contact;
use crate::shared::Profile;

/// Long after every age limit of the copies.
const LATER: u64 = NOW + 400 * 24 * 60 * 60;

/// One pass or read over `database`, whose account of [`SEED_A`] has unsent texts and rows of the
/// other families, and whose account of [`SEED_B`] has unsent texts alone.
type Pass = fn(&Database, &OutboxSettings);

const PASSES: [(&str, Pass); 9] = [
    ("queued_accounts", |database, _| {
        let held = queued_accounts(database).unwrap();
        assert!(held.holds_account(&account(SEED_A)));
        assert!(!held.holds_account(&account(SEED_B)));
        assert_eq!((held.len(), held.malformed_deleted), (1, 0));
    }),
    ("accounts_to_send", |database, _| {
        let listed = accounts_to_send(database).unwrap();
        let accounts: Vec<_> = listed.into_iter().map(|(account, _)| account).collect();
        assert_eq!(accounts, [account(SEED_A)]);
    }),
    ("left_of_account", |database, _| {
        let left = left_of_account(database, &account(SEED_B)).unwrap();
        assert!(left.to_send.is_empty() && left.awaiting.is_empty());
    }),
    ("copy_states", |database, _| {
        // The bytes of a row id, asked for as if they were the id of a copy.
        let as_a_copy = pigeon_core::outbox::MessageId::from_bytes(*UNSENT.as_bytes());
        assert_eq!(state_of_copy(database, &as_a_copy).unwrap(), None);
    }),
    ("history_hold_in", |database, settings| {
        let step = database
            .transaction(|transaction| {
                let one = RetentionSetting::new(100).unwrap();
                history::set_retention(transaction, Some(one))?;
                let mut run = PruneRun::new(*settings, NOW);
                history::prune_chunk_in(transaction, &account(SEED_B), &mut run)
            })
            .unwrap();
        assert!(
            !matches!(step, PruneStep::Skipped(SkipReason::UnfinishedCopy)),
            "an unsent text is no copy, so it does not hold the retention"
        );
    }),
    ("expire_account_in", |database, settings| {
        let expired = database
            .transaction(|transaction| {
                let mailboxes = OwnMailboxes::unread(&[1]);
                expire_account_in(transaction, settings, &account(SEED_A), LATER, &mailboxes)
            })
            .unwrap();
        assert!(expired.ended > 0, "the copies beside the text expire");
    }),
    ("drop_every_copy_in", |database, settings| {
        let dropped = database
            .transaction(|transaction| drop_every_copy_in(transaction, settings, NOW))
            .unwrap();
        assert_eq!(dropped, 3);
    }),
    ("drop_outside_in", |database, settings| {
        let dropped = database
            .transaction(|transaction| {
                let reason = DropReason::DeviceNotActive;
                drop_outside_in(transaction, settings, &account(SEED_A), &[], reason, NOW)
            })
            .unwrap();
        assert_eq!(dropped, 2, "the pending text and the copy a node took");
    }),
    ("prune_terminal_in", |database, settings| {
        database
            .transaction(|transaction| {
                drop_every_copy_in(transaction, settings, NOW)?;
                prune_terminal_in(transaction, settings, LATER)
            })
            .unwrap();
        assert_eq!(rows(database, "outbox.t.v1."), []);
    }),
];

const UNSENT: RowId = row(7, 7);

#[test]
fn no_pass_over_the_copies_touches_an_unsent_text() {
    let settings = OutboxSettings::default();
    for (what, pass) in PASSES {
        let profile = Profile::new();
        let database = &profile.database;
        store_contact(database, SEED_A);
        store_contact(database, SEED_B);
        let device = address(SEED_A, 1, key());
        store_short(database, &account(SEED_A), UNSENT, "beside the copies");
        store_short(database, &account(SEED_B), row(8, 8), "alone");
        awaiting_first(database, &settings, &device, id(1, 0), NOW, 0);
        enqueue(database, &settings, &device, &copy(id(1, 1), NOW)).unwrap();
        keep(database, &settings, &device, pending_copy(id(1, 2), NOW, 1)).unwrap();
        let before = rows(database, "outbox.u.v1.");
        assert_eq!(before.len(), 2);

        pass(database, &settings);

        assert_eq!(rows(database, "outbox.u.v1."), before, "{what}");
    }
}
