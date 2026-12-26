// SPDX-License-Identifier: AGPL-3.0-only
//! The count of accounts of a private network at the start (ADR 0039 section 2.4): at
//! the bound it opens, one account over it is closed for the run and the others are not.

use std::path::Path;

use pigeon_node::{directory::DIRECTORY_DB_FILE, records::MemberLimits};
use rusqlite::Connection;

use super::support::{ONE, TWO, fill_account, folder, id, node};
use crate::common::records::{Account, Device};

/// Gives places in the file of `folder` to accounts with no document, until `count`
/// accounts have one.
fn fill_places(folder: &Path, count: usize) {
    let mut file = Connection::open(folder.join(DIRECTORY_DB_FILE)).unwrap();
    let held: usize = file
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|held| usize::try_from(held).unwrap())
        .unwrap();
    let transaction = file.transaction().unwrap();
    for number in held..count {
        let mut account = [0xff; 32];
        account[..8].copy_from_slice(&u64::try_from(number).unwrap().to_be_bytes());
        transaction
            .execute(
                "INSERT INTO admitted_identities (account_id) VALUES (?1)",
                [account.as_slice()],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

#[test]
fn a_network_at_the_count_opens_and_one_over_it_is_closed_alone() {
    let mut node = node();
    fill_account(&node, TWO, &Account::alice(), &Device::new(1));
    let most = MemberLimits::NODE.accounts;
    assert_eq!(most, 28_672);
    for (count, opens) in [(most, true), (most + 1, false)] {
        node.networks = None;
        fill_places(&folder(&node, ONE), count);
        let networks = node.open_networks().unwrap();
        assert_eq!(networks.served(&id(ONE)).is_some(), opens, "{count}");
        assert!(networks.served(&id(TWO)).is_some(), "{count}");
    }
}
