// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents the provisioning carried are stored by the
//! activation (ADR 0025 section 2.8.2, "Payload layout"; spec section 3.8.10):
//! in the one transaction that stores the grants and the records of the
//! linking, or not at all. Real keys, a real `SQLCipher` file, the production
//! Argon2id.

use std::fmt::Write as _;

use pigeon_crypto::{account::AccountId, seed::Seed};
use pigeon_store::{
    correspondents,
    error::{ContactError, MailboxError, StoreError},
    grant_fanout,
};

use super::{
    activation::{
        DEVICE, INITIATOR, LISTED_VERSION, activate_facts, database_path, device, listed, names,
        still_holds_everything,
    },
    carried_grants::{carried, grant_records, networks, staging_database, write_key},
    drafted, network, seed,
};
use crate::{
    new_device_draft::{ActivationError, carried as carried_store, secrets::locked},
    profile::activation_records::{ActivationRecords, LISTED_RECORD},
};

/// The account of a seed other than the one the tests link.
fn account_of(seed_text: &[u8; 64]) -> AccountId {
    let seed = Seed::from_provisioning(seed_text).expect("a canonical seed");
    *pigeon_core::account::seed_account_keys(&seed)
        .unwrap()
        .account_id()
}

const FRIEND: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const STRANGER: &[u8; 64] = b"1bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

const NOT_CARRIED: &[u8; 64] = b"2bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

const PREFIX: &str = "correspondent.v1.";

/// The prefix of the fan-out records of the activation (spec section 3.8.10).
const FANOUT_PREFIX: &str = "linking.fanout.v1.";

/// The name the store keeps the record of `account` under: lower-case hex.
fn record_name(account: &AccountId) -> String {
    let digits = account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        });
    format!("{PREFIX}{digits}")
}

#[test]
fn activation_writes_the_carried_set_with_the_grants_in_one_transaction() {
    let (friend, other) = (account_of(FRIEND), account_of(STRANGER));
    let mut carried_accounts = [*friend.as_bytes(), *other.as_bytes()];
    carried_accounts.sort_unstable();
    let grants = [carried(1, b"public", 0x11, 1, &write_key())];
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = &grants;
    facts.correspondents = &carried_accounts;
    let account_networks = networks(&[b"public"]);
    facts.networks = &account_networks;

    let profile = activate_facts(&draft, &facts, &database_path(&directory)).unwrap();

    assert!(profile.is_correspondent(&friend).unwrap());
    assert!(profile.is_correspondent(&other).unwrap());
    assert!(!profile.is_correspondent(&account_of(NOT_CARRIED)).unwrap());
    assert_eq!(profile.received_grants().unwrap().len(), 1);
    let fanout = profile.pending_fanouts().unwrap();
    let fanned_out: Vec<[u8; 32]> = fanout
        .records
        .iter()
        .map(|record| *record.account())
        .collect();
    assert_eq!(
        fanned_out, carried_accounts,
        "one fan-out record per carried account"
    );
    assert_eq!(fanout.malformed, 0);
}

#[test]
fn the_store_writes_one_pending_fan_out_record_per_carried_account() {
    let (friend, other) = (account_of(FRIEND), account_of(STRANGER));
    let mut accounts = [*friend.as_bytes(), *other.as_bytes()];
    accounts.sort_unstable();
    let grants = [carried(1, b"public", 0x11, 1, &write_key())];
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    carried_store::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &accounts,
        &records,
    )
    .unwrap();

    let listed = grant_fanout::list(&database).unwrap();
    let fanned_out: Vec<[u8; 32]> = listed
        .records
        .iter()
        .map(|record| *record.account())
        .collect();
    assert_eq!(fanned_out, accounts);
    assert!(
        listed
            .records
            .iter()
            .all(|record| !record.is_done(&[0; 32], &network(b"public"))),
        "nothing is done at activation"
    );
}

#[test]
fn a_provisioning_without_correspondents_stores_none() {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let facts = listed(&draft, &seed, device(DEVICE));

    let profile = activate_facts(&draft, &facts, &database_path(&directory)).unwrap();

    assert!(!profile.is_correspondent(&account_of(FRIEND)).unwrap());
    let fanout = profile.pending_fanouts().unwrap();
    assert!(
        fanout.records.is_empty(),
        "no carried account, no fan-out record"
    );
    assert_eq!(fanout.malformed, 0);
}

#[test]
fn a_refused_activation_stores_no_correspondent() {
    // A grant for a network the account does not list refuses the activation
    // before anything is written: no profile, so no correspondent record.
    let friend = account_of(FRIEND);
    let grants = [carried(1, b"left", 0x11, 1, &write_key())];
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = &grants;
    let carried_accounts = [*friend.as_bytes()];
    facts.correspondents = &carried_accounts;
    let account_networks = [network(b"public")];
    facts.networks = &account_networks;

    let refused = activate_facts(&draft, &facts, &database_path(&directory));

    assert!(matches!(
        refused,
        Err(ActivationError::GrantNetworkNotListed)
    ));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&draft));
}

#[test]
fn a_grant_the_store_refuses_rolls_the_correspondents_back() {
    // Store rule 2: another mailbox for the same (sender, network). The set is
    // written in the same transaction, so none of it stays.
    let friend = account_of(FRIEND);
    let key = write_key();
    let grants = [
        carried(1, b"public", 0x11, 1, &key),
        carried(1, b"public", 0x99, 2, &key),
    ];
    let accounts = [*friend.as_bytes()];
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    let outcome = carried_store::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &accounts,
        &records,
    );

    assert_eq!(
        outcome,
        Err(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged
        ))
    );
    assert_eq!(
        database.names_with_prefix(PREFIX).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        database.names_with_prefix(FANOUT_PREFIX).unwrap(),
        Vec::<String>::new(),
        "the fan-out records leave with the transaction"
    );
    assert!(database.get(LISTED_RECORD).unwrap().is_none());
    assert_eq!(grant_records(&database), Vec::<String>::new());
}

#[test]
fn a_correspondent_the_store_refuses_rolls_the_grants_back() {
    // A damaged record already under the name: the set write is refused whole
    // and the grants written before it leave with the transaction.
    let friend = account_of(FRIEND);
    let grants = [carried(1, b"public", 0x11, 1, &write_key())];
    let accounts = [*friend.as_bytes()];
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    database.put(&record_name(&friend), &[7]).unwrap();
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    let outcome = carried_store::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &accounts,
        &records,
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::CorrespondentMalformed))
    );
    assert_eq!(grant_records(&database), Vec::<String>::new());
    assert!(database.get(LISTED_RECORD).unwrap().is_none());
    assert!(correspondents::contains(&database, &friend).is_err());
    assert_eq!(
        database.names_with_prefix(FANOUT_PREFIX).unwrap(),
        Vec::<String>::new()
    );
}
