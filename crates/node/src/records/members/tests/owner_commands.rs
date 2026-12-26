// SPDX-License-Identifier: AGPL-3.0-only
//! The members in memory follow what the commands of the owner write into the file of a
//! running node (ADR 0039 section 2.3).

use rusqlite::Connection;

use std::fmt::Write as _;

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};

use super::*;
use crate::records::{
    MemberRegister,
    device_list::{DevicePurge, PurgeScope},
    member_changes,
};

/// The queues that the looks deleted: the account and the device of each.
#[derive(Default)]
struct Purged(Mutex<Vec<([u8; ACCOUNT_ID_BYTES], u8)>>);

impl DevicePurge for Purged {
    fn purge(
        &self,
        _scope: &PurgeScope<'_>,
        _account_id: &AccountId,
        _device_id: DeviceId,
        _key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        unreachable!("a look is in no write transaction")
    }

    fn purged(&self, account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) {
        lock(&self.0).push((*account_id, device_id));
    }
}

impl Purged {
    /// What was deleted since the last call.
    fn take(&self) -> Vec<([u8; ACCOUNT_ID_BYTES], u8)> {
        std::mem::take(&mut lock(&self.0))
    }
}

/// The commands of the owner on the file of `network`: a process of their own, so they
/// share nothing with the node.
fn owner_of(network: &Network) -> MemberRegister {
    MemberRegister::open(
        &network.folder.path().join("directory.db"),
        NetworkId::new(NETWORK.into()).unwrap(),
        ROOMY.accounts,
        roomy_gate_for_tests(),
    )
    .unwrap()
}

fn watch_of(network: &Network) -> MemberWatch {
    purging_watch_of(network).0
}

fn purging_watch_of(network: &Network) -> (MemberWatch, Arc<Purged>) {
    let purged = Arc::new(Purged::default());
    let watch = MemberWatch::open(
        &network.folder.path().join("directory.db"),
        network.docs.clone(),
        network.members.clone(),
        purged.clone(),
    );
    (watch.unwrap(), purged)
}

/// Alice, Bob and Carol, each with one device, in the order of their ids.
fn three() -> [Owner; 3] {
    let mut three = [SEED_ALICE, SEED_BOB, SEED_CAROL].map(|seed| Owner::new(seed, 1));
    three.sort_by_key(|owner| owner.id);
    three
}

/// Makes the document of `owner` fail at every read, with no damage.
fn unreadable_document(raw: &Connection, owner: &Owner) {
    let mut id = String::new();
    for byte in owner.id {
        write!(id, "{byte:02x}").unwrap();
    }
    raw.execute_batch(&format!(
        "ALTER TABLE identity_docs RENAME TO away;
         CREATE VIEW identity_docs AS SELECT * FROM away
         WHERE account_id <> x'{id}' OR abs(-9223372036854775776 - length(account_id));"
    ))
    .unwrap();
}

fn readable_documents(raw: &Connection) {
    raw.execute_batch("DROP VIEW identity_docs; ALTER TABLE away RENAME TO identity_docs")
        .unwrap();
}

fn add(owner: &MemberRegister, account: &Owner, version: u64) {
    let doc = account.account.doc(version, &[NETWORK]);
    assert_eq!(owner.add(&doc, &account.list(version)).unwrap(), account.id);
}

/// Writes `rows` changes of an account that is in no network.
fn change_nobody(raw: &mut Connection, rows: i64) {
    let transaction = raw.transaction().unwrap();
    for _ in 0..rows {
        member_changes::record(&transaction, &[0; ACCOUNT_ID_BYTES]).unwrap();
    }
    transaction.commit().unwrap();
}

#[test]
fn an_added_account_is_in_memory_after_the_next_look() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let (alice, bob) = (alice(), bob());
    add(&owner, &alice, 1);
    add(&owner, &bob, 1);
    assert_eq!(network.in_memory(&alice), []);

    assert_eq!(logged(|| watch.look()), "");

    network.assert_holds(&alice, &[1, 2]);
    network.assert_holds(&bob, &[1]);
    assert_eq!(watch.place, 2);
}

/// The memory of a node counts a page cache for every other connection.
#[test]
fn the_connection_of_the_looks_keeps_no_page_cache_and_writes_nothing() {
    let network = Network::new(ROOMY);
    let watch = watch_of(&network);
    let pages: i64 = watch
        .changes
        .query_row("PRAGMA cache_size", [], |row| row.get(0))
        .unwrap();
    assert_eq!(pages, 0);
    let written = watch.changes.execute("DELETE FROM member_changes", []);
    assert!(written.is_err());
}

#[test]
fn later_records_of_a_member_are_taken_and_a_revoked_device_goes_out() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let mut alice = alice();
    network.enter(&alice);
    let revoked = alice.proven(2);
    alice.revoke(2);
    alice.add(1);
    add(&owner, &alice, 2);
    assert!(!network.members.file_admits(&revoked).unwrap(), "at once");

    watch.look();

    network.assert_holds(&alice, &[1, 3]);
}

/// The new device under the id 2 has another key, so what waits for the old one goes.
#[test]
fn a_look_deletes_the_queues_of_the_devices_that_the_file_no_longer_has() {
    let network = Network::new(ROOMY);
    let ((mut watch, purged), owner) = (purging_watch_of(&network), owner_of(&network));
    let (mut alice, bob) = (Owner::new(SEED_ALICE, 3), bob());
    network.enter(&alice);
    network.enter(&bob);
    alice.revoke(2);
    alice.revoke(3);
    alice.keys.remove(2);
    alice.keys.remove(1);
    alice.add(1);
    add(&owner, &alice, 2);
    watch.look();
    network.assert_holds(&alice, &[1, 2]);
    assert_eq!(purged.take(), [(alice.id, 2), (alice.id, 3)]);

    owner.remove(&alice.id).unwrap();
    watch.look();
    assert_eq!(purged.take(), [(alice.id, 1), (alice.id, 2)]);
    network.assert_holds(&bob, &[1]);
}

/// The device 3 is in memory until the device 1 comes back; then there is no room for it.
#[test]
fn a_device_that_is_left_out_for_room_keeps_its_queue() {
    let network = Network::new(MemberLimits {
        kept_devices: 1,
        extra_devices: 1,
        ..ROOMY
    });
    let ((mut watch, purged), owner) = (purging_watch_of(&network), owner_of(&network));
    let mut alice = Owner::new(SEED_ALICE, 3);
    alice.revoke(1);
    add(&owner, &alice, 1);
    watch.look();
    assert_eq!(network.in_memory(&alice), alice.devices(&[2, 3]));

    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let public = key.public_key().unwrap();
    alice.set.add(DeviceId::new(1).unwrap(), public).unwrap();
    alice.keys[0] = key;
    add(&owner, &alice, 2);
    watch.look();

    assert_eq!(network.in_memory(&alice), alice.devices(&[1, 2]));
    assert_eq!(purged.take(), []);
}

#[test]
fn an_account_that_cannot_be_read_keeps_its_queues() {
    let network = Network::new(ROOMY);
    let ((mut watch, purged), owner) = (purging_watch_of(&network), owner_of(&network));
    let alice = alice();
    network.enter(&alice);
    add(&owner, &alice, 2);
    let raw = network.raw();
    unreadable(&raw);
    watch.look();
    assert_eq!(network.in_memory(&alice), []);
    readable(&raw);
    watch.look();
    network.assert_holds(&alice, &[1, 2]);
    assert_eq!(purged.take(), []);
}

/// The new account has a lower id than the one that left, so it is read into a full table.
#[test]
fn an_account_that_comes_for_one_that_left_a_full_network_is_taken_at_once() {
    let network = Network::new(MemberLimits {
        accounts: 2,
        ..ROOMY
    });
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let [new, stays, leaves] = three();
    network.enter(&stays);
    network.enter(&leaves);
    owner.remove(&leaves.id).unwrap();
    add(&owner, &new, 1);
    change_nobody(&mut network.raw(), member_changes::KEPT);

    assert_eq!(logged(|| watch.look()), "");

    network.assert_holds(&new, &[1]);
    network.assert_holds(&stays, &[1]);
    network.assert_holds(&leaves, &[]);
    assert!(!network.is_behind());
}

/// Each row is read with the last state of the file, so the one of `new` comes before the
/// place of `leaves` is free.
#[test]
fn an_account_that_finds_the_table_full_is_taken_at_the_next_look() {
    let network = Network::new(MemberLimits {
        accounts: 2,
        ..ROOMY
    });
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let [new, stays, leaves] = three();
    network.enter(&stays);
    network.enter(&leaves);
    owner.remove(&stays.id).unwrap();
    add(&owner, &new, 1);
    owner.remove(&leaves.id).unwrap();
    add(&owner, &stays, 1);

    let lines = logged(|| watch.look());

    assert_eq!(network.in_memory(&new), []);
    assert!(network.is_behind());
    assert_eq!(lines.matches("is refused for now").count(), 1, "{lines}");
    assert_eq!(lines.lines().count(), 1, "{lines}");
    watch.look();
    network.assert_holds(&new, &[1]);
    network.assert_holds(&stays, &[1]);
    network.assert_holds(&leaves, &[]);
    assert!(!network.is_behind());
}

#[tokio::test]
async fn a_removed_account_has_no_grant_at_once_and_goes_out_at_the_next_look() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let (alice, bob) = (alice(), bob());
    network.enter(&alice);
    network.enter(&bob);
    let device = alice.proven(1);
    owner.remove(&alice.id).unwrap();
    assert!(!network.members.file_admits(&device).unwrap());
    assert!(network.members.pass(&Claim::proven(&device)));

    watch.look();

    network.assert_holds(&alice, &[]);
    network.assert_holds(&bob, &[1]);
    tokio::time::timeout(HANG_GUARD, network.members.gone(&device))
        .await
        .expect("hang guard: the removal");
}

/// The keys of an account stay in the memory of the node after its records are gone,
/// until the look forgets them.
#[test]
fn the_look_forgets_the_keys_of_a_changed_account() {
    use crate::records::device_list::AccountKeyLookup as _;
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let alice = alice();
    network.enter(&alice);
    owner.remove(&alice.id).unwrap();
    let known = || {
        let gate = roomy_gate_for_tests();
        let keys = network.docs.account_keys(&alice.id, &mut gate.slot());
        keys.unwrap().is_some()
    };
    assert!(known());

    watch.look();

    assert!(!known());
}

#[test]
fn a_look_with_nothing_new_and_a_look_after_a_start_read_no_account() {
    let network = Network::new(ROOMY);
    let alice = alice();
    add(&owner_of(&network), &alice, 1);
    let network = network.restarted(ROOMY).unwrap();
    let mut watch = watch_of(&network);
    assert_eq!(watch.place, 1, "the start read this change");
    network.enter(&bob());

    let ((), _, reads) = test_support::counted(|| watch.look());

    assert_eq!(reads, 0);
    network.assert_holds(&alice, &[1, 2]);
}

#[test]
fn an_account_that_cannot_be_read_keeps_the_place_and_is_tried_again() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let (alice, bob) = (alice(), bob());
    add(&owner, &alice, 1);
    add(&owner, &bob, 1);
    let raw = network.raw();
    unreadable(&raw);

    let lines = logged(|| watch.look());

    assert_eq!(watch.place, 0, "the row of an account that was not read");
    assert!(network.is_behind());
    assert_eq!(lines.lines().count(), 2, "{lines}");
    watch.look();
    assert_eq!(watch.place, 0);
    readable(&raw);
    assert_eq!(logged(|| watch.look()), "");
    network.assert_holds(&alice, &[1, 2]);
    network.assert_holds(&bob, &[1]);
    assert!(!network.is_behind());
    assert_eq!(watch.place, 2);
}

/// The first look stops at the account and the second one reads every account.
#[test]
fn an_account_that_cannot_be_read_stops_no_other() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let accounts = three();
    for account in &accounts {
        add(&owner, account, 1);
    }
    let raw = network.raw();
    unreadable_document(&raw, &accounts[0]);
    watch.look();
    assert_eq!(network.in_memory(&accounts[2]), []);

    let lines = logged(|| watch.look());

    assert_eq!(network.in_memory(&accounts[0]), []);
    for account in &accounts[1..] {
        assert_eq!(network.in_memory(account), account.devices(&[1]));
    }
    assert_eq!((watch.place, network.is_behind()), (0, true));
    assert_eq!(lines.lines().count(), 1, "{lines}");
    assert!(!network.health.is_closed(), "no damage");
    readable_documents(&raw);
    watch.look();
    network.assert_holds(&accounts[0], &[1]);
    assert_eq!((watch.place, network.is_behind()), (3, false));
}

/// The damage comes after a failure that may pass, and before an account that is whole.
#[test]
fn a_damage_ends_a_read_of_every_account_and_closes_the_network() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let accounts = three();
    for account in &accounts {
        add(&owner, account, 1);
    }
    change_nobody(&mut network.raw(), member_changes::KEPT);
    let raw = network.raw();
    raw.execute(
        "UPDATE identity_docs SET record = x'00' WHERE account_id = ?1",
        [accounts[1].id.as_slice()],
    )
    .unwrap();
    unreadable_document(&raw, &accounts[0]);

    let ((), _, reads) = test_support::counted(|| watch.look());

    assert!(network.health.is_closed());
    assert_eq!(reads, 2);
}

/// A write of the node itself lost the account: no row says so, the count of losses does.
#[test]
fn an_account_lost_after_a_write_of_the_node_comes_back_at_the_next_look() {
    let network = Network::new(ROOMY);
    let mut watch = watch_of(&network);
    let alice = alice();
    network.publish_doc(&alice, 1, &[NETWORK]);
    let raw = network.raw();
    let hook = install_after_commit(move || unreadable(&raw));
    network.publish_list(&alice, 1);
    drop(hook);
    readable(&network.raw());
    assert_eq!(network.in_memory(&alice), []);

    watch.look();

    network.assert_holds(&alice, &[1, 2]);
    assert!(!network.is_behind());
}

#[test]
fn a_table_that_cannot_be_read_keeps_the_place_and_is_tried_again() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let alice = alice();
    add(&owner, &alice, 1);
    let raw = network.raw();
    raw.execute_batch("ALTER TABLE member_changes RENAME TO away_changes")
        .unwrap();

    let lines = logged(|| watch.look());

    assert!(
        lines.contains("cannot read a member of a private network"),
        "{lines}"
    );
    assert_eq!(watch.place, 0);
    raw.execute_batch("ALTER TABLE away_changes RENAME TO member_changes")
        .unwrap();
    watch.look();
    network.assert_holds(&alice, &[1, 2]);
}

/// The rows of both accounts are gone from the table when the node looks: it reads the
/// accounts of the file, and those of its memory that the file no longer has.
#[test]
fn a_node_that_is_too_far_behind_reads_every_account() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    let (alice, bob) = (alice(), bob());
    network.enter(&bob);
    add(&owner, &alice, 1);
    owner.remove(&bob.id).unwrap();
    change_nobody(&mut network.raw(), member_changes::KEPT);

    watch.look();

    network.assert_holds(&alice, &[1, 2]);
    network.assert_holds(&bob, &[]);
    assert_eq!(watch.place, member_changes::KEPT + 2);
}

#[test]
fn a_damage_that_a_look_meets_closes_the_network_and_ends_the_looks() {
    let network = Network::new(ROOMY);
    let (mut watch, owner) = (watch_of(&network), owner_of(&network));
    add(&owner, &alice(), 1);
    network
        .raw()
        .execute("UPDATE identity_docs SET record = x'00'", [])
        .unwrap();
    watch.look();
    assert!(network.health.is_closed());

    let (lines, _, reads) = test_support::counted(|| logged(|| watch.look()));

    assert_eq!((lines.as_str(), reads), ("", 0));
}

#[tokio::test]
async fn the_looks_go_on_while_the_node_runs() {
    let network = Network::new(ROOMY);
    let watch = Arc::new(Mutex::new(watch_of(&network)));
    let looks = tokio::spawn(run_member_watch(watch, Duration::from_millis(5)));
    let owner = owner_of(&network);
    for account in [alice(), bob()] {
        add(&owner, &account, 1);
        let deadline = std::time::Instant::now() + HANG_GUARD;
        while network.in_memory(&account).is_empty() {
            assert!(std::time::Instant::now() < deadline, "no look took it");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    looks.abort();
}
