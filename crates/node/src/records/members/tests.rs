// SPDX-License-Identifier: AGPL-3.0-only
//! The members in memory follow the file, whatever happens around a commit (ADR 0039
//! section 2.3): one test for each row of its table. Real accounts, records and files.

mod owner_commands;

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    pin::pin,
    time::Duration,
};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey, identity_records::device_list::DeviceSet, mothers,
};

use super::{test_support::proof_of, *};
use crate::{
    logging::{subscriber, test_support::Capture},
    records::{
        RecordPublishOutcome,
        device_list::{DeviceListStore as _, PublishOutcome, SqliteDeviceListStore},
        fixtures::{NoBundles, SEED_ALICE, SEED_BOB, SEED_CAROL, open_admission},
        identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore},
        probe::{FailedCommit, fail_the_next_commit, install_after_commit},
        verification_gate::roomy_gate_for_tests,
    },
};

const NETWORK: &str = "n1";
const HANG_GUARD: Duration = Duration::from_secs(30);
const ROOMY: MemberLimits = MemberLimits {
    accounts: 8,
    kept_devices: 8,
    extra_devices: 8,
};

type Keys = Vec<(u8, [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES])>;

/// An account with its devices: the key of the device `n` is the one at `n - 1`.
struct Owner {
    account: mothers::Account,
    id: [u8; ACCOUNT_ID_BYTES],
    keys: Vec<DeviceAuthKey>,
    set: DeviceSet,
}

impl Owner {
    fn new(seed: &[u8; 64], devices: u8) -> Self {
        let account = mothers::Account::of(seed);
        let mut owner = Self {
            id: account.account_id_bytes(),
            account,
            keys: Vec::new(),
            set: DeviceSet::new(),
        };
        owner.add(devices);
        owner
    }

    fn add(&mut self, count: u8) {
        for _ in 0..count {
            let key = DeviceAuthKey::generate_for_tests().unwrap();
            let id = u8::try_from(self.keys.len() + 1).unwrap();
            let public = key.public_key().unwrap();
            self.set.add(DeviceId::new(id).unwrap(), public).unwrap();
            self.keys.push(key);
        }
    }

    fn revoke(&mut self, id: u8) {
        let key = self.key(id).public_key().unwrap();
        self.set.revoke(&key).unwrap();
    }

    fn key(&self, id: u8) -> &DeviceAuthKey {
        &self.keys[usize::from(id) - 1]
    }

    fn list(&self, version: u64) -> Vec<u8> {
        self.account.device_list(version, &self.set)
    }

    fn proven(&self, id: u8) -> ProvenDevice {
        let network = NetworkId::new(NETWORK.into()).unwrap();
        proof_of(&network, self.account.keys().account_id(), id, self.key(id)).1
    }

    /// The devices `ids` with their keys, as the table holds them.
    fn devices(&self, ids: &[u8]) -> Keys {
        let key = |id: u8| self.key(id).public_key().unwrap().serialize();
        ids.iter().map(|id| (*id, key(*id))).collect()
    }
}

/// The two stores of a private network that change its members, on one file.
struct Network {
    docs: Arc<SqliteIdentityDocStore>,
    lists: SqliteDeviceListStore,
    members: Arc<Members>,
    health: SetHealth,
    folder: Arc<tempfile::TempDir>,
}

impl Network {
    fn new(limits: MemberLimits) -> Self {
        Self::on(Arc::new(tempfile::tempdir().unwrap()), limits).unwrap()
    }

    /// The network on the files of `folder`, as at a start.
    fn on(folder: Arc<tempfile::TempDir>, limits: MemberLimits) -> Result<Self, MembersError> {
        let path = folder.path().join("directory.db");
        let health = SetHealth::for_tests(NETWORK);
        let gate = roomy_gate_for_tests();
        let docs = SqliteIdentityDocStore::open_with_admission(
            &path,
            open_admission(100, NETWORK),
            gate.clone(),
        )?
        .with_members(limits, health.clone())?;
        let members = docs.members();
        let docs = Arc::new(docs);
        let lists = SqliteDeviceListStore::open(&path, docs.clone(), Arc::new(NoBundles), gate)?
            .with_members(members.clone());
        Ok(Self {
            docs,
            lists,
            members: members.unwrap(),
            health,
            folder,
        })
    }

    /// The same files after a stop.
    fn restarted(self, limits: MemberLimits) -> Result<Self, MembersError> {
        let folder = Arc::clone(&self.folder);
        drop(self);
        Self::on(folder, limits)
    }

    /// Another handle of the list store on the same file and the same members.
    fn other_lists(&self) -> SqliteDeviceListStore {
        SqliteDeviceListStore::open(
            &self.folder.path().join("directory.db"),
            self.docs.clone(),
            Arc::new(NoBundles),
            roomy_gate_for_tests(),
        )
        .unwrap()
        .with_members(Some(Arc::clone(&self.members)))
    }

    /// Brings `owner` in, with the first list of his devices.
    fn enter(&self, owner: &Owner) {
        self.publish_doc(owner, 1, &[NETWORK]);
        self.publish_list(owner, 1);
    }

    fn publish_doc(&self, owner: &Owner, version: u64, networks: &[&str]) {
        let record = owner.account.doc(version, networks);
        let outcome = self.docs.publish_from_client(&record);
        assert_eq!(outcome.unwrap(), RecordPublishOutcome::Accepted { version });
    }

    fn publish_list(&self, owner: &Owner, version: u64) {
        let outcome = self.lists.publish(&owner.list(version)).unwrap();
        assert_eq!(outcome, PublishOutcome::Accepted { version });
    }

    fn raw(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.folder.path().join("directory.db")).unwrap()
    }

    fn in_memory(&self, owner: &Owner) -> Keys {
        lock(&self.members.held).devices_of(&owner.id)
    }

    fn is_behind(&self) -> bool {
        lock(&self.members.held).is_behind()
    }

    /// The table has the devices `ids` of `owner`, and the reader of the file says the
    /// same.
    #[track_caller]
    fn assert_holds(&self, owner: &Owner, ids: &[u8]) {
        assert_eq!(self.in_memory(owner), owner.devices(ids), "in memory");
        let file = self.members.read(&owner.id).unwrap();
        let file: Keys = file.iter().map(|held| (held.id, held.key)).collect();
        assert_eq!(file, owner.devices(ids), "in the file");
    }
}

fn alice() -> Owner {
    Owner::new(SEED_ALICE, 2)
}

fn bob() -> Owner {
    Owner::new(SEED_BOB, 1)
}

/// Makes every read of a member of `network` fail, with no damage, until
/// [`readable`].
fn unreadable(raw: &rusqlite::Connection) {
    raw.execute_batch("ALTER TABLE admitted_identities RENAME TO away")
        .unwrap();
}

fn readable(raw: &rusqlite::Connection) {
    raw.execute_batch("ALTER TABLE away RENAME TO admitted_identities")
        .unwrap();
}

/// The lines that `work` logs.
fn logged(work: impl FnOnce()) -> String {
    let capture = Capture::default();
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), work);
    capture.text()
}

#[test]
fn a_member_is_in_memory_after_his_records_and_after_a_start() {
    let network = Network::new(ROOMY);
    let (alice, bob) = (alice(), bob());
    network.publish_doc(&alice, 1, &[NETWORK]);
    network.assert_holds(&alice, &[]);
    network.publish_list(&alice, 1);
    network.assert_holds(&alice, &[1, 2]);
    network.enter(&bob);
    network.assert_holds(&bob, &[1]);

    let network = network.restarted(ROOMY).unwrap();
    network.assert_holds(&alice, &[1, 2]);
    network.assert_holds(&bob, &[1]);
}

#[test]
fn an_account_whose_document_came_without_a_place_is_no_member() {
    let network = Network::new(ROOMY);
    let alice = alice();
    let replica = SqliteIdentityDocStore::open(
        &network.folder.path().join("directory.db"),
        roomy_gate_for_tests(),
    )
    .unwrap();
    let _ = replica.publish(&alice.account.doc(1, &[NETWORK])).unwrap();
    network.publish_list(&alice, 1);
    network.assert_holds(&alice, &[]);
    network.restarted(ROOMY).unwrap().assert_holds(&alice, &[]);
}

#[test]
fn a_file_with_too_many_accounts_or_a_damaged_row_does_not_open() {
    let network = Network::new(ROOMY);
    network.enter(&alice());
    network.enter(&bob());
    let of = |accounts| MemberLimits { accounts, ..ROOMY };
    let network = network.restarted(of(2)).unwrap();
    let folder = Arc::clone(&network.folder);
    let refused = network.restarted(of(1)).err().unwrap();
    assert!(
        matches!(refused, MembersError::TooMany { most: 1 }),
        "{refused}"
    );

    let network = Network::on(folder, ROOMY).unwrap();
    let raw = network.raw();
    raw.execute("UPDATE identity_docs SET record = x'00'", [])
        .unwrap();
    let refused = network.restarted(ROOMY).err().unwrap();
    assert!(
        matches!(
            refused,
            MembersError::Store(RecordStoreError::CorruptRecord)
        ),
        "{refused}"
    );
}

#[test]
fn a_start_tells_once_how_many_devices_have_no_place() {
    let mut network = Network::new(ROOMY);
    network.enter(&Owner::new(SEED_ALICE, 9));
    network.enter(&Owner::new(SEED_BOB, 10));
    for (extra_devices, left_out) in [(ROOMY.extra_devices, None), (0, Some("devices=3\n"))] {
        let limits = MemberLimits {
            extra_devices,
            ..ROOMY
        };
        let mut started = None;
        let lines = logged(|| started = Some(network.restarted(limits).unwrap()));
        network = started.unwrap();
        let told = usize::from(left_out.is_some());
        assert_eq!(lines.lines().count(), told, "{lines}");
        assert!(lines.contains(left_out.unwrap_or_default()), "{lines}");
    }
}

#[test]
fn a_revoked_device_goes_out_and_the_others_stay() {
    let network = Network::new(ROOMY);
    let (mut alice, bob) = (alice(), bob());
    network.enter(&alice);
    network.enter(&bob);
    let revoked = alice.proven(2);
    assert!(network.members.pass(&Claim::proven(&revoked)));
    assert!(network.members.file_admits(&revoked).unwrap());
    alice.revoke(2);
    network.publish_list(&alice, 2);
    network.assert_holds(&alice, &[1]);
    network.assert_holds(&bob, &[1]);
    assert!(!network.members.pass(&Claim::proven(&revoked)));
    assert!(!network.members.file_admits(&revoked).unwrap());
}

#[test]
fn a_revocation_learned_from_a_refused_list_takes_the_device_out() {
    let network = Network::new(ROOMY);
    let mut alice = alice();
    network.publish_doc(&alice, 1, &[NETWORK]);
    network.publish_list(&alice, 5);
    alice.revoke(2);
    let outcome = network.lists.publish(&alice.list(3)).unwrap();
    assert!(
        matches!(outcome, PublishOutcome::Stale { .. }),
        "{outcome:?}"
    );
    network.assert_holds(&alice, &[1]);
}

#[test]
fn an_account_that_leaves_the_network_goes_out() {
    let network = Network::new(ROOMY);
    let alice = alice();
    network.enter(&alice);
    network.publish_doc(&alice, 2, &["public"]);
    network.assert_holds(&alice, &[]);
    network.publish_doc(&alice, 3, &["public", NETWORK]);
    network.assert_holds(&alice, &[1, 2]);
}

#[test]
fn an_account_that_is_removed_goes_out() {
    let network = Network::new(ROOMY);
    let (alice, bob) = (alice(), bob());
    network.enter(&alice);
    network.enter(&bob);
    assert!(network.docs.remove_account(&alice.id).unwrap());
    network.assert_holds(&alice, &[]);
    network.assert_holds(&bob, &[1]);
}

#[test]
fn a_commit_that_answers_an_error_leaves_what_the_file_has() {
    for (outcome, revoked, left) in [
        (FailedCommit::Landed, &[1][..], &[][..]),
        (FailedCommit::RolledBack, &[1, 2], &[1, 2]),
    ] {
        let network = Network::new(ROOMY);
        let mut alice = alice();
        network.enter(&alice);
        alice.revoke(2);
        fail_the_next_commit(outcome);
        network.lists.publish(&alice.list(2)).unwrap_err();
        network.assert_holds(&alice, revoked);

        let network = Network::new(ROOMY);
        network.enter(&alice);
        fail_the_next_commit(outcome);
        network.docs.remove_account(&alice.id).unwrap_err();
        let gone = left.is_empty();
        network.assert_holds(&alice, if gone { &[] } else { &[1] });

        let network = Network::new(ROOMY);
        network.enter(&alice);
        fail_the_next_commit(outcome);
        let leaves = alice.account.doc(2, &["public"]);
        network.docs.publish_from_client(&leaves).unwrap_err();
        network.assert_holds(&alice, if gone { &[] } else { &[1] });
        assert!(!network.is_behind(), "{outcome:?}");
    }
}

#[test]
fn an_account_that_cannot_be_read_after_a_commit_goes_out_and_the_write_is_answered() {
    let network = Network::new(ROOMY);
    let (mut alice, bob) = (alice(), bob());
    network.enter(&alice);
    network.enter(&bob);
    alice.revoke(2);
    let raw = network.raw();
    let hook = install_after_commit(move || unreadable(&raw));
    let lines = logged(|| network.publish_list(&alice, 2));
    drop(hook);
    readable(&network.raw());
    let refused = "is refused for now: it could not be taken into memory";
    assert_eq!(lines.matches(refused).count(), 1, "{lines}");
    assert_eq!(network.in_memory(&alice), []);
    network.assert_holds(&bob, &[1]);
    assert!(network.is_behind());
    assert!(!network.health.is_closed(), "no damage");
    alice.add(1);
    let lines = logged(|| network.publish_list(&alice, 3));
    network.assert_holds(&alice, &[1, 3]);
    assert_eq!(lines, "", "every device has a place");
}

#[test]
fn a_damage_met_after_a_commit_closes_the_network() {
    let network = Network::new(ROOMY);
    let alice = alice();
    network.publish_doc(&alice, 1, &[NETWORK]);
    let raw = network.raw();
    let hook = install_after_commit(move || {
        raw.execute("UPDATE identity_docs SET record = x'00'", [])
            .unwrap();
    });
    network.publish_list(&alice, 1);
    drop(hook);
    assert_eq!(network.in_memory(&alice), []);
    assert!(network.health.is_closed());
}

#[test]
fn a_panic_after_a_commit_takes_the_account_out() {
    let network = Network::new(ROOMY);
    let (mut alice, bob) = (alice(), bob());
    network.enter(&alice);
    network.enter(&bob);
    alice.revoke(2);
    let hook = install_after_commit(|| panic!("after the commit"));
    let publish = AssertUnwindSafe(|| network.lists.publish(&alice.list(2)));
    assert!(catch_unwind(publish).is_err());
    drop(hook);
    assert_eq!(network.in_memory(&alice), []);
    network.assert_holds(&bob, &[1]);
    assert!(network.is_behind());
}

#[test]
fn a_list_stopped_after_its_commit_does_not_bring_a_removed_account_back() {
    let network = Network::new(ROOMY);
    let mut alice = alice();
    network.enter(&alice);
    alice.add(1);
    let (docs, id) = (Arc::clone(&network.docs), alice.id);
    let hook = install_after_commit(move || {
        // The publish of the list waits here while the removal runs to its end.
        if docs.fetch(&id).unwrap().is_some() {
            assert!(docs.remove_account(&id).unwrap());
        }
    });
    network.publish_list(&alice, 2);
    drop(hook);
    network.assert_holds(&alice, &[]);
}

#[test]
fn a_removal_stopped_after_its_commit_does_not_take_out_an_account_that_came_back() {
    let network = Network::new(ROOMY);
    let alice = alice();
    network.enter(&alice);
    let (doc, list) = (alice.account.doc(2, &[NETWORK]), alice.list(2));
    let again = SqliteIdentityDocStore::open_with_admission(
        &network.folder.path().join("directory.db"),
        open_admission(100, NETWORK),
        roomy_gate_for_tests(),
    )
    .unwrap();
    let lists = network.other_lists();
    let hook = install_after_commit(move || {
        let _ = again.publish_from_client(&doc).unwrap();
        let _ = lists.publish(&list).unwrap();
    });
    assert!(network.docs.remove_account(&alice.id).unwrap());
    drop(hook);
    network.assert_holds(&alice, &[1, 2]);
}

#[test]
fn an_older_list_stopped_after_its_commit_does_not_bring_a_revoked_device_back() {
    let network = Network::new(ROOMY);
    let mut alice = alice();
    network.enter(&alice);
    alice.add(1);
    let older = alice.list(2);
    alice.revoke(2);
    let (newer, lists) = (alice.list(3), network.other_lists());
    let hook = install_after_commit(move || {
        let _ = lists.publish(&newer).unwrap();
    });
    let _ = network.lists.publish(&older).unwrap();
    drop(hook);
    network.assert_holds(&alice, &[1, 3]);
}

#[test]
fn the_file_and_not_the_memory_admits() {
    let network = Network::new(ROOMY);
    let alice = alice();
    network.enter(&alice);
    let device = alice.proven(1);
    let other = SqliteIdentityDocStore::open(
        &network.folder.path().join("directory.db"),
        roomy_gate_for_tests(),
    )
    .unwrap();
    assert!(other.remove_account(&alice.id).unwrap());
    assert!(network.members.pass(&Claim::proven(&device)));
    assert!(!network.members.file_admits(&device).unwrap());
}

/// A fetch holds the read connection of the network: a stranger is refused all the same,
/// also under the account id of a member, and a member waits.
#[test]
fn a_stranger_is_refused_while_a_fetch_holds_the_file_and_a_member_waits() {
    let network = Network::new(ROOMY);
    let (alice, bob) = (alice(), bob());
    network.enter(&alice);
    let mut thief = Owner::new(SEED_ALICE, 1);
    thief.keys[0] = DeviceAuthKey::generate_for_tests().unwrap();
    let members = &network.members;
    let fetch = members.database.reader();
    std::thread::scope(|scope| {
        let (refused, answers) = std::sync::mpsc::channel();
        let (admitted, grants) = std::sync::mpsc::channel();
        scope.spawn(move || {
            for stranger in [&thief, &bob] {
                let passed = members.pass(&Claim::proven(&stranger.proven(1)));
                refused.send(passed).unwrap();
            }
        });
        let device = alice.proven(1);
        scope.spawn(move || {
            let admits = members.file_admits(&device).unwrap();
            admitted.send(admits).unwrap();
        });
        let heard = [(); 2].map(|()| answers.recv_timeout(HANG_GUARD));
        let early = grants.recv_timeout(Duration::from_millis(50));
        drop(fetch);
        assert_eq!(heard, [Ok(false), Ok(false)]);
        early.unwrap_err();
        assert_eq!(grants.recv_timeout(HANG_GUARD), Ok(true));
    });
}

#[test]
fn a_file_that_cannot_be_read_neither_admits_nor_refuses() {
    let network = Network::new(ROOMY);
    let alice = alice();
    network.enter(&alice);
    let raw = network.raw();
    unreadable(&raw);
    network.members.file_admits(&alice.proven(1)).unwrap_err();
    assert!(!network.health.is_closed());
    readable(&raw);
    assert!(network.members.file_admits(&alice.proven(1)).unwrap());
    raw.execute("UPDATE identity_docs SET record = x'00'", [])
        .unwrap();
    network.members.file_admits(&alice.proven(1)).unwrap_err();
    assert!(network.health.is_closed());
}

#[test]
fn a_full_table_refuses_no_list_so_a_revocation_takes_effect() {
    let network = Network::new(MemberLimits {
        extra_devices: 2,
        ..ROOMY
    });
    let mut alice = Owner::new(SEED_ALICE, 8);
    let bob = Owner::new(SEED_BOB, 10);
    let carol = Owner::new(SEED_CAROL, 3);
    network.enter(&bob);
    network.enter(&alice);
    alice.revoke(3);
    alice.add(2);
    let line = logged(|| network.publish_list(&alice, 2));
    // Nine devices are active, and no extra place is free: the last one is refused.
    let kept = [1, 2, 4, 5, 6, 7, 8, 9];
    assert_eq!(network.in_memory(&alice), alice.devices(&kept));
    assert!(!network.members.pass(&Claim::proven(&alice.proven(3))));
    network.enter(&carol);
    network.assert_holds(&carol, &[1, 2, 3]);
    network.assert_holds(&bob, &(1..=10).collect::<Vec<u8>>());

    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.contains("devices=1") && line.contains(NETWORK),
        "{line}"
    );
    let [first, second, ..] = alice.id;
    assert!(
        !line.contains(&format!("{first:02x}{second:02x}")),
        "{line}"
    );
}

#[tokio::test]
async fn whoever_waits_for_a_device_hears_when_it_goes_and_not_before() {
    let network = Network::new(ROOMY);
    let (mut alice, bob) = (alice(), bob());
    network.enter(&alice);
    let device = alice.proven(2);
    let mut gone = pin!(network.members.gone(&device));
    assert!(
        tokio::time::timeout(Duration::ZERO, &mut gone)
            .await
            .is_err()
    );
    network.enter(&bob);
    assert!(
        tokio::time::timeout(Duration::ZERO, &mut gone)
            .await
            .is_err()
    );
    alice.revoke(2);
    network.publish_list(&alice, 2);
    tokio::time::timeout(HANG_GUARD, gone)
        .await
        .expect("hang guard: the revocation");
    network.members.gone(&device).await;
}
