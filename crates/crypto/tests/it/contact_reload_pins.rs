// SPDX-License-Identifier: AGPL-3.0-only
//! The pins of a contact's reloaded list (ADR 0011 section 2.6, merge list,
//! points 3 to 6): a verifier that restarts rebuilds its joined list from the
//! newest list it accepted ([`VerifiedDeviceList::reload_pairs`],
//! `restricted_to_allowed_pairs`), and the next list it accepts must not make
//! active a key that the joined list kept from its id.
//!
//! Every accept starts from the reload of the previous step, the way a
//! verifier that restarts between two lists works: `accept` is
//! `verify(bytes, keys, Some(reloaded))`, and the reread after it is the
//! reload of that result (its reload pairs and its revoked pairs, applied to
//! the newest list verified alone). The store and the profile (disk open) are
//! the SDK's.
//!
//! Real `XEdDSA` and ML-DSA-87 keys, real device keys, real signatures
//! (`RecordSigner::device_list`); no doubles. The file calls both unsigned
//! functions of the SDK stored-contact path, each at one reviewed site.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::StoredCheckpoint;
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::mothers::Account;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use support::{SEED_V1, SEED_V2, listed};

type Pair = (DeviceId, DeviceAuthPublicKey);

/// The one call of `with_trusted_revocations` in this file: every test goes through it.
fn apply_trusted(
    list: &VerifiedDeviceList,
    revoked: &[Pair],
) -> Result<VerifiedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one call of `with_trusted_revocations` in this test file, over a list the test signed and verified itself"
    )]
    let applied = list.with_trusted_revocations(revoked);
    applied
}

/// The one call of `restricted_to_allowed_pairs` in this file: every test goes through it.
fn rebuild_under(
    list: &VerifiedDeviceList,
    (allowed, pinned, revoked): (&[Pair], &[Pair], &[Pair]),
    checkpoint: &StoredCheckpoint,
) -> Result<VerifiedDeviceList, RecordError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one call of `restricted_to_allowed_pairs` in this test file, over a list the test signed and verified itself"
    )]
    let applied = list.restricted_to_allowed_pairs(allowed, pinned, revoked, checkpoint);
    applied
}

/// The rebuild of `list` from the three sets under the checkpoint of `list`
/// with no stored `added_at`: every key takes the one `list` gives it.
fn rebuild_restricted(
    list: &VerifiedDeviceList,
    allowed: &[Pair],
    pinned: &[Pair],
    revoked: &[Pair],
) -> Result<VerifiedDeviceList, RecordError> {
    let devices = list.devices();
    let checkpoint =
        StoredCheckpoint::new(devices.floor(), devices.compacted_count(), &[]).unwrap();
    rebuild_under(list, (allowed, pinned, revoked), &checkpoint)
}

fn alice() -> Account {
    Account::of(SEED_V1)
}

/// A second account, from another mother seed.
fn bob() -> Account {
    Account::of(SEED_V2)
}

/// The bytes of the signed list `devices` at `version`.
fn signed(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let signer = account.signer();
    signer.device_list(version, devices, &[]).expect("signed")
}

/// What `RecordSigner::device_list` answers for `devices`.
fn sign_result(account: &Account, devices: &DeviceSet) -> Result<Vec<u8>, RecordError> {
    account.signer().device_list(50, devices, &[])
}

/// `bytes` verified and joined to `known`.
fn verify(
    account: &Account,
    bytes: &[u8],
    known: Option<&VerifiedDeviceList>,
) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, account.keys(), known).expect("verifies")
}

/// What `held` learns from the list `bytes` at or below its version.
fn learn(account: &Account, bytes: &[u8], held: &VerifiedDeviceList) -> StaleListOutcome {
    VerifiedDeviceList::learn_from_stale(bytes, account.keys(), held).expect("learns")
}

/// The list `devices` at `version` verified alone, as a first list.
fn alone(account: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    verify(account, &signed(account, version, devices), None)
}

/// What one contact holds: the joined list and the bytes of the newest list
/// it accepted (what the verifier stores).
struct Contact {
    account: Account,
    joined: VerifiedDeviceList,
    newest: Vec<u8>,
}

impl Contact {
    /// A contact that holds `devices` at `version` as its first list.
    fn first(version: u64, devices: &DeviceSet) -> Self {
        let account = alice();
        let newest = signed(&account, version, devices);
        let joined = verify(&account, &newest, None);
        Self {
            account,
            joined,
            newest,
        }
    }

    /// Accepts the newer list `devices` at `version`.
    fn accept(&mut self, version: u64, devices: &DeviceSet) {
        let bytes = signed(&self.account, version, devices);
        self.joined = verify(&self.account, &bytes, Some(&self.joined));
        self.newest = bytes;
    }

    /// The reload after a restart: the joined list rebuilt from the newest
    /// list verified alone, its reload pairs and its revoked pairs. The
    /// rebuilt list admits no more than the joined one.
    fn restart(&mut self) {
        let newest = verify(&self.account, &self.newest, None);
        let reloaded = reload(&self.joined, &newest);
        assert!(
            reloaded.admits_no_more_than(&self.joined),
            "a reload admits no more than the joined list"
        );
        self.joined = reloaded;
    }

    /// The accept of `devices` at `version` after a restart, as every accept
    /// of these tests.
    fn restart_and_accept(&mut self, version: u64, devices: &DeviceSet) {
        self.restart();
        self.accept(version, devices);
    }

    /// The same contact after a restart, this one left as it is.
    fn reread(&self) -> Self {
        let mut copy = Self {
            account: alice(),
            joined: self.joined.clone(),
            newest: self.newest.clone(),
        };
        copy.restart();
        copy
    }

    fn status(&self, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
        self.joined.devices().status(key)
    }

    fn active_key(&self, number: u8) -> Option<DeviceAuthPublicKey> {
        self.joined.devices().active_key(id(number))
    }
}

/// `joined` rebuilt from `newest` by its reload pairs and its revoked pairs.
fn reload(joined: &VerifiedDeviceList, newest: &VerifiedDeviceList) -> VerifiedDeviceList {
    let pairs = joined.reload_pairs(newest).expect("reload pairs");
    let revoked = revoked_pairs_of(joined);
    rebuild_under(
        newest,
        (pairs.allowed(), pairs.pinned(), &revoked),
        &stored_checkpoint_of(joined, &[pairs.allowed(), pairs.pinned(), &revoked]),
    )
    .expect("a reload of the joined list")
}

/// The checkpoint a verifier stores of `joined`: its floor and count, and the
/// `added_at` it holds for every key of the stored `sets`.
fn stored_checkpoint_of(joined: &VerifiedDeviceList, sets: &[&[Pair]]) -> StoredCheckpoint {
    let devices = joined.devices();
    let added_at: Vec<(DeviceAuthPublicKey, u64)> = sets
        .iter()
        .flat_map(|set| set.iter())
        .map(|(_, key)| {
            (
                *key,
                devices.added_at(key).expect("a key of the joined list"),
            )
        })
        .collect();
    StoredCheckpoint::new(devices.floor(), devices.compacted_count(), &added_at).unwrap()
}

/// The revoked keys of `list` under the id it holds them.
fn revoked_pairs_of(list: &VerifiedDeviceList) -> Vec<Pair> {
    list.devices()
        .revoked()
        .into_iter()
        .map(|key| match list.devices().status(&key) {
            Some(DeviceStatus::Revoked(device_id)) => (device_id, key),
            other => panic!("a revoked key reads as revoked: {other:?}"),
        })
        .collect()
}

/// Keys sorted ascending, as the list orders them.
fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..count).map(|_| device_auth_public_key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// The owner merge of two sets of listed devices (two devices linked
/// concurrently under one id: the smaller key is standby).
fn merged(first: &[(u8, DeviceAuthPublicKey)], second: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    listed(first).merge(&listed(second)).expect("under the cap")
}

/// `set` with `key` revoked.
fn revoking(mut set: DeviceSet, key: &DeviceAuthPublicKey) -> DeviceSet {
    set.revoke(key).expect("listed");
    set
}

fn is_active(status: Option<DeviceStatus>) -> bool {
    matches!(status, Some(DeviceStatus::Active(_)))
}

// K1 (R6): a standby key that a newer list lists alone.

/// The joined list of R6: v10 lists K1 and the larger key under id 2, the
/// fork v21 the smaller one; the join keeps the larger key active. Returns
/// the contact, K1, the smaller and the larger key.
fn r6_contact() -> (
    Contact,
    DeviceAuthPublicKey,
    DeviceAuthPublicKey,
    DeviceAuthPublicKey,
) {
    let keys = sorted_keys(2);
    let (small, large, k1) = (keys[0], keys[1], device_auth_public_key());
    let mut contact = Contact::first(10, &listed(&[(1, k1), (2, large)]));
    contact.accept(21, &listed(&[(1, k1), (2, small)]));
    assert_eq!(contact.status(&large), Some(DeviceStatus::Active(id(2))));
    assert_eq!(contact.status(&small), Some(DeviceStatus::Standby(id(2))));
    (contact, k1, small, large)
}

#[test]
fn a_standby_key_listed_alone_by_a_newer_list_is_not_active_after_a_reload() {
    let (mut contact, k1, small, large) = r6_contact();

    contact.restart();
    assert_eq!(contact.joined.devices().active(), vec![(id(1), k1)]);
    assert_eq!(contact.active_key(2), None);

    // The accept of v22, which lists the smaller key alone under id 2.
    contact.accept(22, &listed(&[(1, k1), (2, small)]));
    assert!(!is_active(contact.status(&small)));
    assert_eq!(contact.active_key(2), None);
    assert_eq!(contact.joined.devices().active(), vec![(id(1), k1)]);
    // The reread of the same state.
    contact.restart();
    assert!(!is_active(contact.status(&small)));
    assert_eq!(contact.active_key(2), None);
    assert_eq!(contact.joined.devices().active(), vec![(id(1), k1)]);

    contact.restart_and_accept(23, &listed(&[(1, k1), (2, small)]));
    assert!(!is_active(contact.status(&small)));

    // The owner merge lists both: the larger key holds id 2 again.
    contact.restart_and_accept(24, &merged(&[(1, k1), (2, large)], &[(2, small)]));
    assert_eq!(contact.status(&large), Some(DeviceStatus::Active(id(2))));
    assert_eq!(contact.status(&small), Some(DeviceStatus::Standby(id(2))));
}

// K2 (R7): a key that a newer list lists under another id.

/// The joined list of R7: v10 lists K1 and M under id 5, the fork v11 lists
/// Q (smaller than M) under id 5, and v21 lists M under id 7; the join keeps
/// M active under id 5 and Q standby. Returns the contact, K1, M and Q.
fn r7_contact() -> (
    Contact,
    DeviceAuthPublicKey,
    DeviceAuthPublicKey,
    DeviceAuthPublicKey,
) {
    let keys = sorted_keys(2);
    let (key_q, key_m, k1) = (keys[0], keys[1], device_auth_public_key());
    let mut contact = Contact::first(10, &listed(&[(1, k1), (5, key_m)]));
    contact.accept(11, &listed(&[(1, k1), (5, key_q)]));
    contact.accept(21, &listed(&[(1, k1), (7, key_m)]));
    assert_eq!(contact.status(&key_m), Some(DeviceStatus::Active(id(5))));
    assert_eq!(contact.status(&key_q), Some(DeviceStatus::Standby(id(5))));
    (contact, k1, key_m, key_q)
}

#[test]
fn a_key_listed_under_another_id_is_not_active_after_a_reload() {
    let (mut contact, k1, key_m, key_q) = r7_contact();

    contact.restart_and_accept(22, &listed(&[(1, k1), (7, key_m), (5, key_q)]));
    let reread = contact.reread();
    for (step, view) in [("accept", &contact), ("reread", &reread)] {
        assert!(!is_active(view.status(&key_m)), "{step}: M");
        assert!(!is_active(view.status(&key_q)), "{step}: Q");
        assert_eq!(view.active_key(5), None, "{step}: id 5");
        assert_eq!(view.active_key(7), None, "{step}: id 7");
        let active = view.joined.devices().active();
        assert_eq!(active, vec![(id(1), k1)], "{step}: active pairs");
    }

    // A list that lists M under id 5 again lifts both pins.
    contact.restart_and_accept(23, &merged(&[(1, k1), (5, key_m)], &[(5, key_q)]));
    assert_eq!(contact.status(&key_m), Some(DeviceStatus::Active(id(5))));
    assert_eq!(contact.status(&key_q), Some(DeviceStatus::Standby(id(5))));
}

// K3: the floor climb of a standby key listed by three versions.

#[test]
fn a_standby_key_listed_by_three_list_versions_is_counted_once_and_never_active() {
    let keys = sorted_keys(2);
    let (standby, larger, k1) = (keys[0], keys[1], device_auth_public_key());
    let all_three = merged(&[(1, k1), (2, larger)], &[(2, standby)]);
    let mut contact = Contact::first(20, &all_three);
    let first_count = contact.joined.held_entry_count();
    assert_eq!(contact.status(&standby), Some(DeviceStatus::Standby(id(2))));

    for version in 21..=23 {
        contact.restart_and_accept(version, &all_three);
        assert_eq!(contact.joined.held_entry_count(), first_count, "v{version}");
        assert!(!is_active(contact.status(&standby)), "v{version}");
        contact.restart();
        assert_eq!(
            contact.joined.held_entry_count(),
            first_count,
            "v{version} reread"
        );
        assert!(!is_active(contact.status(&standby)), "v{version} reread");
    }

    // The next version revokes the larger key: the standby key holds id 2.
    contact.restart_and_accept(24, &revoking(all_three, &larger));
    assert_eq!(contact.status(&standby), Some(DeviceStatus::Active(id(2))));
}

// K4: a pin the joined list never held.

#[test]
fn a_pin_the_joined_list_never_held_makes_no_key_active() {
    let account = alice();
    let (k1, x) = (device_auth_public_key(), device_auth_public_key());
    let newest = alone(&account, 21, &listed(&[(1, k1)]));
    let reloaded = rebuild_restricted(&newest, &[(id(1), k1)], &[(id(3), x)], &[]).unwrap();

    // A newer list lists X under a higher id: the pin keeps it.
    let higher = verify(
        &account,
        &signed(&account, 22, &listed(&[(1, k1), (5, x)])),
        Some(&reloaded),
    );
    assert!(!is_active(higher.devices().status(&x)));
    assert_eq!(higher.devices().active_key(id(3)), None);
    assert_eq!(higher.devices().active_key(id(5)), None);

    // Control: listed under the pinned id, X holds it, as the join without the
    // pin gives.
    let same = verify(
        &account,
        &signed(&account, 22, &listed(&[(1, k1), (3, x)])),
        Some(&reloaded),
    );
    assert_eq!(same.devices().status(&x), Some(DeviceStatus::Active(id(3))));
}

// K6: a pin survives every step that is not a join.

/// A newest list at version 21 with K1 under id 1 and S under id 2, reloaded
/// with S pinned and `fillers` stored revocations. Returns the reloaded list,
/// K1 and S.
fn pinned_s(
    account: &Account,
    fillers: usize,
) -> (VerifiedDeviceList, DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let (k1, s) = (device_auth_public_key(), device_auth_public_key());
    let newest = alone(account, 21, &listed(&[(1, k1), (2, s)]));
    let stored: Vec<Pair> = (0..fillers)
        .map(|_| (id(9), device_auth_public_key()))
        .collect();
    let reloaded = rebuild_restricted(&newest, &[(id(1), k1)], &[(id(2), s)], &stored).unwrap();
    assert_eq!(
        reloaded.devices().status(&s),
        Some(DeviceStatus::Standby(id(2)))
    );
    (reloaded, k1, s)
}

/// Asserts that S is still pinned in `list`, and that a newer list that lists
/// S under its id (and adds no key) lifts it.
fn assert_pinned_then_lifted(
    account: &Account,
    list: &VerifiedDeviceList,
    k1: DeviceAuthPublicKey,
    s: DeviceAuthPublicKey,
) {
    assert_eq!(
        list.devices().status(&s),
        Some(DeviceStatus::Standby(id(2)))
    );
    assert_eq!(list.devices().active_key(id(2)), None);
    let relisted = verify(
        account,
        &signed(account, list.version() + 1, &listed(&[(1, k1), (2, s)])),
        Some(list),
    );
    assert_eq!(
        relisted.devices().status(&s),
        Some(DeviceStatus::Active(id(2)))
    );
}

#[test]
fn a_pin_survives_the_cap_fallback() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, MAX_DEVICE_ENTRIES - 2);
    assert_eq!(reloaded.held_entry_count(), MAX_DEVICE_ENTRIES);

    // A newer list that lists S under its id and adds a key: over the cap, so
    // the fallback, which lifts no pin.
    let new_device = device_auth_public_key();
    let bytes = signed(&account, 22, &listed(&[(1, k1), (2, s), (3, new_device)]));
    let after = verify(&account, &bytes, Some(&reloaded));

    assert_eq!(after.devices().status(&new_device), None);
    assert_eq!(after.held_entry_count(), MAX_DEVICE_ENTRIES);
    assert_pinned_then_lifted(&account, &after, k1, s);
}

#[test]
fn a_pin_survives_learn_from_stale() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, 0);

    // An equal-version fork that lists S under its id and revokes a new key.
    let unknown = device_auth_public_key();
    let fork = revoking(listed(&[(1, k1), (2, s), (4, unknown)]), &unknown);
    let StaleListOutcome::Learned(learned) =
        learn(&account, &signed(&account, 21, &fork), &reloaded)
    else {
        panic!("the new tombstone is learned");
    };

    assert_eq!(learned.held_entry_count(), 3);
    assert_pinned_then_lifted(&account, &learned, k1, s);
}

#[test]
fn a_pin_survives_trusted_revocations() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, 0);

    let after = apply_trusted(&reloaded, &[(id(4), device_auth_public_key())]).unwrap();

    assert_eq!(after.held_entry_count(), 3);
    assert_pinned_then_lifted(&account, &after, k1, s);
}

#[test]
fn a_pinned_winner_holds_its_id_against_an_addition() {
    let account = alice();
    let (reloaded, _, _) = pinned_s(&account, 0);
    let mut devices = reloaded.devices().clone();

    // No key is active under id 2, but the pinned key is live there.
    assert_eq!(devices.active_key(id(2)), None);
    assert_eq!(
        devices.add(id(2), device_auth_public_key()),
        Err(RecordError::DeviceIdTaken(2))
    );
}

// K7: a revocation of a pinned key applies on every path.

#[test]
fn a_pinned_key_revoked_by_a_newer_list_is_revoked() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, 0);

    let bytes = signed(&account, 22, &revoking(listed(&[(1, k1), (2, s)]), &s));
    let after = verify(&account, &bytes, Some(&reloaded));

    assert_eq!(
        after.devices().status(&s),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_pinned_key_revoked_by_a_stale_list_is_revoked() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, 0);

    // The tombstone of S is the only new one.
    let fork = revoking(listed(&[(1, k1), (2, s)]), &s);
    let StaleListOutcome::Learned(learned) =
        learn(&account, &signed(&account, 21, &fork), &reloaded)
    else {
        panic!("the tombstone of the pinned key is new");
    };

    assert_eq!(
        learned.devices().status(&s),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_pinned_key_revoked_at_the_cap_fallback_is_revoked() {
    let account = alice();
    let (reloaded, k1, s) = pinned_s(&account, MAX_DEVICE_ENTRIES - 2);

    // Over the cap with the new key: the fallback, whose only new tombstone
    // is the one of S.
    let new_device = device_auth_public_key();
    let newer = revoking(listed(&[(1, k1), (2, s), (3, new_device)]), &s);
    let after = verify(&account, &signed(&account, 22, &newer), Some(&reloaded));

    assert_eq!(after.devices().status(&new_device), None);
    assert_eq!(
        after.devices().status(&s),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn a_stale_list_whose_only_new_tombstone_revokes_a_pinned_key_revokes_it() {
    let (k1, b, s) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let mut contact = Contact::first(21, &listed(&[(1, k1), (3, b), (2, s)]));
    // v22 omits S; after the restart S is pinned under id 2.
    contact.accept(22, &listed(&[(1, k1), (3, b)]));
    contact.restart();
    assert_eq!(contact.status(&s), Some(DeviceStatus::Standby(id(2))));

    // An equal-version fork revokes S: its only new tombstone.
    let fork = revoking(listed(&[(1, k1), (3, b), (2, s)]), &s);
    let outcome = learn(
        &contact.account,
        &signed(&contact.account, 22, &fork),
        &contact.joined,
    );
    let StaleListOutcome::Learned(learned) = outcome else {
        panic!("the tombstone of the pinned key is new: {outcome:?}");
    };
    contact.joined = learned;
    assert_eq!(contact.status(&s), Some(DeviceStatus::Revoked(id(2))));

    // v23 lists S under id 2 again: it stays revoked, on the accept and the
    // reread.
    contact.restart_and_accept(23, &listed(&[(1, k1), (3, b), (2, s)]));
    assert!(!is_active(contact.status(&s)));
    contact.restart();
    assert!(!is_active(contact.status(&s)));
    assert_eq!(contact.status(&s), Some(DeviceStatus::Revoked(id(2))));
}

// K8: no pin is signed.

#[test]
fn a_device_set_with_a_pin_is_never_signed() {
    let account = alice();
    let (reloaded, _, _) = pinned_s(&account, 0);

    assert_eq!(
        sign_result(&account, reloaded.devices()),
        Err(RecordError::Internal)
    );
    // Control: the same keys with nothing pinned are signed.
    let (k1, s) = (device_auth_public_key(), device_auth_public_key());
    assert!(sign_result(&account, &listed(&[(1, k1), (2, s)])).is_ok());
}

// K9: the reload pairs.

#[test]
fn the_reload_pairs_allow_only_active_pairs_the_newest_list_lists_under_that_id() {
    let (contact, k1, key_m, key_q) = r7_contact();
    let newest = verify(&contact.account, &contact.newest, None);

    let pairs = contact.joined.reload_pairs(&newest).unwrap();

    // M is active under id 5, but the newest list lists it under id 7.
    assert_eq!(pairs.allowed(), &[(id(1), k1)]);
    let mut pinned = vec![(id(5), key_m), (id(5), key_q)];
    pinned.sort_by_key(|(_, key)| key.serialize());
    assert_eq!(pairs.pinned(), pinned.as_slice());
}

#[test]
fn the_reload_pairs_pin_every_other_live_entry_under_its_joined_id() {
    // Under id 2: new standby < carried < holder.
    let keys = sorted_keys(3);
    let (new_standby, carried, holder) = (keys[0], keys[1], keys[2]);
    let (k1, omitted, moved) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    // v10: `carried` is standby under id 2.
    let mut contact = Contact::first(
        10,
        &merged(
            &[(1, k1), (2, holder), (3, omitted), (5, moved)],
            &[(2, carried)],
        ),
    );
    // v11 omits `omitted` and `carried` (pinned by the reload before it),
    // lists `moved` under id 6, and a new standby key.
    contact.restart_and_accept(
        11,
        &merged(&[(1, k1), (2, holder), (6, moved)], &[(2, new_standby)]),
    );
    let newest = verify(&contact.account, &contact.newest, None);

    let pairs = contact.joined.reload_pairs(&newest).unwrap();

    let mut allowed = vec![(id(1), k1), (id(2), holder)];
    allowed.sort_by_key(|(_, key)| key.serialize());
    assert_eq!(pairs.allowed(), allowed.as_slice());
    // Omitted, moved (under its joined id), a carried pin, a standby key.
    let mut pinned = vec![
        (id(3), omitted),
        (id(5), moved),
        (id(2), carried),
        (id(2), new_standby),
    ];
    pinned.sort_by_key(|(_, key)| key.serialize());
    assert_eq!(pairs.pinned(), pinned.as_slice());
}

#[test]
fn the_reload_pairs_refuse_another_version() {
    let (contact, ..) = r7_contact();
    let older = alone(
        &contact.account,
        20,
        &listed(&[(1, device_auth_public_key())]),
    );

    assert_eq!(
        contact.joined.reload_pairs(&older),
        Err(RecordError::InvalidJoinState)
    );
}

#[test]
fn the_reload_pairs_refuse_another_account() {
    let (contact, ..) = r7_contact();
    let other_account = alone(&bob(), 21, &listed(&[(1, device_auth_public_key())]));

    assert_eq!(
        contact.joined.reload_pairs(&other_account),
        Err(RecordError::WrongAccount)
    );
}

// K10: a rebuilt list admits no more than the joined list.

/// The keys of the admits cases.
struct AdmitsCase {
    newest: VerifiedDeviceList,
    joined: VerifiedDeviceList,
    k1: DeviceAuthPublicKey,
    /// Under id 2, both listed by the newest list: `low` listed in the joined
    /// list, `high` pinned there (the winner, so id 2 has no holder).
    low: DeviceAuthPublicKey,
    high: DeviceAuthPublicKey,
    /// Under id 3, both listed by the newest list: `large` active in the
    /// joined list, `small` pinned there.
    small: DeviceAuthPublicKey,
    large: DeviceAuthPublicKey,
    /// A pin under id 6 that the newest list lacks.
    pin: DeviceAuthPublicKey,
    /// A stored revocation under id 8.
    revoked: DeviceAuthPublicKey,
}

impl AdmitsCase {
    fn new() -> Self {
        let account = alice();
        let id_two = sorted_keys(2);
        let id_three = sorted_keys(2);
        let (low, high, small, large) = (id_two[0], id_two[1], id_three[0], id_three[1]);
        let (k1, pin, revoked) = (
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        );
        let newest = alone(
            &account,
            30,
            &merged(&[(1, k1), (2, high), (3, large)], &[(2, low), (3, small)]),
        );
        let joined = rebuild_restricted(
            &newest,
            &[(id(1), k1), (id(2), low), (id(3), large)],
            &[(id(2), high), (id(3), small), (id(6), pin)],
            &[(id(8), revoked)],
        )
        .unwrap();
        assert_eq!(joined.devices().active(), vec![(id(1), k1), (id(3), large)]);
        Self {
            newest,
            joined,
            k1,
            low,
            high,
            small,
            large,
            pin,
            revoked,
        }
    }

    /// The newest list rebuilt from the given sets.
    fn rebuilt(&self, allowed: &[Pair], pinned: &[Pair], revoked: &[Pair]) -> VerifiedDeviceList {
        rebuild_restricted(&self.newest, allowed, pinned, revoked).unwrap()
    }

    fn allowed(&self) -> Vec<Pair> {
        vec![(id(1), self.k1), (id(3), self.large)]
    }

    fn pins(&self) -> Vec<Pair> {
        vec![
            (id(2), self.low),
            (id(2), self.high),
            (id(3), self.small),
            (id(6), self.pin),
        ]
    }

    fn stored(&self) -> Vec<Pair> {
        vec![(id(8), self.revoked)]
    }
}

#[test]
fn the_reload_of_a_joined_list_admits_no_more_than_it() {
    let case = AdmitsCase::new();

    let reloaded = reload(&case.joined, &case.newest);

    assert!(reloaded.admits_no_more_than(&case.joined));
    // The same reload from the explicit sets, and never an equality: the
    // listed standby key `low` is pinned.
    assert_eq!(
        reloaded,
        case.rebuilt(&case.allowed(), &case.pins(), &case.stored())
    );
    assert_ne!(reloaded, case.joined);
}

#[test]
fn admits_refuses_a_reload_that_drops_a_key() {
    let case = AdmitsCase::new();
    let pins: Vec<Pair> = case
        .pins()
        .into_iter()
        .filter(|(_, key)| *key != case.pin)
        .collect();

    let reloaded = case.rebuilt(&case.allowed(), &pins, &case.stored());

    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_that_adds_an_active_pair() {
    let case = AdmitsCase::new();
    // `high` (pinned in the joined list) revoked, `low` listed: `low` holds
    // id 2, which no key holds in the joined list.
    let mut allowed = case.allowed();
    allowed.push((id(2), case.low));
    let pins = vec![(id(3), case.small), (id(6), case.pin)];
    let mut stored = case.stored();
    stored.push((id(2), case.high));

    let reloaded = case.rebuilt(&allowed, &pins, &stored);

    assert_eq!(reloaded.devices().active_key(id(2)), Some(case.low));
    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_that_loses_a_revocation() {
    let case = AdmitsCase::new();
    let mut pins = case.pins();
    pins.push((id(8), case.revoked));

    let reloaded = case.rebuilt(&case.allowed(), &pins, &[]);

    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_that_moves_a_key_to_another_id() {
    let case = AdmitsCase::new();
    let pins: Vec<Pair> = case
        .pins()
        .into_iter()
        .map(|(device_id, key)| {
            if key == case.pin {
                (id(7), key)
            } else {
                (device_id, key)
            }
        })
        .collect();

    let reloaded = case.rebuilt(&case.allowed(), &pins, &case.stored());

    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_that_holds_a_live_key_the_joined_list_lacks() {
    let case = AdmitsCase::new();
    let mut pins = case.pins();
    pins.push((id(9), device_auth_public_key()));

    let reloaded = case.rebuilt(&case.allowed(), &pins, &case.stored());

    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_that_lifts_a_pin() {
    let case = AdmitsCase::new();
    // `small` (pinned in the joined list) listed, `large` pinned: id 3 has no
    // holder, so no active pair is added; only the pin is lifted.
    let allowed = vec![(id(1), case.k1), (id(3), case.small)];
    let pins = vec![
        (id(2), case.low),
        (id(2), case.high),
        (id(3), case.large),
        (id(6), case.pin),
    ];

    let reloaded = case.rebuilt(&allowed, &pins, &case.stored());

    assert_eq!(reloaded.devices().active_key(id(3)), None);
    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_at_another_version() {
    let case = AdmitsCase::new();
    let account = alice();
    let later = alone(
        &account,
        31,
        &merged(
            &[(1, case.k1), (2, case.high), (3, case.large)],
            &[(2, case.low), (3, case.small)],
        ),
    );
    let pairs_allowed = [(id(1), case.k1), (id(2), case.low), (id(3), case.large)];
    let pinned = [(id(2), case.high), (id(3), case.small), (id(6), case.pin)];

    let reloaded = rebuild_restricted(&later, &pairs_allowed, &pinned, &case.stored()).unwrap();

    assert!(!reloaded.admits_no_more_than(&case.joined));
}

#[test]
fn admits_refuses_a_reload_of_another_account() {
    let case = AdmitsCase::new();
    // The same entries at the same version, signed by another account.
    let other_account = alone(
        &bob(),
        30,
        &merged(
            &[(1, case.k1), (2, case.high), (3, case.large)],
            &[(2, case.low), (3, case.small)],
        ),
    );
    let pairs_allowed = [(id(1), case.k1), (id(2), case.low), (id(3), case.large)];
    let pinned = [(id(2), case.high), (id(3), case.small), (id(6), case.pin)];

    let reloaded =
        rebuild_restricted(&other_account, &pairs_allowed, &pinned, &case.stored()).unwrap();

    assert_eq!(reloaded.devices(), case.joined.devices());
    assert!(!reloaded.admits_no_more_than(&case.joined));
}

mod checkpoint;
