// SPDX-License-Identifier: AGPL-3.0-only
//! What the store of a list that revokes the most keys costs beside the largest message requests
//! (ADR 0028 section 2.10, "Outside the measured figure"): the first store of an account, a whole
//! first message, and a newer list of an account the profile holds. Every list and message is
//! really signed or sealed before its time is taken, and every sample is checked to have stored
//! the revoked keys, so no figure is the time of a refusal. Printed, never asserted.

use std::{sync::Arc, time::UNIX_EPOCH};

use pigeon_core::{
    account::Account,
    outbound::{OutboundConversation, SendingDevice},
    outbox::MessageId,
    payload::{OutgoingPayload, SizeClass},
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    identity_records::device_list::{RemoteDevice, VerifiedDeviceList},
    session::record::SessionRecordKeyPrefix,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{directory::OneTimePrekey, identity_records::MAX_DEVICE_ID};

use super::*;
use crate::{
    profile::Received,
    test_support::signing::{self, live, tombstone},
};

/// The samples of a figure, which is their median.
const SAMPLES: usize = 5;

/// The unix seconds the first request of the fill is first seen at: before now, so that a request
/// that arrives now evicts one of the fill.
const FILLED_AT: u64 = 1_700_000_000;

/// The finished records a profile holds at most by default.
const FINISHED_RECORDS: usize = 4096;

/// The median time of `SAMPLES` runs of `timed`, each on what `prepare` made and followed by
/// `check`, both outside the time.
fn median_of<T, R>(
    mut prepare: impl FnMut(usize) -> T,
    mut timed: impl FnMut(&T) -> R,
    mut check: impl FnMut(&T, R),
) -> Duration {
    let clock = SuspendCountingClock::process();
    let mut taken = [Duration::ZERO; SAMPLES];
    for (sample, time) in taken.iter_mut().enumerate() {
        let prepared = prepare(sample);
        let started = clock.now();
        let result = timed(&prepared);
        *time = clock.now().saturating_sub(started);
        check(&prepared, result);
    }
    taken.sort();
    taken[SAMPLES / 2]
}

/// The account number `number` of those that are no request of the fill.
fn new_account(number: usize) -> Peer {
    let mut seed = [b'n'; 64];
    seed[0] = b'a' + u8::try_from(number).unwrap();
    Peer::new(&seed)
}

/// Asserts that `profile` stored a contact of `account` that revokes `keys` keys.
fn assert_revokes(profile: &Profile, account: &pigeon_crypto::account::AccountId, keys: usize) {
    let contact = profile.contact_crypto(account).unwrap().unwrap();
    let devices = contact.device_list_crypto().devices();
    assert_eq!(devices.revoked().len(), keys);
}

/// The median time in which `profile` stores a new account whose list revokes the most keys. The
/// account is deleted after each sample, so every sample sees the same number of requests.
fn first_store(profile: &Profile, shared: &Shared) -> Duration {
    median_of(
        |sample| {
            let peer = new_account(sample);
            let list = peer.device_list(1, &longest_list(&peer, &shared.revoked));
            (peer.account_id(), longest_doc(&peer), list)
        },
        |(account, doc, list)| profile.accept_contact_crypto(account, doc, list).map(drop),
        |(account, ..), stored| {
            stored.unwrap();
            assert_revokes(profile, account, shared.revoked.len());
            profile
                .write_request_head_for_a_test(account, FILLED_AT)
                .unwrap();
            profile.delete_message_request(account).unwrap();
        },
    )
}

/// The device of `peer` as a contact verifies it.
fn device_of(peer: &Peer) -> RemoteDevice {
    let list = peer.device_list(1, &peer.first_devices());
    VerifiedDeviceList::verify(&list, &peer.keys(), None)
        .unwrap()
        .active_device(peer.account.device_id())
        .unwrap()
}

#[test]
#[ignore = "measurement of the first store of a list, run by hand in the release profile"]
fn measure_the_first_store_of_a_list_that_revokes_the_most_keys() {
    let home = Home::new();
    let profile = home.opener()().unwrap();
    let shared = Shared::new();
    let mut held = 0;
    for requests in [0, 16, 56] {
        keep_the_largest(&profile, &shared, held..requests, FILLED_AT);
        held = requests;
        let time = first_store(&profile, &shared);
        println!("first store: {requests} requests held {time:?}");
    }
    profile.finish_copies_for_a_test(&device_of(&peer_number(0)), FINISHED_RECORDS);
    let time = first_store(&profile, &shared);
    println!("first store: {held} requests held, {FINISHED_RECORDS} finished records {time:?}");
}

/// The published prekeys of the profile, as a sender verified them.
struct Prekeys {
    device: RemoteDevice,
    bundle: VerifiedDeviceBundle,
    one_time: Vec<OneTimePrekey>,
}

impl Prekeys {
    /// Publishes `count` one-time prekeys of `profile`, whose account is `own`.
    fn publish(profile: &Profile, own: &Account, count: usize) -> Self {
        let key = profile.device_key_for_test();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        let mut records = signing::first_records(own, key, networks, &SystemClock).unwrap();
        let batch = first_batch(
            &own.batch_signer(key).unwrap(),
            &mut records.private_prekeys,
            b"a node peer id",
            FIRST_VERSION,
            PublicationRoom::check(0, count).unwrap(),
        )
        .unwrap();
        profile
            .keep_private_prekeys(&records.private_prekeys)
            .unwrap();
        let keys = own.keys().unwrap();
        let device = VerifiedDeviceList::verify(&records.device_list, keys, None)
            .unwrap()
            .active_device(own.device_id())
            .unwrap();
        let bundle = VerifiedDeviceBundle::verify(&records.device_bundle, keys, &device).unwrap();
        Self {
            device,
            bundle,
            one_time: batch.one_time_prekeys,
        }
    }

    /// The first message of `peer` with the longest text, its largest document and a list that
    /// revokes the most keys, sealed for the one-time prekey at `index`.
    fn first_message(&self, peer: &Peer, shared: &Shared, index: usize) -> Vec<u8> {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut devices = DeviceSet::new();
        let id = peer.account.device_id();
        devices.add(id, key.public_key().unwrap()).unwrap();
        for revoked in &shared.revoked {
            devices.add(DeviceId::new(2).unwrap(), *revoked).unwrap();
            devices.revoke(revoked).unwrap();
        }
        let (doc, list) = (longest_doc(peer), peer.device_list(1, &devices));
        let own_list = VerifiedDeviceList::verify(&list, &peer.keys(), None).unwrap();
        let sent_at = SystemClock.now().duration_since(UNIX_EPOCH).unwrap();
        OutboundConversation::start_to_device(
            &peer.account,
            &self.device,
            &self.bundle,
            self.one_time.get(index),
            Arc::new(SystemClock),
        )
        .unwrap()
        .seal_from_device(
            &OutgoingPayload::text(
                &shared.longest,
                &MessageId::fresh(),
                u64::try_from(sent_at.as_millis()).unwrap(),
            ),
            SizeClass::MailboxPut,
            &SendingDevice::new(&key, &own_list, &doc, &list).unwrap(),
        )
        .unwrap()
    }
}

/// The median time of a whole first message of a new account to a profile full of requests, each
/// of which evicts one request of the fill. One message before the samples sweeps the contacts, as
/// the first receive of an open does.
fn first_message(profile: &Profile, own: &Account, shared: &Shared) -> Duration {
    let prekeys = Prekeys::publish(profile, own, SAMPLES + 1);
    let mut inbox = profile.inbox(Arc::new(SystemClock));
    let arrival = |number: usize| {
        let peer = new_account(number);
        let blob = prekeys.first_message(&peer, shared, number);
        (peer.account_id(), blob, peer_number(number).account_id())
    };
    let (_, first, _) = arrival(0);
    inbox.open(own, &first).unwrap();
    median_of(
        |sample| arrival(sample + 1),
        |(_, blob, _)| inbox.open(own, blob),
        |(account, _, evicted), received| {
            assert!(matches!(received, Ok(Received::Request(_))));
            assert_revokes(profile, account, shared.revoked.len());
            assert!(profile.contact_crypto(evicted).unwrap().is_none());
        },
    )
}

/// The lists of an account of the fill that each drop the tombstones of the one before by their
/// floor and revoke as many other keys.
struct Turnover {
    peer: Peer,
    doc: Vec<u8>,
    version: u64,
}

impl Turnover {
    /// The next list, and the keys it revokes.
    fn next(&mut self) -> (Vec<u8>, Vec<DeviceAuthPublicKey>) {
        self.version += 1;
        let keys = revoked_keys();
        let (_, own) = self.peer.first_devices().active()[0];
        let entries: Vec<_> = std::iter::once(live(1, own, 1))
            .chain(keys.iter().map(|key| tombstone(2, *key, self.version)))
            .collect();
        let dropped = (self.version - 2) * u64::try_from(keys.len()).unwrap();
        let list = signing::checkpoint_list(
            &self.peer.account.identity().unwrap(),
            &self.peer.account.identity_pq().unwrap(),
            self.version,
            self.version,
            u32::try_from(dropped).unwrap(),
            &entries,
        );
        (list, keys)
    }

    /// The median time in which `profile` stores the next list, after `plant` saw its keys.
    fn store(&mut self, profile: &Profile, plant: impl Fn(&[DeviceAuthPublicKey])) -> Duration {
        let account = self.peer.account_id();
        let doc = self.doc.clone();
        median_of(
            |_| {
                let (list, keys) = self.next();
                plant(&keys);
                (list, keys)
            },
            |(list, _)| {
                profile
                    .accept_contact_crypto(&account, &doc, list)
                    .map(drop)
            },
            |(_, keys), stored| {
                stored.unwrap();
                assert_revokes(profile, &account, keys.len());
                let first = SessionRecordKeyPrefix::of(&account, &keys[0]);
                let rows = profile.row_names_holding_for_a_test(first.as_str());
                assert_eq!(rows, Vec::<String>::new());
            },
        )
    }
}

#[test]
#[ignore = "measurement of a first message and a newer list, run by hand in the release profile"]
fn measure_a_first_message_and_a_newer_list_that_revoke_the_most_keys_at_the_cap_of_requests() {
    let home = Home::new();
    let profile = home.opener()().unwrap();
    let own = profile.account(mothers::provisioning_a()).unwrap();
    let shared = Shared::new();
    let mut requests = keep_the_largest(&profile, &shared, 0..REQUESTS, FILLED_AT);

    let message = first_message(&profile, &own, &shared);
    println!("first message: {REQUESTS} requests held, one evicted {message:?}");

    let (peer, doc) = requests.pop().unwrap();
    let mut turnover = Turnover {
        peer,
        doc,
        version: 2,
    };
    let account = turnover.peer.account_id();
    let other_keys = turnover.store(&profile, |_| {});
    println!("newer list: every tombstone replaced {other_keys:?}");
    let with_sessions = turnover.store(&profile, |keys| {
        profile.plant_sessions_at_their_bound_for_a_test(&account, |id| keys[usize::from(id) - 1]);
    });
    println!("newer list: the same, {MAX_DEVICE_ID} of its keys with a session {with_sessions:?}");
}
