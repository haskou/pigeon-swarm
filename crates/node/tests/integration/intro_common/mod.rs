// SPDX-License-Identifier: AGPL-3.0-only
//! The harness of the intro tests: a service over real stores, a custodian
//! directory that tests edit, and real device authentication keys.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use libp2p::PeerId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::{SourceKeys, SourcePrefix},
    intro::{
        ConfirmOutcome, IntroLimits, IntroPorts, IntroService, IntroSettings, IntroStore,
        PutOutcome, ReadOutcome, Requester, ReserveOutcome,
        adapters::{CryptoIntroConfirmVerifier, CryptoLinkingConfirmVerifier},
        ports::{IntroDevices, IntroPortError, IntroQueueKeys, IntroReadVerifier},
    },
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, ConfirmIntro, INTRO_CONFIRM_DOMAIN, IntroBlobName, IntroBlobNames,
        IntroQueueKey, IntroTicket, PutIntro, ReadIntro, ReserveIntro,
        limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
        node_bound_confirm_fields,
    },
};

pub const KIB: usize = 1024;
pub const MIB: usize = 1024 * KIB;
/// A blob of the smallest bucket an intro accepts today and of the 16 KiB bucket.
pub const BUCKET: usize = 16 * KIB;

/// The devices this node is the custodian of, edited by the tests.
#[derive(Default)]
pub struct Directory {
    keys: Mutex<HashMap<([u8; ACCOUNT_ID_BYTES], u8), DeviceAuthPublicKey>>,
}

impl Directory {
    pub fn set(&self, account: u8, device: u8, key: DeviceAuthPublicKey) {
        self.keys
            .lock()
            .unwrap()
            .insert(([account; ACCOUNT_ID_BYTES], device), key);
    }

    pub fn remove(&self, account: u8, device: u8) {
        self.keys
            .lock()
            .unwrap()
            .remove(&([account; ACCOUNT_ID_BYTES], device));
    }
}

impl IntroDevices for Directory {
    fn custodian_key(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .get(&(*account_id, device_id))
            .copied())
    }
}

/// The marker proof the double accepts.
pub const GOOD_PROOF: [u8; SIGNATURE_BYTES] = [0x01; SIGNATURE_BYTES];

/// A double of the `ReadIntro` authorization port. It accepts a proof iff it
/// is [`GOOD_PROOF`] and the key asked is the key the test declared as a
/// signer. It makes no cryptographic claim: it lets the tests check which key
/// the node asks and what the node answers.
#[derive(Default)]
pub struct VerifierDouble {
    signers: Mutex<Vec<DeviceAuthPublicKey>>,
    asked: Mutex<Vec<DeviceAuthPublicKey>>,
}

impl VerifierDouble {
    pub fn set_signer(&self, key: DeviceAuthPublicKey) {
        self.signers.lock().unwrap().push(key);
    }

    /// The keys the node asked the port to check, in order.
    pub fn asked(&self) -> Vec<DeviceAuthPublicKey> {
        self.asked.lock().unwrap().clone()
    }
}

impl IntroReadVerifier for VerifierDouble {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
        _nonce: &ChallengeNonce,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        self.asked.lock().unwrap().push(*key);
        *proof == GOOD_PROOF && self.signers.lock().unwrap().contains(key)
    }
}

/// Names a queue from the account and device bytes. It is a naming function for
/// the tests, not the `SHA-256` of ADR 0021 section 2.7 (that hash lives in
/// `pigeon-crypto`); no test asserts a property of the real derivation.
pub struct NamedQueueKeys;

impl IntroQueueKeys for NamedQueueKeys {
    fn queue_key(&self, account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) -> IntroQueueKey {
        let mut bytes = *account_id;
        bytes[ACCOUNT_ID_BYTES - 1] = device_id;
        IntroQueueKey::new(bytes)
    }
}

pub fn queue_key(account: u8, device: u8) -> IntroQueueKey {
    NamedQueueKeys.queue_key(&[account; ACCOUNT_ID_BYTES], device)
}

pub fn settings(budget: usize, reserve: usize) -> IntroSettings {
    IntroSettings {
        budget_bytes: budget as u64,
        linking_reserve_bytes: reserve as u64,
        max_blobs_per_queue: 10_000,
        prefix_queue_divisor: 4,
        expiry_days: 30,
        // Wide rates so that storage tests are not slowed by the limiter.
        requester_per_hour: 60,
        requester_burst: 20,
        target_per_hour: 1_000,
        prefix_per_hour: 1_000,
        prefix_burst: 100,
    }
}

/// The default rates of the intro limiter.
pub fn default_rates(mut base: IntroSettings) -> IntroSettings {
    base.requester_per_hour = 10;
    base.requester_burst = 5;
    base.target_per_hour = 200;
    base.prefix_per_hour = 100;
    base.prefix_burst = 20;
    base
}

pub struct Harness {
    pub clock: Arc<ManualClock>,
    pub book: Arc<ChallengeBook>,
    pub directory: Arc<Directory>,
    pub service: IntroService,
    pub verifier: Arc<VerifierDouble>,
    /// The node's peer id, which an intro confirm is bound to.
    pub node_peer: PeerId,
    /// The device keys of the custodian queues, which sign their confirms.
    signing_keys: Mutex<HashMap<(u8, u8), DeviceAuthKey>>,
}

impl Harness {
    /// A service over an in-memory store, under `settings`.
    pub fn new(settings: IntroSettings) -> Self {
        Self::with_store(settings, IntroStore::open_in_memory().unwrap())
    }

    pub fn with_store(settings: IntroSettings, store: IntroStore) -> Self {
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let book = Arc::new(
            ChallengeBook::new(
                ChallengeLimits {
                    ttl: Duration::from_secs(30),
                    max_outstanding: 100_000,
                    max_per_peer: 100_000,
                    max_per_prefix: 100_000,
                    prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
                },
                clock.clone(),
                crate::common::test_nonce_source(),
            )
            .unwrap(),
        );
        let directory = Arc::new(Directory::default());
        let verifier = Arc::new(VerifierDouble::default());
        let node_peer = PeerId::random();
        let service = IntroService::new(
            IntroLimits::new(settings).unwrap(),
            store,
            IntroPorts {
                challenges: book.clone(),
                devices: directory.clone(),
                queue_keys: Arc::new(NamedQueueKeys),
                verifier: verifier.clone(),
                confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(&PeerId::random())),
                intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(&node_peer)),
                clock: clock.clone(),
            },
        )
        .unwrap();
        Self {
            clock,
            book,
            directory,
            service,
            verifier,
            node_peer,
            signing_keys: Mutex::new(HashMap::new()),
        }
    }

    /// Makes the node the custodian of device `device` of account `account`;
    /// the double accepts the marker proof for the key returned, and the
    /// harness keeps the private half to sign the queue's confirms.
    pub fn custodian(&self, account: u8, device: u8) -> DeviceAuthPublicKey {
        let signing = DeviceAuthKey::generate_for_tests().unwrap();
        let key = signing.public_key().unwrap();
        self.directory.set(account, device, key);
        self.verifier.set_signer(key);
        self.signing_keys
            .lock()
            .unwrap()
            .insert((account, device), signing);
        key
    }

    /// A `ConfirmIntro` of `names` in the queue of (`account`, `device`) on a
    /// fresh intro read challenge issued to `reader`, signed by `key` with the
    /// real `XEdDSA` signature over the bytes of `pigeon-proto` for this node.
    pub fn confirm_signed_by(
        &self,
        reader: &PeerId,
        account: u8,
        device: u8,
        key: &DeviceAuthKey,
        names: &IntroBlobNames,
    ) -> ConfirmIntro {
        let nonce = self.read_challenge(reader, account, device);
        let signed = node_bound_confirm_fields(
            &self.node_peer.to_bytes(),
            &queue_key(account, device),
            &nonce,
            names,
        )
        .unwrap();
        ConfirmIntro {
            account_id: [account; ACCOUNT_ID_BYTES],
            device_id: device,
            names: names.clone(),
            auth_proof: *key
                .sign_for_tests(INTRO_CONFIRM_DOMAIN, &signed)
                .unwrap()
                .as_bytes(),
            challenge_nonce: nonce,
        }
    }

    /// The confirm of `names` by the custodian queue's own device key.
    pub fn confirm_request(
        &self,
        reader: &PeerId,
        account: u8,
        device: u8,
        names: &IntroBlobNames,
    ) -> ConfirmIntro {
        let keys = self.signing_keys.lock().unwrap();
        let key = keys.get(&(account, device)).expect("not a custodian queue");
        self.confirm_signed_by(reader, account, device, key, names)
    }

    /// Confirms `names` in the custodian queue of (`account`, `device`).
    pub fn confirm(&self, account: u8, device: u8, names: &IntroBlobNames) -> ConfirmOutcome {
        let reader = PeerId::random();
        let request = self.confirm_request(&reader, account, device, names);
        self.service.confirm_intro(&request, &reader).unwrap()
    }

    /// The names of the blobs a read of (`account`, `device`) returns, oldest
    /// first.
    pub fn read_names(&self, account: u8, device: u8) -> Vec<IntroBlobName> {
        let reader = PeerId::random();
        let request = self.read_request(&reader, account, device, GOOD_PROOF);
        let ReadOutcome::Blobs(blobs) = self.service.read(&request, &reader).unwrap() else {
            panic!("read denied");
        };
        blobs.iter().map(|blob| blob.name).collect()
    }

    pub fn reserve(&self, who: &Requester, account: u8, device: u8) -> ReserveOutcome {
        self.service.reserve(
            &ReserveIntro {
                account_id: [account; ACCOUNT_ID_BYTES],
                device_id: device,
            },
            who,
        )
    }

    /// A ticket, or a panic: for tests whose limiter has room.
    pub fn ticket(&self, who: &Requester, account: u8, device: u8) -> IntroTicket {
        match self.reserve(who, account, device) {
            ReserveOutcome::Ticket(ticket) => ticket,
            ReserveOutcome::Denied => panic!("ReserveIntro was denied"),
        }
    }

    pub fn put_with(
        &self,
        who: &Requester,
        account: u8,
        device: u8,
        ticket: IntroTicket,
        size: usize,
    ) -> PutOutcome {
        self.service
            .put(
                &PutIntro {
                    account_id: [account; ACCOUNT_ID_BYTES],
                    device_id: device,
                    ticket,
                    blob: distinct_blob(size),
                },
                who,
            )
            .unwrap()
    }

    /// Reserve and put in one step.
    pub fn write(&self, who: &Requester, account: u8, device: u8, size: usize) -> PutOutcome {
        let ticket = self.ticket(who, account, device);
        self.put_with(who, account, device, ticket, size)
    }

    /// A `ReadIntro` request on a fresh intro read challenge, with `proof`.
    pub fn read_request(
        &self,
        reader: &PeerId,
        account: u8,
        device: u8,
        proof: [u8; SIGNATURE_BYTES],
    ) -> ReadIntro {
        ReadIntro {
            account_id: [account; ACCOUNT_ID_BYTES],
            device_id: device,
            auth_proof: proof,
            challenge_nonce: self.read_challenge(reader, account, device),
        }
    }

    pub fn read_challenge(&self, reader: &PeerId, account: u8, device: u8) -> ChallengeNonce {
        self.book
            .issue(
                ChallengePurpose::IntroRead,
                queue_key(account, device).as_bytes(),
                &crate::common::asker(reader),
            )
            .unwrap()
    }
}

pub fn requester(prefix: u32) -> Requester {
    Requester {
        source: SourceKeys::single_level(SourcePrefix::V4(prefix)),
        peer: PeerId::random(),
    }
}

pub fn same_peer(prefix: u32, peer: PeerId) -> Requester {
    Requester {
        source: SourceKeys::single_level(SourcePrefix::V4(prefix)),
        peer,
    }
}

/// The canonical list of `names`: sorted, as the type demands.
pub fn names_of(mut names: Vec<IntroBlobName>) -> IntroBlobNames {
    names.sort_unstable_by_key(|name| *name.as_bytes());
    IntroBlobNames::new(names).unwrap()
}

/// A blob of `size` bytes that no other blob of the process has, so every
/// stored blob has a name of its own and a confirm can name each one apart.
pub fn distinct_blob(size: usize) -> Vec<u8> {
    static WRITTEN: AtomicU64 = AtomicU64::new(0);
    let mut blob = vec![0xA5; size];
    let stamp = WRITTEN.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let stamped = size.min(stamp.len());
    blob[..stamped].copy_from_slice(&stamp[..stamped]);
    blob
}
