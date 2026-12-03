// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts of the linking fixtures: the existing device with the records
//! it signed, the new device with its temporary identity, and the grants and
//! the clocks both play with. Part of the one `test_support` source that the
//! unit tests of the library and the integration tests `tests/it` both compile;
//! the host names what differs between them in `super::seam` and `super::sdk`.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

use pigeon_core::{
    account::Account,
    envelope::Envelope,
    frame::{self, FrameLayout},
    registration::network_ids,
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{
            target::VerifiedLinkingTarget,
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::VerifiedLinkingBundle,
        },
    },
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    registration_id::RegistrationId,
    session::{
        linking::responder::{BoundProvisioning, UnboundProvisioning},
        peer::SessionPeer,
    },
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::{
    sdk::{
        DeviceAccount, RegistrationId as SdkRegistrationId,
        linking::{CarriedGrant, GrantSender, OwnDevice},
        profile::Profile,
    },
    seam,
};

/// The seed of the existing device's account.
pub(crate) const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// A clock the tests move by hand, starting at the real time (the records and
/// bundles are signed with the time of the clock they are made with).
pub(crate) fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at(SystemTime::now()))
}

/// The existing device: account (which holds the seed), a real profile whose
/// device key signed the records, and the records it signed. The profile holds
/// the key, so a provisioning sealed through it binds with that key and no
/// other (ADR 0028 section 2.5).
pub(crate) struct Existing {
    /// The profile and its folder, until [`Existing::take_profile`] hands them
    /// to a scene that keeps them.
    custody: Option<(tempfile::TempDir, Profile)>,
    /// The public half of the key that signed the records.
    device_public_key: DeviceAuthPublicKey,
    pub(crate) account: Account,
    /// The same account as the handle that the SDK operations take.
    pub(crate) handle: DeviceAccount,
    pub(crate) identity_doc: Vec<u8>,
    pub(crate) device_list: Vec<u8>,
    pub(crate) verified_list: VerifiedDeviceList,
    pub(crate) doc: VerifiedIdentityDoc,
}

impl Existing {
    pub(crate) fn new(clock: &dyn Clock) -> Self {
        Self::with_seed(SEED, clock)
    }

    /// An existing device of the account of `seed_bytes`, whose `IdentityDoc`
    /// lists the one network `public`.
    pub(crate) fn with_seed(seed_bytes: &[u8; 64], clock: &dyn Clock) -> Self {
        Self::listing_networks(seed_bytes, &[b"public".to_vec()], clock)
    }

    /// An existing device of the account of `seed_bytes`, whose `IdentityDoc`
    /// lists exactly `listed` (at most 64 networks).
    pub(crate) fn listing_networks(
        seed_bytes: &[u8; 64],
        listed: &[Vec<u8>],
        clock: &dyn Clock,
    ) -> Self {
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed_bytes, registration_id).expect("account");
        let handle = DeviceAccount::from_seed_bytes(
            seed_bytes,
            SdkRegistrationId::new(registration_id.get()).expect("a registration id"),
        )
        .expect("handle");
        let (folder, profile) = seam::open_profile(seed_bytes);
        let device_public_key = profile
            .device_key_for_test()
            .public_key()
            .expect("public key");
        let networks = network_ids(listed).expect("networks");
        let records = seam::first_records(&account, profile.device_key_for_test(), networks, clock);
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().expect("account id"),
            None,
            None,
        )
        .expect("identity doc");
        let verified_list =
            VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).expect("list");
        Self {
            custody: Some((folder, profile)),
            device_public_key,
            account,
            handle,
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            verified_list,
            doc,
        }
    }

    /// The first list of the account as the form step four holds it: the
    /// verified list with the bytes it verified from.
    pub(crate) fn held_list(&self) -> pigeon_core::own_list::VerifiedOwnList {
        pigeon_core::own_list::VerifiedOwnList::verify(self.device_list.clone(), self.doc.keys())
            .expect("the first list verifies")
    }

    /// The profile of this device (the account's device id 1), made through the
    /// host's `seam::open_profile`: the profile `send` runs its removed-state
    /// refusal on (ADR 0027 section 2.4), and the one whose key signed the
    /// records.
    pub(crate) fn profile(&self) -> &Profile {
        &self.custody.as_ref().expect("the profile was taken").1
    }

    /// The device key that signed the records, from the profile.
    pub(crate) fn device_key(&self) -> &DeviceAuthKey {
        self.profile().device_key_for_test()
    }

    /// The public half of the device key.
    pub(crate) const fn device_public_key(&self) -> DeviceAuthPublicKey {
        self.device_public_key
    }

    /// Hands the profile and its folder to a scene that keeps them, as that
    /// scene's own profile. After this call [`Existing::profile`] and
    /// [`Existing::device_key`] panic; the public key and the records stay.
    pub(crate) fn take_profile(&mut self) -> (tempfile::TempDir, Profile) {
        self.custody.take().expect("the profile was taken")
    }

    /// A `DeviceList` of this account, signed by its keys, that lists
    /// `listed` under the id of this device (and so not this device's key), at
    /// `version`.
    pub(crate) fn device_list_listing(&self, listed: &DeviceAuthKey, version: u64) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                listed.public_key().expect("public key"),
            )
            .expect("added");
        self.signed_list(version, &devices)
    }

    /// A `DeviceList` of this account that lists this device's key and then
    /// revokes it, at `version`.
    pub(crate) fn device_list_revoking_this_device(&self, version: u64) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        let key = self.device_public_key;
        devices.add(self.account.device_id(), key).expect("added");
        devices.revoke(&key).expect("revoked");
        self.signed_list(version, &devices)
    }

    /// A `DeviceList` of this account, signed by its keys, in which this
    /// device's key and a fresh one both claim this device's id: the larger
    /// key holds the id and the smaller is on standby. Returns the list and
    /// the key on standby.
    pub(crate) fn device_list_with_a_standby_key(
        &self,
        version: u64,
    ) -> (Vec<u8>, DeviceAuthPublicKey) {
        let own = self.device_public_key;
        let other = pigeon_crypto::mothers::device_auth_public_key();
        let mut first = DeviceSet::new();
        first.add(self.account.device_id(), own).expect("added");
        let mut second = DeviceSet::new();
        second.add(self.account.device_id(), other).expect("added");
        let merged = first.merge(&second).expect("merged");
        let standby = if own.serialize() < other.serialize() {
            own
        } else {
            other
        };
        (self.signed_list(version, &merged), standby)
    }

    /// A `DeviceList` of this account, signed by its keys, at `version`.
    pub(crate) fn signed_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        seam::signed_device_list(&self.account, version, devices)
    }

    pub(crate) fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.handle,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }
}

/// The new device: its temporary identity and the bundle signed at a chosen
/// time.
pub(crate) struct NewDevice {
    pub(crate) identity: TemporaryIdentity,
    pub(crate) bundle: VerifiedLinkingBundle,
}

impl NewDevice {
    pub(crate) fn new(clock: &dyn Clock, created_at_ms: u64) -> Self {
        let identity = TemporaryIdentity::generate(clock).expect("temporary identity");
        let bundle = sign_linking_bundle(&identity, created_at_ms).expect("bundle");
        Self { identity, bundle }
    }

    pub(crate) fn target(&self) -> VerifiedLinkingTarget {
        VerifiedLinkingTarget::from_verified_bundle(&self.bundle).expect("target")
    }

    /// N1 and N2 for a blob the existing device put: decrypts, binds and
    /// returns the bound provisioning, whose frame holds the records and the
    /// payload.
    pub(crate) fn receive(
        &self,
        existing: &Existing,
        blob: &[u8],
        clock: Arc<dyn Clock>,
    ) -> BoundProvisioning {
        let envelope = Envelope::decode(blob).expect("envelope");
        let unbound = UnboundProvisioning::open(
            &self.identity,
            &envelope.sender_identity,
            &envelope.sender_claim,
            existing.account.device_id(),
            &envelope.ciphertext,
            clock,
        )
        .expect("opens");
        let binding = frame::binding(unbound.untrusted_frame()).expect("binding field");
        let initiator = existing
            .verified_list
            .active_device(existing.account.device_id())
            .expect("active");
        let peer = SessionPeer::new(existing.doc.keys(), &initiator).expect("peer");
        unbound.bind(&peer, &binding).expect("binds")
    }
}

/// The payload of a received frame.
pub(crate) fn payload_of(frame_bytes: &[u8]) -> &[u8] {
    FrameLayout::locate(frame_bytes)
        .expect("frame")
        .payload(frame_bytes)
}

/// A fresh test scalar. Any 32 bytes are a key of a grant record (libsignal
/// clamps them when it reads them), and a received key has no constructor from
/// bytes, so a test holds one the way the product does: by reading a record.
///
/// Deterministic and distinct per call: a fixed pattern with a process-wide
/// counter in bytes 8 to 15, which the clamping (bytes 0 and 31) leaves alone.
/// A test key needs no randomness, and a draw from the system generator in test
/// code would look like a key made outside `pigeon-crypto`.
pub(crate) fn fresh_scalar() -> [u8; 32] {
    static DRAWN: AtomicU64 = AtomicU64::new(1);
    let count = DRAWN.fetch_add(1, Ordering::Relaxed);
    let mut scalar = [0u8; 32];
    for (index, byte) in (0u8..).zip(scalar.iter_mut()) {
        *byte = 0xA5 ^ index;
    }
    scalar[8..16].copy_from_slice(&count.to_le_bytes());
    scalar
}

/// The grant record of ADR 0021 section 2.5, composed by hand.
pub(crate) fn grant_record(
    network: &[u8],
    mailbox: &MailboxId,
    scalar: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut record = vec![1, u8::try_from(network.len()).expect("network length")];
    record.extend_from_slice(network);
    record.extend_from_slice(mailbox.as_bytes());
    record.extend_from_slice(scalar);
    record.extend_from_slice(&version.to_be_bytes());
    record
}

/// A write grant as this account holds one: read from its record.
pub(crate) fn received_write_grant_of(
    network: &[u8],
    mailbox: &MailboxId,
    scalar: &[u8; 32],
    version: u64,
) -> ReceivedWriteGrant {
    WriteGrant::parse(&grant_record(network, mailbox, scalar, version)).expect("a good record")
}

/// A grant this account received for `network`, with a fresh write key.
pub(crate) fn received_write_grant(network: &[u8]) -> ReceivedWriteGrant {
    received_write_grant_of(
        network,
        &MailboxId::new([network[0]; 32]),
        &fresh_scalar(),
        1,
    )
}

/// The public half of `scalar`, as the registration of its mailbox lists it.
pub(crate) fn public_half_of(scalar: &[u8; 32]) -> MailboxWritePublicKey {
    received_write_grant_of(b"any", &MailboxId::new([0; 32]), scalar, 1)
        .write_key()
        .public_key()
        .expect("public half")
}

/// A grant from `sender_byte`'s device for `network`, with a fresh write key:
/// what the store of the existing device lists.
pub(crate) fn grant(sender_byte: u8, network: &[u8]) -> CarriedGrant {
    CarriedGrant::received(
        GrantSender::from_parts([sender_byte; 32], [sender_byte ^ 0xFF; 32]),
        received_write_grant_of(
            network,
            &MailboxId::new([sender_byte; 32]),
            &fresh_scalar(),
            1,
        ),
    )
}

/// Milliseconds since the epoch on `clock`.
pub(crate) fn millis_now(clock: &dyn Clock) -> u64 {
    u64::try_from(
        clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after the epoch")
            .as_millis(),
    )
    .expect("fits")
}

/// them distinct.
pub(crate) fn long_network(index: u32) -> Vec<u8> {
    let mut network = vec![b'n'; 255];
    network[..4].copy_from_slice(&index.to_be_bytes());
    network
}

/// The 64 networks of a full account (the most an `IdentityDoc` lists), each
/// with the longest id so that a grant takes the longest entry.
pub(crate) fn full_account_networks() -> Vec<Vec<u8>> {
    (0..64_u32).map(long_network).collect()
}

/// `count` grants of other devices of the account spread over `listed`, in
/// the order of the payload before any own grant: the account part of their
/// sender is all zeros, which sorts before any real account.
pub(crate) fn early_grants(count: usize, listed: &[Vec<u8>]) -> Vec<CarriedGrant> {
    (0..count)
        .map(|index| {
            let device = u8::try_from(index / listed.len()).expect("at most 256 devices");
            CarriedGrant::received(
                GrantSender::from_parts([0; 32], [device; 32]),
                received_write_grant_of(
                    &listed[index % listed.len()],
                    &MailboxId::new([device; 32]),
                    &fresh_scalar(),
                    1,
                ),
            )
        })
        .collect()
}

/// The monotonic clock the tests move by hand: the platform double, which never
/// moves on its own and is independent of the wall clock, as the real one is. A
/// test keeps an `Arc` of it and hands a clone of the `Arc` to the code under
/// test as an `Arc<dyn MonotonicClock>` (no clock is written in this crate: the
/// trait is sealed).
pub(crate) use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;

/// A write grant for `network` with a fresh write key.
pub(crate) fn write_grant(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().expect("write key");
    WriteGrant::new(
        NetworkId::new(network.to_vec()).expect("network id"),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
    )
}
