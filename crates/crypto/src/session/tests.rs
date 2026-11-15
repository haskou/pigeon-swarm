// SPDX-License-Identifier: AGPL-3.0-only
//! Decision S2 (ADR 0011 section 2.6): a session opened with the revoked holder
//! of a device id is never used for the new holder of that id. Since PS-310 the
//! device-bound constructor takes a `VerifiedDeviceBundle` (ADR 0014 section
//! 2.6), so a bundle that nobody tied to the active holder cannot start one.
//! Real libsignal sessions, real keys, real signed device lists and bundles; no
//! doubles.

use crate::registration_id::RegistrationId;
use libsignal_protocol::{SessionStore, SignalProtocolError};

use super::*;
use crate::account::IdentityPqKeyHash;
use crate::account::claim::ClaimedPqKeyHash;
use crate::clock::tests::clock_at_millis;
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::identity_records::RecordSigner;
use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use crate::prekeys::{
    generate_prekeys_with_registration_id, generate_static_prekeys_with_registration_id,
};
use crate::seed::Seed;
use crate::test_directory::SeenSet;

struct Account {
    identity: IdentityPrivateKey,
    identity_pq: crate::identity_pq::IdentityPqKey,
}

impl Account {
    /// The account's keys, as `RecordSigner::new` gives them to the account
    /// itself and a verified `IdentityDoc` to a contact.
    fn keys(&self) -> AccountKeys {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .keys()
            .clone()
    }

    /// The `pq_key_hash` claim an honest envelope of this account carries.
    fn claim(&self) -> ClaimedPqKeyHash {
        ClaimedPqKeyHash::from_bytes(
            *IdentityPqKeyHash::of(self.keys().identity_pq_public_key()).as_bytes(),
        )
    }
}

fn account(seed: &[u8; 64]) -> Account {
    let seed = Seed::from_provisioning(seed).expect("canonical test seed");
    Account {
        identity: seed.identity().expect("identity"),
        identity_pq: seed.identity_pq().expect("pq identity"),
    }
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid id")
}

fn new_device_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("key")
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// Bob's `DeviceList` signed and verified: the way a contact learns a peer.
fn verified_list(bob: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    let signer = RecordSigner::new(&bob.identity, &bob.identity_pq).expect("signer");
    let bytes = signer.device_list(version, devices).expect("signed");
    VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
}

/// The first message of `session`, started by the device that holds
/// `device_key` in `own_devices`: the CB1 binding then `payload`. A plain
/// `Session::encrypt` refuses a session-starting state.
fn seal_first(
    session: &mut Session,
    device_key: &DeviceAuthKey,
    own_devices: &VerifiedDeviceList,
    payload: &[u8],
) -> Vec<u8> {
    let pending = session
        .session_binding(device_key, own_devices)
        .expect("binding");
    let mut frame = pending.binding().as_bytes().to_vec();
    frame.extend_from_slice(payload);
    pending.seal(&frame).expect("seal")
}

/// The receiver `owner`, whose device holds `device_key` and `prekeys`, opens
/// and binds a first message from the device `initiator` of `sender`.
fn open_first(
    owner: &Account,
    device_key: &DeviceAuthKey,
    prekeys: &PrivatePrekeys,
    (sender, initiator): (&Account, &RemoteDevice),
    held: &Vec<Session>,
    ciphertext: &[u8],
) -> Result<first_message::BoundFirstMessage, binding::BindingError> {
    let seen = SeenSet::default();
    let sender_keys = sender.keys();
    let unbound = first_message::UnboundFirstMessage::open(
        first_message::ReceiverDevice::new(
            &owner.identity,
            &owner.keys(),
            device_key.public_key().expect("public"),
            prekeys,
            &seen,
        )?,
        &first_message::ProvisionalSender::held(
            initiator,
            sender_keys.identity_public_key(),
            &sender.claim(),
        )?,
        held as &dyn first_message::HeldSessions,
        ciphertext,
        clock(),
    )?;
    let binding = binding::SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
    unbound.bind(&SessionPeer::new(&sender_keys, initiator)?, &binding)
}

/// A set with `keys` added under their ids.
fn set_of(keys: &[(u8, &DeviceAuthKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (id, key) in keys {
        set.add(device(*id), key.public_key().expect("public"))
            .expect("free id");
    }
    set
}

/// What the device `holder` of Bob publishes, as a client that fetched it sees
/// it: the static bundle signed by `device_key` and verified for `holder`, and
/// the private prekeys Bob keeps.
fn verified_bundle(
    bob: &Account,
    device_key: &DeviceAuthKey,
    holder: &RemoteDevice,
) -> (VerifiedDeviceBundle, PrivatePrekeys) {
    let (public, private) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        holder.device_id(),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("prekeys");
    let wire_bundle =
        sign_device_bundle(device_key, &bob.keys(), 1, &public).expect("signed bundle");
    let signer = RecordSigner::new(&bob.identity, &bob.identity_pq).expect("signer");
    let verified =
        VerifiedDeviceBundle::verify(&wire_bundle, signer.keys(), holder).expect("verifies");
    (verified, private)
}

/// Alice holds a session with Bob's device 2 under its first key. Bob then
/// revokes that key and gives id 2 to a new device. Alice looks the new holder
/// up in her session store: nothing is found, so libsignal refuses to encrypt
/// and she must start a new session from the new device's bundle; the old
/// ratchet (which the revoked device can read) is never used for it.
#[test]
fn a_session_with_the_revoked_holder_of_an_id_is_never_used_for_the_new_holder() {
    let alice = account(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let bob = account(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let (old_key, new_key) = (new_device_key(), new_device_key());

    let before = set_of(&[(2, &old_key)]);
    let old_holder = verified_list(&bob, 1, &before)
        .active_device(device(2))
        .expect("active");
    let (bundle, _private) = verified_bundle(&bob, &old_key, &old_holder);
    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys(),
        device(1),
        RegistrationId::generate(),
        &old_holder,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");

    let mut after = before.clone();
    after
        .revoke(&old_key.public_key().expect("public"))
        .expect("listed");
    after
        .add(device(2), new_key.public_key().expect("public"))
        .expect("id free again");
    let new_holder = verified_list(&bob, 2, &after)
        .active_device(device(2))
        .expect("active");
    assert_eq!(new_holder.device_id(), old_holder.device_id());
    assert_ne!(new_holder.key(), old_holder.key());

    let new_address = device_address(
        new_holder.account_id(),
        new_holder.key(),
        new_holder.device_id(),
    )
    .expect("address");
    assert_ne!(new_address, session.remote);
    let found = run_ready(session.sessions.load_session(&new_address))
        .expect("ready")
        .expect("store works");
    assert!(found.is_none(), "the old session must not be found");
    let refused = run_ready(message_encrypt(
        b"to the new device",
        &new_address,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        session.clock.now(),
        &mut AbortingRng,
    ))
    .expect("ready");
    assert!(matches!(
        refused,
        Err(SignalProtocolError::SessionNotFound(_))
    ));
}

/// Negative control, kept under its name (ADR 0011 section 2.6 cites it): with
/// the account-only address (what libsignal alone gives, reached here through
/// the crate-private `initiate_at`), the new holder of id 2 has the old
/// holder's address, and the old session is found and used.
#[test]
fn with_account_only_addresses_the_new_holder_would_get_the_old_session() {
    let alice = account(b"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    let bob = account(b"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
    let bob_account = *bob.keys().account_id();
    let (bundle, _private) = generate_prekeys_with_registration_id(
        &bob.identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let new_holder_address = protocol_address(&bob_account, device(2)).expect("address");
    // The only way left to name a device by account and device id alone: the
    // crate-private handshake step, which no public constructor reaches.
    let mut session = Session::initiate_at(
        &alice.identity,
        RegistrationId::generate(),
        protocol_address(alice.keys().account_id(), device(1)).expect("address"),
        new_holder_address.clone(),
        &bundle,
        clock(),
    )
    .expect("initiate");
    assert_eq!(new_holder_address, session.remote);
    let found = run_ready(session.sessions.load_session(&new_holder_address))
        .expect("ready")
        .expect("store works");
    assert!(found.is_some());
    let used = run_ready(message_encrypt(
        b"meant for the new device",
        &new_holder_address,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        session.clock.now(),
        &mut AbortingRng,
    ))
    .expect("ready");
    assert!(used.is_ok(), "the account-only form reuses the old ratchet");
}

#[test]
fn a_bundle_verified_for_another_device_id_is_refused() {
    let alice = account(b"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    let bob = account(b"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let (key_2, key_3) = (new_device_key(), new_device_key());
    let list = verified_list(&bob, 1, &set_of(&[(2, &key_2), (3, &key_3)]));
    let holder_2 = list.active_device(device(2)).expect("active");
    let holder_3 = list.active_device(device(3)).expect("active");
    let (bundle_of_device_3, _private) = verified_bundle(&bob, &key_3, &holder_3);
    assert!(matches!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            &alice.keys(),
            device(1),
            RegistrationId::generate(),
            &holder_2,
            &bundle_of_device_3,
            None,
            clock()
        ),
        Err(CryptoError::InvalidBundle)
    ));
}

/// Finding 1 of the PS-310 review: a bundle verified for the revoked holder
/// of an id is refused for the holder the current list names, even though the
/// identity key that signed its prekeys is the same.
#[test]
fn a_bundle_verified_for_the_revoked_holder_is_refused_for_the_new_holder() {
    let alice = account(b"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii");
    let bob = account(b"jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj");
    let (old_key, new_key) = (new_device_key(), new_device_key());
    let before = set_of(&[(2, &old_key)]);
    let old_holder = verified_list(&bob, 1, &before)
        .active_device(device(2))
        .expect("active");
    let (stale_bundle, _private) = verified_bundle(&bob, &old_key, &old_holder);

    let mut after = before.clone();
    after
        .revoke(&old_key.public_key().expect("public"))
        .expect("listed");
    after
        .add(device(2), new_key.public_key().expect("public"))
        .expect("id free again");
    let new_holder = verified_list(&bob, 2, &after)
        .active_device(device(2))
        .expect("active");
    assert!(matches!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            &alice.keys(),
            device(1),
            RegistrationId::generate(),
            &new_holder,
            &stale_bundle,
            None,
            clock()
        ),
        Err(CryptoError::InvalidBundle)
    ));
}

/// Both sides of a device-bound session talk, in both directions.
#[test]
fn a_device_bound_session_exchanges_messages_both_ways() {
    let alice = account(b"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg");
    let bob = account(b"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh");
    let (bob_key, alice_key) = (new_device_key(), new_device_key());
    let bob_device = verified_list(&bob, 1, &set_of(&[(2, &bob_key)]))
        .active_device(device(2))
        .expect("active");
    let alice_list = verified_list(&alice, 1, &set_of(&[(1, &alice_key)]));
    let alice_device = alice_list.active_device(device(1)).expect("active");

    let (bundle, private) = verified_bundle(&bob, &bob_key, &bob_device);
    let mut alice_side = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys(),
        device(1),
        RegistrationId::generate(),
        &bob_device,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");
    let first = seal_first(&mut alice_side, &alice_key, &alice_list, b"hello");
    let bound = open_first(
        &bob,
        &bob_key,
        &private,
        (&alice, &alice_device),
        &Vec::new(),
        &first,
    )
    .expect("opens and binds");
    assert_eq!(&bound.plaintext[64..], b"hello");
    let mut bob_side = bound.session;
    let reply = bob_side.encrypt(b"hi").expect("encrypt");
    assert_eq!(&**alice_side.decrypt(&reply).expect("decrypt"), b"hi");
}

/// Card PS-163: `accept_from_device` borrows the held prekeys, so a first
/// message that does not open leaves them able to open the real one.
#[test]
fn a_device_bound_accept_keeps_the_held_set_after_first_messages_that_do_not_open() {
    let alice = account(b"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg");
    let bob = account(b"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh");
    let (bob_key, alice_key) = (new_device_key(), new_device_key());
    let bob_device = verified_list(&bob, 1, &set_of(&[(2, &bob_key)]))
        .active_device(device(2))
        .expect("active");
    let alice_list = verified_list(&alice, 1, &set_of(&[(1, &alice_key)]));
    let alice_device = alice_list.active_device(device(1)).expect("active");
    let (bundle, private) = verified_bundle(&bob, &bob_key, &bob_device);
    let mut alice_side = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys(),
        device(1),
        RegistrationId::generate(),
        &bob_device,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");
    let first = seal_first(&mut alice_side, &alice_key, &alice_list, b"hello");
    let ids_before = private.one_time_prekey_ids();
    let open = |ciphertext: &[u8]| {
        open_first(
            &bob,
            &bob_key,
            &private,
            (&alice, &alice_device),
            &Vec::new(),
            ciphertext,
        )
    };
    let mut flipped = first.clone();
    flipped[first.len() / 2] ^= 0x01;
    let mut mac_flipped = first.clone();
    mac_flipped[first.len() - 1] ^= 0x01;
    let attempts = [
        first[..first.len() / 2].to_vec(),
        flipped,
        mac_flipped,
        vec![3_u8; 64],
    ];

    for attempt in &attempts {
        assert!(open(attempt).is_err());
        assert_eq!(private.one_time_prekey_ids(), ids_before);
    }

    assert_eq!(&open(&first).expect("opens").plaintext[64..], b"hello");
}

// AccountId v2 at every session entry (PS-1178): the own account comes only
// from the own keys, proven to be the keys of the own private key, and a
// classical key never stands for an account it was not verified under.

mod v2_entries {
    use super::super::Session;
    use super::super::binding::{BindingError, SessionBinding};
    use super::super::first_message::{ProvisionalSender, UnboundFirstMessage};
    use super::super::fixture::{Party, Published};
    use super::super::linking::error::ProvisioningError;
    use super::super::linking::initiator::ProvisioningSession;
    use super::super::linking::plaintext::ProvisioningPlaintext;
    use super::super::linking::responder::UnboundProvisioning;
    use super::super::peer::SessionPeer;
    use super::super::record::SessionRecordError;
    use super::clock;
    use crate::account::claim::ClaimedPqKeyHash;
    use crate::device::DeviceId;
    use crate::error::CryptoError;
    use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
    use crate::identity_records::AccountKeys;
    use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
    use crate::identity_records::linking_bundle::temporary::{
        TemporaryIdentity, sign_linking_bundle,
    };
    use crate::mothers;
    use crate::registration_id::RegistrationId;

    /// Alice, Bob, and the twin account of Alice's classical key (another PQ
    /// key, the same device id: the conflicting signer's mode (b)).
    fn alice_bob_and_twin() -> (Party, Party, Party) {
        let twin = Party::sharing_the_classical_key_of(
            mothers::provisioning_a(),
            mothers::provisioning_c(),
            1,
        );
        let alice = Party::of(mothers::provisioning_a(), 1);
        assert_eq!(twin.public(), alice.public());
        (alice, Party::of(mothers::provisioning_b(), 2), twin)
    }

    /// A target to link to, from a fresh temporary identity.
    fn invitation() -> (TemporaryIdentity, VerifiedLinkingTarget) {
        let temporary = TemporaryIdentity::generate(clock().as_ref()).expect("temporary");
        let bundle = sign_linking_bundle(&temporary, 1_700_000_000_000).expect("signed");
        let target = VerifiedLinkingTarget::from_verified_bundle(&bundle).expect("target");
        (temporary, target)
    }

    /// `receiver` opens `ciphertext` from `sender` on no held session and
    /// binds it to `peer`.
    fn bind_first(
        receiver: &Party,
        published: &Published,
        sender: &ProvisionalSender,
        peer: &SessionPeer,
        ciphertext: &[u8],
    ) -> Result<(), BindingError> {
        let held = Vec::new();
        let unbound = UnboundFirstMessage::open(
            receiver.receiver(&published.private),
            sender,
            &held,
            ciphertext,
            clock(),
        )?;
        let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
        unbound.bind(peer, &binding).map(|_| ())
    }

    /// `existing`'s device, with `own_keys` as its account's keys, seals a
    /// provisioning to `target` that carries its binding.
    fn provisioning(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        existing: &Party,
        target: &VerifiedLinkingTarget,
    ) -> Result<Vec<u8>, ProvisioningError> {
        let mut session = ProvisioningSession::start(
            own,
            own_keys,
            existing.device_id,
            RegistrationId::generate(),
            target,
            clock(),
        )?;
        let pending = session.bind(&existing.device_key, &existing.list)?;
        let mut plaintext = ProvisioningPlaintext::new(64)?;
        plaintext.extend_from_slice(pending.binding().as_bytes())?;
        pending.seal(plaintext)
    }

    /// The new device opens a provisioning whose envelope names `identity`,
    /// `claim` and `device_id`, and binds it to `peer`.
    fn bind_provisioning(
        temporary: &TemporaryIdentity,
        (identity, claim, device_id): (&IdentityPublicKey, &ClaimedPqKeyHash, DeviceId),
        peer: &SessionPeer,
        ciphertext: &[u8],
    ) -> Result<(), ProvisioningError> {
        let unbound =
            UnboundProvisioning::open(temporary, identity, claim, device_id, ciphertext, clock())?;
        let binding = SessionBinding::from_bytes(&unbound.untrusted_frame()[..64])?;
        unbound.bind(peer, &binding).map(|_| ())
    }

    /// Every entry that names the own account refuses the keys of another
    /// account with the exact `UnpairedIdentityKeys`, before any libsignal step.
    #[test]
    fn a_session_with_another_accounts_own_keys_is_refused() {
        let (alice, bob, _) = alice_bob_and_twin();
        let unpaired = Some(CryptoError::UnpairedIdentityKeys);
        let for_bob = bob.publish();
        let for_alice = alice.publish();

        let initiate = Session::initiate_to_device_with_registration_id(
            &alice.identity,
            &bob.keys,
            alice.device_id,
            RegistrationId::generate(),
            &bob.contact,
            &for_bob.bundle,
            for_bob.one_time.as_ref(),
            clock(),
        );
        assert_eq!(initiate.err(), unpaired, "initiate to device");

        let mut at_alice = alice.initiate(&bob, &for_bob, clock());
        let start = at_alice.start_new_state(
            &alice.identity,
            &bob.keys,
            alice.device_id,
            &bob.contact,
            &for_bob.bundle,
            None,
        );
        assert_eq!(start.err(), unpaired, "start_new_state");

        let accept = Session::accept_from_device(
            &bob.identity,
            &alice.keys,
            &for_bob.private,
            &alice.peer(),
            clock(),
        );
        assert_eq!(accept.err(), unpaired, "accept_from_device");

        let import = Session::import_record(
            &alice.identity,
            &bob.keys,
            alice.device_id,
            RegistrationId::generate(),
            &bob.peer(),
            at_alice.export_record().expect("exports"),
            clock(),
        );
        assert_eq!(
            import.err(),
            unpaired.map(SessionRecordError::Crypto),
            "import_record"
        );

        let receiver = super::super::first_message::ReceiverDevice::new(
            &alice.identity,
            &bob.keys,
            alice.device_key.public_key().expect("public key"),
            &for_alice.private,
            &alice.seen,
        );
        assert_eq!(receiver.err(), unpaired, "first-message receiver");

        let (_, target) = invitation();
        assert_eq!(
            provisioning(&alice.identity, &bob.keys, &alice, &target).err(),
            unpaired.map(ProvisioningError::Crypto),
            "linking initiator"
        );
    }

    /// The attacker holds Alice's classical private key and the twin account
    /// it made with its own PQ key, or presents its key under Alice's account:
    /// each session entry refuses, each with its exact error.
    #[test]
    fn a_classical_key_under_a_foreign_account_id_is_refused_at_every_session_entry() {
        let (alice, bob, twin) = alice_bob_and_twin();
        let for_alice = alice.publish();
        let for_bob = bob.publish();
        let for_twin = twin.publish();

        // The verified peer: the only way to the responder entries
        // (`accept_from_device`, `import_record`, `confirm_send_ready`, `bind`).
        for (keys, device) in [(&twin.keys, &alice.contact), (&alice.keys, &twin.contact)] {
            assert_eq!(
                SessionPeer::new(keys, device).err(),
                Some(CryptoError::UntrustedIdentity),
                "session peer"
            );
        }

        // Initiator entries: the twin's bundle carries Alice's classical key
        // and is verified for the twin's device, never for Alice's.
        let initiate = Session::initiate_to_device_with_registration_id(
            &bob.identity,
            &bob.keys,
            bob.device_id,
            RegistrationId::generate(),
            &alice.contact,
            &for_twin.bundle,
            for_twin.one_time.as_ref(),
            clock(),
        );
        assert_eq!(
            initiate.err(),
            Some(CryptoError::InvalidBundle),
            "initiate to device"
        );
        let mut at_bob = bob.initiate(&alice, &for_alice, clock());
        let start = at_bob.start_new_state(
            &bob.identity,
            &bob.keys,
            bob.device_id,
            &alice.contact,
            &for_twin.bundle,
            None,
        );
        assert_eq!(
            start.err(),
            Some(CryptoError::InvalidBundle),
            "start_new_state"
        );

        // First message: Alice's key with the twin's claim opens at the twin's
        // address and never binds to Alice's device; on the held path it gives
        // no sender at all.
        let mut at_alice = alice.initiate(&bob, &for_bob, clock());
        let from_alice = alice.send_first(&mut at_alice, b"hello bob");
        let foreign_claim =
            ProvisionalSender::unknown(&alice.public(), &twin.claim(), alice.device_id);
        assert_eq!(
            bind_first(&bob, &for_bob, &foreign_claim, &alice.peer(), &from_alice).err(),
            Some(BindingError::DeviceMismatch),
            "first-message open, unknown sender"
        );
        assert_eq!(
            ProvisionalSender::held(&alice.contact, &alice.public(), &twin.claim()).err(),
            Some(CryptoError::UntrustedIdentity),
            "first-message open, held sender"
        );

        // Bind: the twin's message under Alice's account opens (the classical
        // key is the same) and the binding of the twin's device is refused.
        let mut at_twin = twin.initiate(&bob, &for_bob, clock());
        let from_twin = twin.send_first(&mut at_twin, b"hello bob");
        assert_eq!(
            bind_first(
                &bob,
                &for_bob,
                &alice.held_sender(),
                &alice.peer(),
                &from_twin
            )
            .err(),
            Some(BindingError::Invalid),
            "bind"
        );

        // Stored sessions: Bob's session with the twin holds Alice's classical
        // key, and is no session with Alice.
        let mut with_twin = bob.initiate(&twin, &for_twin, clock());
        let import = Session::import_record(
            &bob.identity,
            &bob.keys,
            bob.device_id,
            RegistrationId::generate(),
            &alice.peer(),
            with_twin.export_record().expect("exports"),
            clock(),
        );
        assert_eq!(
            import.err(),
            Some(SessionRecordError::Refused),
            "import_record"
        );
        assert_eq!(
            with_twin.confirm_send_ready(&alice.peer()),
            Err(SessionRecordError::DeviceMismatch),
            "confirm_send_ready"
        );

        linking_rows(&alice, &twin);
    }

    /// The linking rows of the table above: the responder refuses Alice's key
    /// with the twin's claim, and an initiator with the twin's keys as its own
    /// has no active device.
    fn linking_rows(alice: &Party, twin: &Party) {
        let (temporary, target) = invitation();
        let honest = provisioning(&alice.identity, &alice.keys, alice, &target).expect("sealed");
        assert_eq!(
            bind_provisioning(
                &temporary,
                (&alice.public(), &twin.claim(), alice.device_id),
                &alice.peer(),
                &honest,
            )
            .err(),
            Some(ProvisioningError::Binding(BindingError::DeviceMismatch)),
            "linking responder"
        );
        assert_eq!(
            provisioning(&alice.identity, &twin.keys, alice, &target).err(),
            Some(ProvisioningError::Binding(BindingError::OwnDeviceNotActive)),
            "linking initiator"
        );
        // Control: the honest provisioning binds.
        assert!(
            bind_provisioning(
                &temporary,
                (&alice.public(), &alice.claim(), alice.device_id),
                &alice.peer(),
                &honest,
            )
            .is_ok()
        );
    }
}
