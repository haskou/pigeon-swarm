// SPDX-License-Identifier: AGPL-3.0-only
//! The compile-time pins of the public surface of `pigeon-crypto` (ADR 0001
//! section 2.7 rule 1, spec §3.13.5 rule 1).
//!
//! `public_items.txt` (the inventory test `tests/it/public_inventory.rs`) pins
//! the signature of every public item. This file binds by compile every
//! re-exported item (each `use` line of `public_items.txt`, required in the
//! same change) and the signatures it lists, as a second pin: a change of one
//! of them, in particular one that mentions a libsignal type, is a compile
//! error here and therefore a reviewed edit. Not every public function is bound
//! here; a new item is caught by the inventory test, which fails by itself.
#![allow(
    clippy::type_complexity,
    reason = "each binding spells a full signature on purpose; aliases would hide it"
)]

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId, IdentityPqKeyHash, PQ_KEY_HASH_LEN};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::creation::{CreationWitness, GROUP_COUNT, GROUP_LEN, PendingSeed, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{
    DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN,
};
use pigeon_crypto::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use pigeon_crypto::dual_signature::{
    CLASSICAL_SIGNATURE_LEN, DualSignature, dual_sign, dual_verify,
};
use pigeon_crypto::error::{
    AlreadyDisplayed, ConfirmError, CryptoError, DirectoryError, IdentityKeyError,
    LocalProtectionError, MailboxRegistrationError, PasswordError, RecordError, SeedError,
};
use pigeon_crypto::factor::{Factor, derive_factor};
use pigeon_crypto::history::error::HistoryError;
use pigeon_crypto::history::open::open_object;
use pigeon_crypto::history::padded::PaddedPlaintext;
use pigeon_crypto::history::seal::seal_object;
use pigeon_crypto::history::{
    CIPHER_ID, FORMAT_VERSION, HEADER_LEN, HistoryHeader, KEY_VERSION, OBJECT_ID_LEN,
};
use pigeon_crypto::identity::{IdentityPrivateKey, IdentityPublicKey};
use pigeon_crypto::identity_pq::{
    IdentityPqKey, IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN, PQ_SIGNATURE_LEN,
};
use pigeon_crypto::identity_records::device_join::stand_in::StandInDeviceJoin;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use pigeon_crypto::identity_records::device_list::reload::{
    ReloadPairs, StoredCheckpoint, StoredReloadState, StoredRevocations,
};
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, RemoteDevice, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_crypto::identity_records::identity_conflict::error::IdentityConflictError;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::close_proof::LinkingCloseProof;
use pigeon_crypto::identity_records::linking_bundle::error::LinkingBundleError;
use pigeon_crypto::identity_records::linking_bundle::fingerprint::{
    LINKING_FINGERPRINT_BYTES, LinkingFingerprint,
};
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    LINKING_NONCE_BYTES, TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::temporary_id::{
    LINKING_TEMPORARY_ID_LEN, LinkingTemporaryId,
};
use pigeon_crypto::identity_records::linking_bundle::verified::{
    CanonicalLinkingBundle, LINKING_DEVICE_ID, VerifiedLinkingBundle,
};
use pigeon_crypto::identity_records::profile::{
    ProfileContent, VerifiedProfile, image_reference, original_matches,
};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner, check_newer};
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::kdf::{KdfError, RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::database_key::{
    DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key,
};
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::local_protection::factor_modes::hardware_key::{
    ExistingRootKeyHardwareWrap, create_with_new_hardware_key, rewrap_onto_new_hardware_key,
};
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    ExistingRootKeyT1Wrap, create_with_os_keychain, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::factor_modes::{
    FactorAccess, change_password_with_factor, create_with_factor, unlock_with_factor,
};
use pigeon_crypto::local_protection::hedge_key::HedgeKey;
use pigeon_crypto::local_protection::mailbox_key_wrap::{
    WrappedMailboxKey, WrappedMailboxWriteKey, received::WrappedReceivedWriteKey,
};
use pigeon_crypto::local_protection::protection::{
    ClaimedProtection, Protection, ProtectionLevel, UnlockMode,
};
use pigeon_crypto::local_protection::seed_wrap::SealedSeed;
use pigeon_crypto::local_protection::{
    MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, Unlocked, UnlockedKind, UpgradeGate,
    WrappedRootKey, change_password, create_password_only, create_password_only_with_seed,
    reduce_memory_use, strengthen_now, unlock_password_only,
};
use pigeon_crypto::mailbox_key::{
    MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature, mailbox_id_of,
};
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mailbox_registration::{
    MailboxRegistration, REGISTRATION_CONTENT_LEN, REGISTRATION_FIELDS_LEN, RegistrationOutcome,
    VerifiedMailboxRegistration, VersionFloor,
};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::mothers::doubles::{MemorySeen, MemorySessions};
use pigeon_crypto::object_blocks::build::{BlockTree, BuildError, ObjectBuilder};
use pigeon_crypto::object_blocks::{
    BlockError, RangeError, RangeVerifier, VerifiedBlock, VerifiedManifest,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, SignedPrekeyBatch, VerifiedPrekeyBatch, generate_one_time_prekeys,
    sign_prekey_batch,
};
use pigeon_crypto::prekeys::{
    MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID, PrivateOneTimePrekeys, PrivatePrekeys, PublicBundle,
    generate_prekeys_with_registration_id, generate_static_prekeys_with_registration_id,
};
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::seed::paper_check::{PaperCheck, check_paper_seed};
use pigeon_crypto::seed::{Seed, SeedGroups};
use pigeon_crypto::session::binding::{BindingError, PendingBinding, SessionBinding};
use pigeon_crypto::session::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use pigeon_crypto::session::linking::REFUSED_REPLY_BODY;
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::initiator::{PendingProvisioning, ProvisioningSession};
use pigeon_crypto::session::linking::plaintext::{
    MAX_PROVISIONING_FRAME_BYTES, PROVISIONING_PADDING_HEADER_BYTES, PROVISIONING_PLAINTEXT_BYTES,
    PROVISIONING_SEED_SLOT_BYTES, ProvisioningPlaintext,
};
use pigeon_crypto::session::linking::responder::{BoundProvisioning, UnboundProvisioning};
use pigeon_crypto::session::peer::SessionPeer;
use pigeon_crypto::session::provenance::SessionProvenance;
use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordError, SessionRecordKeyPrefix,
    SessionRecordStore, StoredRowReader,
};
use pigeon_crypto::session::seen_base_key::{BASE_KEY_BYTES, SeenBaseKey, SeenBaseKeys};
use pigeon_crypto::session::send_ready::{R3Outcome, SendReadyConfirmation};
use pigeon_crypto::session::stored::StoredSessions;
use pigeon_crypto::session::{
    CIPHERTEXT_OVERHEAD_BYTES, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, Session,
    first_message_one_time_prekey_id,
};
use pigeon_crypto::signature_gate::{GateOwner, Gated, Slot, VerificationGate};
use pigeon_crypto::work_count::{self, NO_WORK, WorkCounts};
use pigeon_crypto::write_grant::{ReceivedWriteGrant, WriteGrant};
use pigeon_directory_charter::DirectoryCharter;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{IntroQueueKey, LinkingBundleBytes, MAILBOX_KEYS_DOMAIN};
use pigeon_proto::object_manifest::{BlockSize, ManifestError, ObjectManifest, ObjectRoot};
use pigeon_proto::signing_domain::{self, DeviceAuth, Identity, SigningDomain};
use pigeon_store_charter::StoreCharter;
use zeroize::Zeroizing;

#[test]
fn every_public_function_has_the_documented_signature() {
    // seed.rs
    let _: fn(&[u8]) -> Result<Seed, SeedError> = Seed::from_provisioning;
    let _: fn(&str) -> Result<Seed, SeedError> = Seed::parse_typed;
    let _: fn(SeedGroups) -> Vec<usize> = |groups| groups.indexes().collect();
    // seed/paper_check.rs: the typed text is taken by value, so its one copy
    // is wiped on every answer (ADR 0001 section 2.5.2).
    let _: fn(Zeroizing<String>, &AccountId) -> Result<PaperCheck, SeedError> = check_paper_seed;
    // creation.rs
    let _: fn(&mut PendingSeed, fn(&str) -> u8) -> Result<u8, AlreadyDisplayed> =
        PendingSeed::expose_for_display;
    let _: fn(&PendingSeed) -> usize = PendingSeed::confirmation_group;
    let _: fn() -> Result<PendingSeed, CryptoError> = begin;
    let _: fn(PendingSeed, &str) -> Result<(Seed, CreationWitness), ConfirmError> =
        PendingSeed::confirm;
    let _: fn(&Seed) -> Result<IdentityPrivateKey, CryptoError> = Seed::identity;
    // identity.rs
    let _: fn(&IdentityPrivateKey) -> Result<IdentityPublicKey, CryptoError> =
        IdentityPrivateKey::public_key;
    let _: fn(&[u8]) -> Result<IdentityPublicKey, IdentityKeyError> =
        IdentityPublicKey::from_serialized;
    let _: fn(&IdentityPublicKey) -> [u8; 33] = IdentityPublicKey::serialize;
    // account.rs
    let _: fn(&IdentityPublicKey, &IdentityPqKeyHash) -> AccountId = AccountId::of;
    let _: for<'a> fn(&'a AccountId) -> &'a [u8; ACCOUNT_ID_LEN] = AccountId::as_bytes;
    let _: fn(&IdentityPqPublicKey) -> IdentityPqKeyHash = IdentityPqKeyHash::of;
    let _: for<'a> fn(&'a IdentityPqKeyHash) -> &'a [u8; PQ_KEY_HASH_LEN] =
        IdentityPqKeyHash::as_bytes;
    assert_eq!((ACCOUNT_ID_LEN, PQ_KEY_HASH_LEN), (32, 32));
    // device.rs: `from_number` answers the error of this crate, and the error of
    // the base constructor is nameable through `pigeon_crypto::error`.
    let _: fn(u8) -> Result<DeviceId, CryptoError> = pigeon_crypto::device::from_number;
    let _: fn(u8) -> Result<DeviceId, pigeon_crypto::error::BaseError> = DeviceId::new;
    let _: fn(DeviceId) -> u8 = DeviceId::get;
    // prekeys.rs
    let _: for<'a> fn(&'a PublicBundle) -> &'a IdentityPublicKey = PublicBundle::identity_key;
    let _: fn(&PublicBundle) -> DeviceId = PublicBundle::device_id;
    let _: fn(&PublicBundle) -> Result<Vec<u8>, CryptoError> = PublicBundle::to_bytes;
    let _: fn(&[u8]) -> Result<PublicBundle, CryptoError> = PublicBundle::from_bytes;
    // ADR 0014 section 2.6: the static bundle and the optional one-time prekey.
    let _: for<'a> fn(&'a PublicBundle) -> Option<&'a DeviceAuthPublicKey> =
        PublicBundle::device_key;
    let _: fn(&PublicBundle) -> bool = PublicBundle::has_one_time_prekey;
    let _: fn(&mut PrivatePrekeys, PrivateOneTimePrekeys) -> Result<(), CryptoError> =
        PrivatePrekeys::add_one_time_prekeys;
    // The held one-time ids are public and can be listed.
    let _: fn(&PrivatePrekeys) -> Vec<u32> = PrivatePrekeys::one_time_prekey_ids;
    // A spent one-time prekey is dropped from the held set.
    let _: fn(&mut PrivatePrekeys, u32) -> bool = PrivatePrekeys::remove_one_time_prekey;
    // session.rs
    // AccountId v2: the remote classical key comes with its device
    // only from the account's verified keys.
    let _: fn(&AccountKeys, &RemoteDevice) -> Result<SessionPeer, CryptoError> = SessionPeer::new;
    let _: fn(&SessionPeer) -> &RemoteDevice = SessionPeer::device;
    let _: fn(&SessionPeer) -> &IdentityPublicKey = SessionPeer::identity_key;
    let _: fn([u8; PQ_KEY_HASH_LEN]) -> ClaimedPqKeyHash = ClaimedPqKeyHash::from_bytes;
    let _: fn(&ClaimedPqKeyHash) -> &[u8; PQ_KEY_HASH_LEN] = ClaimedPqKeyHash::as_bytes;
    let _: fn(&ClaimedPqKeyHash, &IdentityPublicKey) -> AccountId =
        ClaimedPqKeyHash::claimed_account;
    let _: fn(&mut Session, &[u8]) -> Result<Vec<u8>, CryptoError> = Session::encrypt;
    // The plaintext comes back in a zeroizing buffer (ADR 0001 rule 5).
    let _: fn(&mut Session, &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> = Session::decrypt;
    // The one-time prekey id a first message names, read without decrypting.
    let _: fn(&[u8]) -> Result<Option<u32>, CryptoError> = first_message_one_time_prekey_id;
    // device_auth.rs
    // The OS-only constructor exists only with `test-support`.
    let _: fn() -> Result<DeviceAuthKey, CryptoError> = DeviceAuthKey::generate_for_tests;
    let _: fn(
        &RootKey,
        &WrappedDeviceAuthKey,
        RegistrationId,
    ) -> Result<DeviceAuthKey, LocalProtectionError> = DeviceAuthKey::open_sealed;
    let _: fn() -> Result<DeviceAuthPublicKey, CryptoError> = DeviceAuthPublicKey::stand_in;
    let _: fn(&DeviceAuthKey) -> Result<DeviceAuthPublicKey, CryptoError> =
        DeviceAuthKey::public_key;
    let _: fn(
        &DeviceAuthKey,
        SigningDomain<DeviceAuth>,
        &[u8],
    ) -> Result<DeviceAuthSignature, CryptoError> = DeviceAuthKey::sign_for_tests;
    let _: fn(&[u8]) -> Result<DeviceAuthPublicKey, IdentityKeyError> =
        DeviceAuthPublicKey::from_serialized;
    let _: fn(&DeviceAuthPublicKey) -> [u8; 33] = DeviceAuthPublicKey::serialize;
    let _: fn(
        &DeviceAuthPublicKey,
        SigningDomain<DeviceAuth>,
        &[u8],
        &DeviceAuthSignature,
    ) -> Result<(), CryptoError> = DeviceAuthPublicKey::verify;
    let _: fn(&[u8]) -> Result<DeviceAuthSignature, CryptoError> = DeviceAuthSignature::from_bytes;
    let _: for<'a> fn(&'a DeviceAuthSignature) -> &'a [u8; SIGNATURE_LEN] =
        DeviceAuthSignature::as_bytes;
    // password.rs (ADR 0002 section 2.2)
    let _: fn(&str) -> Result<Password, PasswordError> = Password::for_set;
    let _: fn(&str) -> Result<Password, PasswordError> = Password::for_unlock;
    // kdf.rs and error.rs (ADR 0002 sections 2.4, 2.5)
    let _: fn(Duration) -> Result<UnlockBudget, KdfError> = UnlockBudget::new;
    let _: fn(UnlockBudget) -> Duration = UnlockBudget::get;
    let _: fn(&KdfError) -> bool = KdfError::is_retryable;
}

#[test]
fn every_signature_gate_function_has_the_documented_signature() {
    const fn shared_between_threads<T: Send + Sync>() {}

    struct Owner;
    impl GateOwner for Owner {
        type Charter = ();
    }

    let _: fn((), std::num::NonZeroUsize, std::num::NonZeroUsize) -> VerificationGate<Owner> =
        VerificationGate::new;
    let _: for<'a> fn(&'a VerificationGate<Owner>) -> Slot<'a> = VerificationGate::slot;
    // The three that exist only with `test-support`
    // (`tools/dev/product-artifact-check.sh`).
    let _: fn(std::num::NonZeroUsize, std::num::NonZeroUsize) -> VerificationGate<Owner> =
        VerificationGate::for_tests;
    let _: fn(&VerificationGate<Owner>) -> usize = VerificationGate::permits_out_for_tests;
    let _: fn(&VerificationGate<Owner>) -> usize = VerificationGate::queued_for_tests;
    let _: fn(RecordError) -> Gated<RecordError> = Gated::from;
    let _: fn(DirectoryError) -> Gated<DirectoryError> = Gated::from;
    // One node shares one gate between its worker threads.
    shared_between_threads::<VerificationGate<Owner>>();
    let _: fn(
        &[u8],
        &AccountId,
        Option<&IdentityPqPublicKey>,
        Option<u64>,
        &mut Slot<'_>,
    ) -> Result<VerifiedIdentityDoc, Gated<RecordError>> = VerifiedIdentityDoc::verify_gated;
    let _: fn(
        &[u8],
        &AccountKeys,
        Option<u64>,
        &mut Slot<'_>,
    ) -> Result<VerifiedProfile, Gated<RecordError>> = VerifiedProfile::verify_gated;
    let _: fn(
        &[u8],
        &AccountKeys,
        Option<&DeviceListJoin>,
        &mut Slot<'_>,
    ) -> Result<AcceptOutcome, Gated<RecordError>> = DeviceListJoin::accept_gated;
    let _: fn(
        &[u8],
        &AccountKeys,
        &DeviceListJoin,
        &mut Slot<'_>,
    ) -> Result<StaleOutcome, Gated<RecordError>> = DeviceListJoin::learn_from_stale_gated;
    let _: fn(
        &pigeon_proto::directory::DeviceBundle,
        &AccountKeys,
        &RemoteDevice,
        &mut Slot<'_>,
    ) -> Result<VerifiedDeviceBundle, Gated<DirectoryError>> = VerifiedDeviceBundle::verify_gated;
    let _: fn(
        &pigeon_proto::directory::PrekeyBatch,
        &[u8],
        &RemoteDevice,
        &mut Slot<'_>,
    ) -> Result<SignedPrekeyBatch, Gated<DirectoryError>> =
        VerifiedPrekeyBatch::verify_signature_gated;
    // Read without a key lookup: the bytes are compared with the stored state.
    let _: fn(&[u8], &[u8; ACCOUNT_ID_LEN]) -> Result<DeviceListJoin, RecordError> =
        DeviceListJoin::from_stored_for_account;
}

/// The local-protection entry points (spec 3.3, ADR 0002, ADR 0008), and the
/// per-device registration id (spec 3.2), created once and reused by every
/// bundle and session.
#[test]
fn every_registration_id_function_has_the_documented_signature() {
    let _: fn() -> RegistrationId = RegistrationId::generate;
    let _: fn(u32) -> Result<RegistrationId, CryptoError> = RegistrationId::new;
    let _: fn(RegistrationId) -> u32 = RegistrationId::get;
    let _: fn(
        &IdentityPrivateKey,
        DeviceId,
        RegistrationId,
        &dyn Clock,
    ) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> =
        generate_static_prekeys_with_registration_id;
    let _: fn(
        &IdentityPrivateKey,
        DeviceId,
        RegistrationId,
        &dyn Clock,
    ) -> Result<(PublicBundle, PrivatePrekeys), CryptoError> =
        generate_prekeys_with_registration_id;
    let _: fn(
        &IdentityPrivateKey,
        &AccountKeys,
        DeviceId,
        RegistrationId,
        &RemoteDevice,
        &VerifiedDeviceBundle,
        Option<&pigeon_proto::directory::OneTimePrekey>,
        Arc<dyn Clock>,
    ) -> Result<Session, CryptoError> = Session::initiate_to_device_with_registration_id;
}

/// ADR 0011 section 2.6, CB1: the decrypt-then-bind types. No libsignal
/// type appears in a signature, the owned plaintext is returned only by `bind`,
/// and the unbound value lends it as `&[u8]`. The types that borrow are bound
/// at `'static`, which names the same signatures.
#[test]
fn every_first_message_and_binding_function_has_the_documented_signature() {
    // Initiator: step one and step two (I1 to I4).
    let _: for<'a> fn(
        &'a mut Session,
        &DeviceAuthKey,
        &VerifiedDeviceList,
    ) -> Result<PendingBinding<'a>, BindingError> = Session::session_binding;
    let _: for<'a> fn(&'a PendingBinding<'static>) -> &'a SessionBinding = PendingBinding::binding;
    let _: fn(PendingBinding<'static>, &[u8]) -> Result<Vec<u8>, BindingError> =
        PendingBinding::seal;
    let _: fn(&[u8]) -> Result<SessionBinding, BindingError> = SessionBinding::from_bytes;
    let _: fn(&SessionBinding) -> &[u8; 64] = SessionBinding::as_bytes;
    // Responder: open on copies, lend, bind.
    let _: fn(
        &'static IdentityPrivateKey,
        &AccountKeys,
        DeviceAuthPublicKey,
        &'static PrivatePrekeys,
        &'static dyn SeenBaseKeys,
    ) -> Result<ReceiverDevice<'static>, CryptoError> = ReceiverDevice::new;
    let _: fn(
        &RemoteDevice,
        &IdentityPublicKey,
        &ClaimedPqKeyHash,
    ) -> Result<ProvisionalSender, CryptoError> = ProvisionalSender::held;
    let _: fn(&IdentityPublicKey, &ClaimedPqKeyHash, DeviceId) -> ProvisionalSender =
        ProvisionalSender::unknown;
    let _: fn(
        ReceiverDevice<'static>,
        &ProvisionalSender,
        &'static dyn HeldSessions,
        &[u8],
        Arc<dyn Clock>,
    ) -> Result<UnboundFirstMessage<'static>, CryptoError> = UnboundFirstMessage::open;
    let _: for<'a> fn(&'a UnboundFirstMessage<'static>) -> &'a [u8] =
        UnboundFirstMessage::untrusted_plaintext;
    let _: for<'a> fn(&'a UnboundFirstMessage<'static>) -> &'a IdentityPublicKey =
        UnboundFirstMessage::sender_identity_key;
    let _: fn(
        UnboundFirstMessage<'static>,
        &SessionPeer,
        &SessionBinding,
    ) -> Result<BoundFirstMessage, BindingError> = UnboundFirstMessage::bind;
    // The result carries the plaintext in a zeroizing buffer (ADR 0001 rule 5).
    let _: fn(
        BoundFirstMessage,
    ) -> (
        Zeroizing<Vec<u8>>,
        Session,
        Option<u32>,
        Option<SeenBaseKey>,
    ) = |bound| {
        (
            bound.plaintext,
            bound.session,
            bound.spent_one_time_prekey_id,
            bound.fresh_state,
        )
    };
    // The seen-base-key port and the value it looks up (ADR 0011 section 2.6,
    // "Replay and delivery order").
    let _: fn(&'static dyn SeenBaseKeys, &SeenBaseKey) -> Result<bool, CryptoError> =
        <dyn SeenBaseKeys>::contains;
    let _: fn(&SeenBaseKey) -> u32 = SeenBaseKey::signed_prekey_id;
    let _: fn(&SeenBaseKey) -> u32 = SeenBaseKey::kyber_prekey_id;
    let _: for<'a> fn(&'a SeenBaseKey) -> &'a [u8; BASE_KEY_BYTES] = SeenBaseKey::base_key;
    let _: fn(u32, u32, u32) -> Result<SeenBaseKey, CryptoError> = SeenBaseKey::for_tests;
    let _: usize = BASE_KEY_BYTES;
    let _: for<'a> fn(&'a Vec<Session>, &SessionPeer) -> Result<Option<&'a Session>, CryptoError> =
        <Vec<Session> as HeldSessions>::held_session;
}

/// ADR 0011 section 2.6, R1 to R3: the stored form of a session, its
/// provenance and the port of the sessions table.
#[test]
fn every_session_record_function_has_the_documented_signature() {
    let _: fn(&Session) -> SessionProvenance = Session::provenance;
    let _: fn(SessionProvenance) -> u8 = SessionProvenance::byte;
    let _: fn(&mut Session, SendReadyConfirmation) -> Result<(), SessionRecordError> =
        Session::confirm_send_ready;
    let _: fn(
        &FetchedDeviceList,
        &VerifiedDeviceList,
        &[u8],
        &StoredReloadState,
        &AccountKeys,
        &SessionPeer,
    ) -> Result<R3Outcome, RecordError> = SendReadyConfirmation::decide;
    let _: fn(&AccountId, Vec<u8>, &DirectoryCharter) -> FetchedDeviceList =
        FetchedDeviceList::from_node;
    let _: for<'a> fn(&'a FetchedDeviceList) -> &'a [u8] = FetchedDeviceList::bytes;
    let _: for<'a> fn(&'a FetchedDeviceList) -> &'a AccountId = FetchedDeviceList::account_id;
    let _: fn(
        &FetchedAnswers,
        &VerifiedDeviceList,
        &[u8],
        &StoredReloadState,
        &AccountKeys,
        &SessionPeer,
    ) -> Result<R3Outcome, RecordError> = SendReadyConfirmation::decide_answers;
    let _: fn(
        &AccountId,
        Vec<FetchedDeviceList>,
        AskedNodes,
        &DirectoryCharter,
    ) -> Result<FetchedAnswers, RecordError> = FetchedAnswers::from_node;
    let _: for<'a> fn(&'a FetchedAnswers) -> &'a AccountId = FetchedAnswers::account_id;
    let _: fn(&FetchedAnswers) -> usize = FetchedAnswers::len;
    let _: fn(&FetchedAnswers) -> bool = FetchedAnswers::is_empty;
    let _: fn(&FetchedAnswers) -> AskedNodes = FetchedAnswers::asked;
    let _: fn(&Session) -> Result<ExportedSessionRecord, SessionRecordError> =
        Session::export_record;
    let _: fn(
        &dyn SessionRecordStore,
        &IdentityPrivateKey,
        &AccountKeys,
        DeviceId,
        RegistrationId,
        &SessionPeer,
        Arc<dyn Clock>,
    ) -> Result<Option<Session>, SessionRecordError> = Session::import_stored;
    let _: fn(&mut Session, &mut dyn SessionRecordStore) -> Result<(), SessionRecordError> =
        Session::commit_record;
    let _: fn(
        &mut Session,
        &IdentityPrivateKey,
        &AccountKeys,
        DeviceId,
        &RemoteDevice,
        &VerifiedDeviceBundle,
        Option<&pigeon_proto::directory::OneTimePrekey>,
    ) -> Result<(), CryptoError> = Session::start_new_state;
    let _: fn(StoredRowReader<'static>, Zeroizing<Vec<u8>>) -> ExportedSessionRecord =
        StoredRowReader::record;
    // Exists only with `test-support` (`tools/dev/product-artifact-check.sh`).
    let _: fn() -> StoredRowReader<'static> = StoredRowReader::for_a_store_double;
    // The table doubles, also only with `test-support`.
    let _: fn(&mut MemorySessions, &SessionRecordAddress, &[u8]) = MemorySessions::plant;
    let _: fn(&MemorySeen, SeenBaseKey) = MemorySeen::commit;
    let _: fn(&MemorySeen) -> bool = MemorySeen::is_empty;
    let _: fn(&MemorySeen) -> usize = MemorySeen::asks;
    let _: fn(&RemoteDevice) -> Result<SessionRecordAddress, CryptoError> =
        SessionRecordAddress::of;
    let _: fn(&SessionRecordAddress) -> &str = SessionRecordAddress::as_str;
    let _: fn(&AccountId, &DeviceAuthPublicKey) -> SessionRecordKeyPrefix =
        SessionRecordKeyPrefix::of;
    let _: fn(&SessionRecordKeyPrefix) -> &str = SessionRecordKeyPrefix::as_str;
    let _: fn(
        &'static IdentityPrivateKey,
        &'static AccountKeys,
        DeviceId,
        RegistrationId,
        &'static dyn SessionRecordStore,
        Arc<dyn Clock>,
    ) -> StoredSessions<'static> = StoredSessions::new;
}

/// ADR 0021 section 2.2: the sealed exits of the mailbox key and the
/// write key.
#[test]
fn every_seed_wrap_function_has_the_documented_signature() {
    // local_protection/seed_wrap.rs (spec 3.4 invariant 2): the persist
    // exit of the seed, and it is encrypted; `open` takes the stored binding.
    let _: fn(&Seed, &RootKey) -> Result<SealedSeed, LocalProtectionError> = SealedSeed::seal;
    let _: fn(&SealedSeed, &RootKey, &[u8; ACCOUNT_ID_LEN]) -> Result<Seed, LocalProtectionError> =
        SealedSeed::open;
    let _: fn(&[u8]) -> Result<SealedSeed, LocalProtectionError> = SealedSeed::from_bytes;
    let _: fn(&SealedSeed) -> [u8; SealedSeed::LEN] = SealedSeed::to_bytes;
    let _: [u8; 93] = [0; SealedSeed::LEN];
}

#[test]
fn every_mailbox_key_wrap_function_has_the_documented_signature() {
    // local_protection/mailbox_key_wrap.rs (ADR 0021 section 2.2): the
    // only exit of the mailbox key (and the second of the write key), and it is
    // encrypted; `open_sealed` takes the mailbox id and public half the tag is bound
    // to and decrypts inside `mailbox_scalar.rs`.
    let _: fn(&MailboxKey, &RootKey) -> Result<WrappedMailboxKey, LocalProtectionError> =
        MailboxKey::wrap;
    let _: fn(
        &RootKey,
        &WrappedMailboxKey,
        &MailboxPublicKey,
    ) -> Result<MailboxKey, LocalProtectionError> = MailboxKey::open_sealed;
    let _: fn(
        &MailboxWriteKey,
        &RootKey,
        &MailboxId,
    ) -> Result<WrappedMailboxWriteKey, LocalProtectionError> = MailboxWriteKey::wrap;
    let _: fn(
        &RootKey,
        &WrappedMailboxWriteKey,
        &MailboxId,
        &MailboxWritePublicKey,
    ) -> Result<MailboxWriteKey, LocalProtectionError> = MailboxWriteKey::open_sealed;
    let _: fn(&[u8]) -> Result<WrappedMailboxKey, LocalProtectionError> =
        WrappedMailboxKey::from_bytes;
    let _: fn(&WrappedMailboxKey) -> [u8; WrappedMailboxKey::LEN] = WrappedMailboxKey::to_bytes;
    let _: fn(&[u8]) -> Result<WrappedMailboxWriteKey, LocalProtectionError> =
        WrappedMailboxWriteKey::from_bytes;
    let _: fn(&WrappedMailboxWriteKey) -> [u8; WrappedMailboxWriteKey::LEN] =
        WrappedMailboxWriteKey::to_bytes;
    let _: fn(
        &ReceivedWriteKey,
        &RootKey,
        &MailboxId,
    ) -> Result<WrappedReceivedWriteKey, LocalProtectionError> = ReceivedWriteKey::wrap;
    let _: fn(
        &RootKey,
        &WrappedReceivedWriteKey,
        &MailboxId,
        &MailboxWritePublicKey,
    ) -> Result<ReceivedWriteKey, LocalProtectionError> = ReceivedWriteKey::open_sealed;
    let _: fn(&[u8]) -> Result<WrappedReceivedWriteKey, LocalProtectionError> =
        WrappedReceivedWriteKey::from_bytes;
    let _: fn(&WrappedReceivedWriteKey) -> [u8; WrappedReceivedWriteKey::LEN] =
        WrappedReceivedWriteKey::to_bytes;
}

/// ADR 0008 sections 2.3 and 2.9: the protection of a verified wrap, and the
/// unauthenticated claim of a stored header; neither converts into the other.
#[test]
fn the_protection_of_a_wrap_has_the_documented_signature() {
    let _: fn(UnlockedKind) -> Protection = UnlockedKind::protection;
    let _: fn(&WrappedRootKey) -> ClaimedProtection = WrappedRootKey::claimed_protection;
    let _: fn(Protection) -> ProtectionLevel = Protection::level;
    let _: fn(Protection) -> UnlockMode = Protection::mode;
    let _: fn(ClaimedProtection) -> ProtectionLevel = ClaimedProtection::level;
    let _: fn(ClaimedProtection) -> UnlockMode = ClaimedProtection::mode;
}

#[test]
fn every_local_protection_function_has_the_documented_signature() {
    let _: fn() -> UpgradeGate = UpgradeGate::new;
    let _: fn(&[u8]) -> Result<WrappedRootKey, LocalProtectionError> = WrappedRootKey::from_bytes;
    let _: fn(&WrappedRootKey) -> Vec<u8> = WrappedRootKey::to_bytes;
    let _: fn(Unlocked, &KeyProtectionCharter) -> (RootKey, Option<WrappedRootKey>) =
        Unlocked::into_parts;
    let _: for<'a> fn(
        &Password,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> = create_password_only;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        RamPolicy,
        &dyn Fn(),
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<Unlocked, LocalProtectionError> = unlock_password_only;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &Password,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<WrappedRootKey, LocalProtectionError> = change_password;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<WrappedRootKey, LocalProtectionError> = reduce_memory_use;
    let _: for<'a> fn(
        &WrappedRootKey,
        &Password,
        &UnlockEnvironment<'a>,
    ) -> Result<WrappedRootKey, LocalProtectionError> = strengthen_now;
    let _: fn(&(dyn MonotonicClock + 'static)) -> Duration = <dyn MonotonicClock>::now;
    // Both re-exported from pigeon-platform with their variants and
    // the platform rule of this build.
    let _: [PasswordRule; 2] = [PasswordRule::Optional, PasswordRule::Mandatory];
    let _: PasswordRule = PasswordRule::CURRENT;
    let _: fn(&WrappedRootKey) -> u8 = WrappedRootKey::factor_kind_id;
    // ADR 0013: the root key hedged with the seed; the health check.
    let _: for<'a> fn(
        &Password,
        &Seed,
        &dyn Clock,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<(RootKey, WrappedRootKey, Protection), LocalProtectionError> =
        create_password_only_with_seed;
    // ADR 0013 row 9: the hedged device key reads the process start time.
    let _: fn(&RootKey, &dyn Clock) -> Result<DeviceAuthKey, CryptoError> =
        DeviceAuthKey::generate_hedged;
    let _: fn() = pigeon_crypto::random::check_generator;
    // self_test.rs (ADR 0001 section 2.15): no argument, no option.
    let _: fn() -> Result<(), pigeon_platform::SelfTestFailed> = pigeon_crypto::self_test::run;
    // local_protection/database_key.rs (spec 3.3)
    let _: fn(&RootKey) -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError> =
        create_database_key;
    let _: fn(&RootKey, &WrappedDatabaseKey) -> Result<DatabaseKey, LocalProtectionError> =
        open_database_key;
    let _: fn(&[u8]) -> Result<WrappedDatabaseKey, LocalProtectionError> =
        WrappedDatabaseKey::from_bytes;
    let _: fn(&WrappedDatabaseKey) -> [u8; WrappedDatabaseKey::LEN] = WrappedDatabaseKey::to_bytes;
    let _: fn(
        &DatabaseKey,
        fn(&str) -> Result<(), LocalProtectionError>,
    ) -> Result<(), LocalProtectionError> = DatabaseKey::with_sqlcipher_key_statement;
    // local_protection/device_key_wrap.rs (spec 3.2): the only exit of
    // the device authentication key, and it is encrypted.
    let _: fn(
        &DeviceAuthKey,
        &RootKey,
        RegistrationId,
    ) -> Result<WrappedDeviceAuthKey, LocalProtectionError> = DeviceAuthKey::wrap;
    let _: fn(&[u8]) -> Result<WrappedDeviceAuthKey, LocalProtectionError> =
        WrappedDeviceAuthKey::from_bytes;
    let _: fn(&WrappedDeviceAuthKey) -> [u8; WrappedDeviceAuthKey::LEN] =
        WrappedDeviceAuthKey::to_bytes;
    // local_protection/prekey_wrap.rs (spec 3.2): the only exit of the
    // private prekeys, and it is encrypted; `open` takes the pair the tag is
    // bound to.
    let _: fn(&PrivatePrekeys, &RootKey) -> Result<Vec<u8>, LocalProtectionError> =
        PrivatePrekeys::seal;
    let _: fn(
        &RootKey,
        &[u8],
        RegistrationId,
        DeviceId,
    ) -> Result<PrivatePrekeys, LocalProtectionError> = PrivatePrekeys::open;
}

#[test]
fn every_history_function_has_the_documented_signature() {
    // history.rs (ADR 0019 sections 2.5 and 2.7): the header is built
    // only through these three entries, each of which checks the floors.
    let _: fn([u8; OBJECT_ID_LEN]) -> HistoryHeader = HistoryHeader::current;
    let _: fn(u8, u8, u8, [u8; OBJECT_ID_LEN]) -> Result<HistoryHeader, HistoryError> =
        HistoryHeader::from_parts;
    let _: fn(&[u8]) -> Result<HistoryHeader, HistoryError> = HistoryHeader::parse;
    let _: fn(&HistoryHeader) -> [u8; HEADER_LEN] = HistoryHeader::to_bytes;
    let _: fn(&HistoryHeader) -> u8 = HistoryHeader::format_version;
    let _: fn(&HistoryHeader) -> u8 = HistoryHeader::cipher_id;
    let _: fn(&HistoryHeader) -> u8 = HistoryHeader::key_version;
    let _: fn(&HistoryHeader) -> &[u8; OBJECT_ID_LEN] = HistoryHeader::object_id;
    // history/open.rs, seal.rs and padded.rs (ADR 0019 sections 2.7, 2.8 and
    // 2.11): the writer takes a `PaddedPlaintext` and nothing else; the reader
    // returns the plaintext in a zeroizing buffer.
    let _: fn(
        &Seed,
        &[u8],
        u32,
        Option<&[u8; OBJECT_ID_LEN]>,
    ) -> Result<Zeroizing<Vec<u8>>, HistoryError> = open_object;
    let _: fn(
        &Seed,
        &HedgeKey,
        &dyn Clock,
        &PaddedPlaintext,
        u32,
    ) -> Result<Vec<u8>, HistoryError> = seal_object;
    let _: fn(&PaddedPlaintext) -> usize = PaddedPlaintext::len;
    let _: fn(&PaddedPlaintext) -> bool = PaddedPlaintext::is_empty;
}

/// ADR 0013 row 31: the fresh bytes of a plain ratchet padded plaintext (ADR
/// 0011 section 2.6, padding version 2), drawn per call.
#[test]
fn the_padding_fresh_bytes_have_the_documented_signature() {
    let _: fn() -> pigeon_crypto::random::padding_fresh::PaddingFreshBytes =
        pigeon_crypto::random::padding_fresh::padding_fresh_bytes;
    let _: fn(
        &pigeon_crypto::random::padding_fresh::PaddingFreshBytes,
    ) -> &[u8; pigeon_crypto::random::padding_fresh::PADDING_FRESH_BYTES] =
        pigeon_crypto::random::padding_fresh::PaddingFreshBytes::as_bytes;
    assert_eq!(
        pigeon_crypto::random::padding_fresh::PADDING_FRESH_BYTES,
        11
    );
}

/// ADR 0013 row 35: the id of a queued copy is 16 bytes drawn per call from the
/// operating system, with no argument.
#[test]
fn the_message_id_draw_has_the_documented_signature() {
    let _: fn() -> [u8; pigeon_crypto::random::message_id::MESSAGE_ID_LEN] =
        pigeon_crypto::random::message_id::message_id_bytes;
    assert_eq!(pigeon_crypto::random::message_id::MESSAGE_ID_LEN, 16);
}

/// ADR 0013 row 46: the id of a history row is 16 bytes drawn per call from the
/// operating system, with no argument.
#[test]
fn the_history_row_id_draw_has_the_documented_signature() {
    let _: fn() -> [u8; pigeon_crypto::random::history_row_id::HISTORY_ROW_ID_LEN] =
        pigeon_crypto::random::history_row_id::history_row_id_bytes;
    assert_eq!(
        pigeon_crypto::random::history_row_id::HISTORY_ROW_ID_LEN,
        16
    );
}

/// ADR 0013 rows 32 to 34 and 36: the bounded uniform draw takes a closed use, a
/// non-zero bound, the root key and the clock port, and no generator.
#[test]
fn the_uniform_draw_has_the_documented_signature() {
    let _: fn(
        pigeon_crypto::random::uniform::UniformUse,
        std::num::NonZeroU64,
        &RootKey,
        &dyn Clock,
    ) -> Result<u64, CryptoError> = pigeon_crypto::random::uniform::uniform_below;
}

/// ADR 0012 section 2.8: the ML-DSA-87 identity key and the dual
/// signatures. No `ml_dsa` type appears in any of these signatures.
#[test]
fn every_hybrid_signature_function_has_the_documented_signature() {
    let _: fn(&Seed) -> Result<IdentityPqKey, CryptoError> = Seed::identity_pq;
    let _: fn(&IdentityPqKey) -> Result<IdentityPqPublicKey, CryptoError> =
        IdentityPqKey::public_key;
    let _: fn(&[u8]) -> Result<IdentityPqPublicKey, CryptoError> = IdentityPqPublicKey::from_bytes;
    let _: for<'a> fn(&'a IdentityPqPublicKey) -> &'a [u8; PQ_PUBLIC_KEY_LEN] =
        IdentityPqPublicKey::as_bytes;
    let _: fn(&[u8], &[u8]) -> Result<DualSignature, CryptoError> = DualSignature::from_parts;
    let _: for<'a> fn(&'a DualSignature) -> &'a [u8; CLASSICAL_SIGNATURE_LEN] =
        DualSignature::classical;
    let _: for<'a> fn(&'a DualSignature) -> &'a [u8; PQ_SIGNATURE_LEN] =
        DualSignature::post_quantum;
    let _: fn(
        &IdentityPrivateKey,
        &IdentityPqKey,
        SigningDomain<Identity>,
        &[u8],
    ) -> Result<DualSignature, CryptoError> = dual_sign;
    let _: fn(
        &IdentityPublicKey,
        &IdentityPqPublicKey,
        Option<&IdentityPqPublicKey>,
        SigningDomain<Identity>,
        &[u8],
        &DualSignature,
    ) -> Result<(), CryptoError> = dual_verify;
    assert_eq!(PQ_PUBLIC_KEY_LEN, 2592);
    assert_eq!(PQ_SIGNATURE_LEN, 4627);
    assert_eq!(CLASSICAL_SIGNATURE_LEN, 64);
}

/// The test mothers, which exist only with
/// `test-support` (`tools/dev/product-artifact-check.sh`). They hand out the
/// fixed test seeds as bytes, as product-parsed `Seed` values and as the
/// `AccountKeys` of the product signer, nothing else: no key bytes
/// in, no new type out.
#[test]
fn every_mother_has_the_documented_signature() {
    use pigeon_crypto::mothers;

    let _: fn() -> &'static [u8; 64] = mothers::provisioning_a;
    let _: fn() -> &'static [u8; 64] = mothers::provisioning_b;
    let _: fn() -> &'static [u8; 64] = mothers::provisioning_c;
    let _: fn() -> &'static [u8; 64] = mothers::provisioning_d;
    let _: fn() -> &'static [u8; 64] = mothers::provisioning_e;
    let _: fn() -> Result<Seed, SeedError> = mothers::seed_a;
    let _: fn() -> Result<Seed, SeedError> = mothers::seed_b;
    let _: fn() -> Result<Seed, SeedError> = mothers::seed_c;
    let _: fn() -> Result<Seed, SeedError> = mothers::seed_d;
    let _: fn() -> Result<Seed, SeedError> = mothers::seed_e;
    let _: fn() -> Result<AccountKeys, RecordError> = mothers::account_keys_a;
    let _: fn() -> Result<AccountKeys, RecordError> = mothers::account_keys_b;
    let _: fn() -> Result<AccountKeys, RecordError> = mothers::account_keys_c;
    let _: fn() -> Result<AccountKeys, RecordError> = mothers::account_keys_d;
    let _: fn() -> Result<AccountKeys, RecordError> = mothers::account_keys_e;
}

/// The test-only signers of a record with a foreign PQ key (ADR 0012 section
/// 2.8), which exist only with `test-support`: mode (a), the conflict record
/// under the victim's account, and mode (b), the shared-classical-key account.
#[test]
fn every_conflicting_signer_function_has_the_documented_signature() {
    use pigeon_proto::identity_records::NetworkId;

    let _: fn(
        &IdentityPrivateKey,
        &AccountKeys,
        &IdentityPqKey,
        u64,
        Vec<NetworkId>,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::conflicting_identity_doc_for_tests;
    let _: fn(
        &IdentityPrivateKey,
        &AccountKeys,
        &IdentityPqKey,
        u64,
        &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::conflicting_device_list_for_tests;
    let _: fn(
        &IdentityPrivateKey,
        &IdentityPqKey,
        u64,
        Vec<NetworkId>,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::shared_classical_key_identity_doc_for_tests;
    let _: fn(
        &IdentityPrivateKey,
        &IdentityPqKey,
        u64,
        &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::shared_classical_key_device_list_for_tests;
}

/// The record signer methods. The signer's lifetime belongs to its `impl`, so
/// it is bound once per instantiation rather than for every lifetime.
fn record_signer_methods<'keys>(_: PhantomData<&'keys ()>) {
    use pigeon_proto::identity_records::NetworkId;

    let _: fn(
        &'keys IdentityPrivateKey,
        &'keys IdentityPqKey,
    ) -> Result<RecordSigner<'keys>, RecordError> = RecordSigner::<'keys>::new;
    let _: for<'a> fn(&'a RecordSigner<'keys>) -> &'a AccountKeys = RecordSigner::<'keys>::keys;
    let _: fn(
        &RecordSigner<'keys>,
        u64,
        Vec<NetworkId>,
        Option<&VerifiedIdentityDoc>,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::<'keys>::identity_doc;
    let _: fn(
        &RecordSigner<'keys>,
        CreationWitness,
        DeviceId,
        &DeviceAuthPublicKey,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::<'keys>::first_device_list;
    let _: fn(
        &RecordSigner<'keys>,
        u64,
        ProfileContent,
        Option<&VerifiedProfile>,
    ) -> Result<Vec<u8>, RecordError> = RecordSigner::<'keys>::profile;
}

/// The dual-signed identity records. The record values are
/// `pigeon-proto` types; no `ml_dsa` or libsignal type appears.
#[test]
fn every_identity_record_function_has_the_documented_signature() {
    use pigeon_proto::identity_records::{ImageFormat, ImageReference, NetworkId, RecordExtras};

    record_signer_methods(PhantomData);
    let _: fn(u64, Option<u64>) -> Result<(), RecordError> = check_newer;
    let _: for<'a> fn(&'a AccountKeys) -> &'a AccountId = AccountKeys::account_id;
    let _: for<'a> fn(&'a AccountKeys) -> &'a IdentityPublicKey = AccountKeys::identity_public_key;
    let _: for<'a> fn(&'a AccountKeys) -> &'a IdentityPqPublicKey =
        AccountKeys::identity_pq_public_key;
    let _: fn(
        &[u8],
        &AccountId,
        Option<&IdentityPqPublicKey>,
        Option<u64>,
    ) -> Result<VerifiedIdentityDoc, RecordError> = VerifiedIdentityDoc::verify;
    let _: for<'a> fn(&'a VerifiedIdentityDoc) -> &'a AccountKeys = VerifiedIdentityDoc::keys;
    let _: fn(&VerifiedIdentityDoc) -> u64 = VerifiedIdentityDoc::version;
    let _: for<'a> fn(&'a VerifiedIdentityDoc) -> &'a [NetworkId] =
        VerifiedIdentityDoc::network_ids;
    let _: for<'a> fn(&'a VerifiedIdentityDoc) -> &'a RecordExtras = VerifiedIdentityDoc::extras;
    let _: fn(
        &[u8],
        &AccountKeys,
        Option<&VerifiedDeviceList>,
    ) -> Result<VerifiedDeviceList, RecordError> = VerifiedDeviceList::verify;
    let _: fn(&[u8], &AccountKeys, &VerifiedDeviceList) -> Result<StaleListOutcome, RecordError> =
        VerifiedDeviceList::learn_from_stale;
    let _: fn(&VerifiedDeviceList, &StoredRevocations) -> Result<VerifiedDeviceList, RecordError> =
        VerifiedDeviceList::with_trusted_revocations;
    let _: fn(&VerifiedDeviceList, &StoredReloadState) -> Result<VerifiedDeviceList, RecordError> =
        VerifiedDeviceList::restricted_to_allowed_pairs;
    let _: for<'a> fn(&'a VerifiedDeviceList) -> &'a AccountId = VerifiedDeviceList::account_id;
    let _: fn(&VerifiedDeviceList) -> u64 = VerifiedDeviceList::version;
    let _: for<'a> fn(&'a VerifiedDeviceList) -> &'a DeviceSet = VerifiedDeviceList::devices;
    let _: for<'a> fn(&'a VerifiedDeviceList) -> &'a RecordExtras = VerifiedDeviceList::extras;
    let _: fn(&VerifiedDeviceList, &VerifiedDeviceList) -> Result<(DeviceSet, u64), RecordError> =
        VerifiedDeviceList::merge;
    let _: fn(&VerifiedDeviceList, DeviceId) -> Option<RemoteDevice> =
        VerifiedDeviceList::active_device;
    let _: fn(&VerifiedDeviceList) -> usize = VerifiedDeviceList::held_entry_count;
    let _: fn(&VerifiedDeviceList, &VerifiedDeviceList) -> Result<ReloadPairs, RecordError> =
        VerifiedDeviceList::reload_pairs;
    let _: fn(&VerifiedDeviceList, &VerifiedDeviceList) -> bool =
        VerifiedDeviceList::admits_no_more_than;
    let _: for<'a> fn(&'a ReloadPairs) -> &'a [(DeviceId, DeviceAuthPublicKey)] =
        ReloadPairs::allowed;
    let _: for<'a> fn(&'a ReloadPairs) -> &'a [(DeviceId, DeviceAuthPublicKey)] =
        ReloadPairs::pinned;
    let _: for<'a> fn(&'a StoredCheckpoint) -> u64 = StoredCheckpoint::floor;
    let _: fn(&StoredCheckpoint) -> u32 = StoredCheckpoint::compacted_count;
    let _: fn(&StoredCheckpoint, &DeviceAuthPublicKey) -> Option<u64> = StoredCheckpoint::added_at;
    let _: fn(
        &AccountId,
        Vec<(DeviceId, DeviceAuthPublicKey)>,
        &StoreCharter,
    ) -> Result<StoredRevocations, RecordError> = StoredRevocations::from_store;
    let _: for<'a> fn(&'a StoredRevocations) -> &'a AccountId = StoredRevocations::account_id;
    let _: for<'a> fn(&'a StoredRevocations) -> &'a [(DeviceId, DeviceAuthPublicKey)] =
        StoredRevocations::entries;
    let _: fn(
        &AccountId,
        Vec<(DeviceId, DeviceAuthPublicKey)>,
        Option<(
            Vec<(DeviceId, DeviceAuthPublicKey)>,
            Vec<(DeviceId, DeviceAuthPublicKey)>,
        )>,
        u64,
        u32,
        Vec<(DeviceAuthPublicKey, u64)>,
        &StoreCharter,
    ) -> Result<StoredReloadState, RecordError> = StoredReloadState::from_store;
    let _: fn(&AccountId, &StoreCharter) -> StoredReloadState = StoredReloadState::empty;
    let _: for<'a> fn(&'a StoredReloadState) -> &'a AccountId = StoredReloadState::account_id;
    let _: for<'a> fn(&'a StoredReloadState) -> &'a StoredRevocations =
        StoredReloadState::revocations;
    let _: for<'a> fn(&'a StoredReloadState) -> Option<&'a ReloadPairs> = StoredReloadState::guard;
    let _: for<'a> fn(&'a StoredReloadState) -> &'a StoredCheckpoint =
        StoredReloadState::checkpoint;
    let _: fn(&StoredReloadState, &VerifiedDeviceList) -> bool = StoredReloadState::is_carried_by;
    let _: fn(&VerifiedDeviceList, &VerifiedDeviceList) -> Result<StoredReloadState, RecordError> =
        VerifiedDeviceList::reload_state;
    let _: for<'a> fn(&'a RemoteDevice) -> &'a AccountId = RemoteDevice::account_id;
    let _: fn(&RemoteDevice) -> DeviceId = RemoteDevice::device_id;
    let _: for<'a> fn(&'a RemoteDevice) -> &'a DeviceAuthPublicKey = RemoteDevice::key;
    let _: fn() -> DeviceSet = DeviceSet::new;
    let _: fn(&mut DeviceSet, DeviceId, DeviceAuthPublicKey) -> Result<(), RecordError> =
        DeviceSet::add;
    let _: fn(&mut DeviceSet, &DeviceAuthPublicKey) -> Result<(), RecordError> = DeviceSet::revoke;
    let _: fn(&DeviceSet, &DeviceSet) -> Result<DeviceSet, RecordError> = DeviceSet::merge;
    let _: fn(&DeviceSet, &DeviceAuthPublicKey) -> Option<DeviceStatus> = DeviceSet::status;
    let _: fn(&DeviceSet, DeviceId) -> Option<DeviceAuthPublicKey> = DeviceSet::active_key;
    let _: fn(&DeviceSet) -> Vec<(DeviceId, DeviceAuthPublicKey)> = DeviceSet::active;
    let _: fn(&DeviceSet) -> Vec<DeviceAuthPublicKey> = DeviceSet::revoked;
    let _: fn(&[u8], &AccountKeys, Option<u64>) -> Result<VerifiedProfile, RecordError> =
        VerifiedProfile::verify;
    let _: for<'a> fn(&'a VerifiedProfile) -> &'a AccountId = VerifiedProfile::account_id;
    let _: fn(&VerifiedProfile) -> u64 = VerifiedProfile::version;
    let _: for<'a> fn(&'a VerifiedProfile) -> &'a ProfileContent = VerifiedProfile::content;
    let _: for<'a> fn(&'a VerifiedProfile) -> &'a RecordExtras = VerifiedProfile::extras;
    let _: fn(ImageFormat, u16, u16, &[u8]) -> Result<ImageReference, RecordError> =
        image_reference;
    let _: fn(&ImageReference, &[u8]) -> bool = original_matches;
}

/// The proof of an identity conflict (ADR 0012 section 2.8): no accessor
/// yields a key to verify with or to pin.
#[test]
fn every_identity_conflict_function_has_the_documented_signature() {
    let _: fn(&[u8], &AccountKeys) -> Result<IdentityConflict, IdentityConflictError> =
        IdentityConflict::prove;
    let _: for<'a> fn(&'a IdentityConflict) -> &'a AccountId = IdentityConflict::account_id;
    let _: fn(&IdentityConflict) -> u64 = IdentityConflict::version;
    let _: for<'a> fn(&'a IdentityConflict) -> &'a [u8; PQ_PUBLIC_KEY_LEN] =
        IdentityConflict::conflicting_pq_key_bytes;
}

/// ADR 0014: the device bundle, the one-time prekey batch and the
/// node's `DeviceList` join. The message values are `pigeon-proto` types; no
/// libsignal type appears.
#[test]
fn every_directory_function_has_the_documented_signature() {
    use pigeon_proto::directory::{DeviceBundle, OneTimePrekey, PrekeyBatch};

    // The batch content's fields: the account is borrowed, the keys are moved in.
    fn content_fields<'keys>(content: PrekeyBatchContent<'keys>) {
        let PrekeyBatchContent::<'keys> {
            account_id,
            device_id,
            sequence,
            one_time_prekeys,
        } = content;
        let _: (&'keys AccountId, DeviceId, u64, Vec<OneTimePrekey>) =
            (account_id, device_id, sequence, one_time_prekeys);
    }
    let _ = content_fields;

    // device_bundle.rs
    let _: fn(
        &DeviceAuthKey,
        &AccountKeys,
        u64,
        &PublicBundle,
    ) -> Result<DeviceBundle, DirectoryError> = sign_device_bundle;
    let _: fn(
        &DeviceBundle,
        &AccountKeys,
        &RemoteDevice,
    ) -> Result<VerifiedDeviceBundle, DirectoryError> = VerifiedDeviceBundle::verify;
    let _: for<'a> fn(&'a VerifiedDeviceBundle) -> &'a RemoteDevice = VerifiedDeviceBundle::device;
    let _: fn(&VerifiedDeviceBundle) -> u64 = VerifiedDeviceBundle::version;
    let _: fn(
        &VerifiedDeviceBundle,
        Option<&OneTimePrekey>,
    ) -> Result<PublicBundle, DirectoryError> = VerifiedDeviceBundle::public_bundle;
    // prekey_batch.rs
    let _: fn(
        usize,
        &dyn Fn(u32) -> bool,
    ) -> Result<(Vec<OneTimePrekey>, PrivateOneTimePrekeys), DirectoryError> =
        generate_one_time_prekeys;
    let _: fn(
        &DeviceAuthKey,
        &[u8],
        PrekeyBatchContent<'_>,
    ) -> Result<PrekeyBatch, DirectoryError> = sign_prekey_batch;
    let _: fn(&PrekeyBatch, &[u8], &RemoteDevice) -> Result<SignedPrekeyBatch, DirectoryError> =
        VerifiedPrekeyBatch::verify_signature;
    let _: for<'a> fn(&'a SignedPrekeyBatch) -> &'a RemoteDevice = SignedPrekeyBatch::device;
    let _: fn(&SignedPrekeyBatch) -> u64 = SignedPrekeyBatch::sequence;
    let _: for<'a> fn(&'a SignedPrekeyBatch) -> &'a [u8; 32] = SignedPrekeyBatch::body_digest;
    let _: fn(SignedPrekeyBatch) -> Result<VerifiedPrekeyBatch, DirectoryError> =
        SignedPrekeyBatch::check_key_forms;
    let _: for<'a> fn(&'a VerifiedPrekeyBatch) -> &'a RemoteDevice = VerifiedPrekeyBatch::device;
    let _: fn(&VerifiedPrekeyBatch) -> u64 = VerifiedPrekeyBatch::sequence;
    let _: for<'a> fn(&'a VerifiedPrekeyBatch) -> &'a [OneTimePrekey] =
        VerifiedPrekeyBatch::one_time_prekeys;
    let _: for<'a> fn(&'a VerifiedPrekeyBatch) -> &'a [u8; 32] = VerifiedPrekeyBatch::body_digest;
    // identity_records/device_join.rs
    let _: fn(&[u8], &AccountKeys, Option<&DeviceListJoin>) -> Result<AcceptOutcome, RecordError> =
        DeviceListJoin::accept;
    let _: fn(&[u8], &AccountKeys, &DeviceListJoin) -> Result<StaleOutcome, RecordError> =
        DeviceListJoin::learn_from_stale;
    let _: for<'a> fn(&'a DeviceListJoin) -> &'a AccountId = DeviceListJoin::account_id;
    let _: fn(&DeviceListJoin) -> u64 = DeviceListJoin::version;
    let _: for<'a> fn(&'a DeviceListJoin) -> &'a DeviceSet = DeviceListJoin::devices;
    let _: fn(&DeviceListJoin, DeviceId) -> Option<RemoteDevice> = DeviceListJoin::active_device;
    let _: fn(&DeviceListJoin, &DeviceListJoin) -> Vec<(DeviceId, DeviceAuthPublicKey)> =
        DeviceListJoin::no_longer_active;
    let _: fn(&DeviceListJoin) -> Vec<u8> = DeviceListJoin::to_bytes;
    let _: fn(&[u8], &AccountId) -> Result<DeviceListJoin, RecordError> =
        DeviceListJoin::from_bytes;
    // identity_records/device_join/stand_in.rs: the only operation
    // returns `()`, never a key, a holder or a join.
    let _: fn() -> Result<StandInDeviceJoin, RecordError> = StandInDeviceJoin::typical;
    let _: fn(usize) -> Result<StandInDeviceJoin, RecordError> = StandInDeviceJoin::new;
    let _: fn(&StandInDeviceJoin, DeviceId) -> Result<(), RecordError> =
        StandInDeviceJoin::decode_and_look_up;
}

/// ADR 0021 sections 2.1, 2.3, 2.9: the mailbox keys, the mailbox
/// id and the registration record.
#[test]
fn every_mailbox_function_has_the_documented_signature() {
    // mailbox_key.rs
    // Hedged only (the root key, no `Option`); OS-only keys are the
    // stand-ins of `mailbox_stand_in`, reached from outside only as public
    // results.
    let _: fn(&RootKey, &dyn Clock) -> Result<MailboxKey, CryptoError> = MailboxKey::generate;
    let _: fn() -> Result<MailboxKey, CryptoError> = MailboxKey::generate_for_tests;
    let _: fn(
        &MailboxKey,
        SigningDomain<signing_domain::MailboxKey>,
        &[u8],
    ) -> Result<MailboxSignature, CryptoError> = MailboxKey::sign_for_tests;
    let _: fn(
        &MailboxWriteKey,
        SigningDomain<signing_domain::MailboxWriteKey>,
        &[u8],
    ) -> Result<MailboxSignature, CryptoError> = MailboxWriteKey::sign_for_tests;
    let _: fn() -> Result<MailboxPublicKey, CryptoError> = MailboxPublicKey::stand_in;
    let _: fn(&MailboxKey) -> Result<MailboxPublicKey, CryptoError> = MailboxKey::public_key;
    let _: fn(&[u8]) -> Result<MailboxPublicKey, IdentityKeyError> =
        MailboxPublicKey::from_serialized;
    let _: fn(&MailboxPublicKey) -> [u8; 33] = MailboxPublicKey::serialize;
    let _: fn(&MailboxPublicKey) -> MailboxId = MailboxPublicKey::mailbox_id;
    let _: fn(&[u8]) -> Result<MailboxId, IdentityKeyError> = mailbox_id_of;
    let _: fn(&[u8]) -> Result<MailboxSignature, CryptoError> = MailboxSignature::from_bytes;
    let _: for<'a> fn(&'a MailboxSignature) -> &'a [u8; MAILBOX_SIGNATURE_LEN] =
        MailboxSignature::as_bytes;
    // mailbox_write_key.rs
    let _: fn(&RootKey, &dyn Clock) -> Result<MailboxWriteKey, CryptoError> =
        MailboxWriteKey::generate;
    let _: fn() -> Result<MailboxWriteKey, CryptoError> = MailboxWriteKey::generate_for_tests;
    let _: fn() -> Result<MailboxWritePublicKey, CryptoError> = MailboxWritePublicKey::stand_in;
    let _: fn(&MailboxWriteKey) -> Result<MailboxWritePublicKey, CryptoError> =
        MailboxWriteKey::public_key;
    let _: fn(&ReceivedWriteKey) -> Result<MailboxWritePublicKey, CryptoError> =
        ReceivedWriteKey::public_key;
    let _: fn(&[u8]) -> Result<MailboxWritePublicKey, IdentityKeyError> =
        MailboxWritePublicKey::from_serialized;
    let _: fn(&MailboxWritePublicKey) -> [u8; 33] = MailboxWritePublicKey::serialize;
    // mailbox_registration.rs
    let _: fn(
        &MailboxKey,
        u64,
        &MailboxWritePublicKey,
    ) -> Result<MailboxRegistration, MailboxRegistrationError> = MailboxRegistration::sign;
    let _: fn() -> Result<MailboxRegistration, MailboxRegistrationError> =
        MailboxRegistration::stand_in;
    let _: fn(&[u8], u64, &[u8], &[u8]) -> Result<MailboxRegistration, MailboxRegistrationError> =
        MailboxRegistration::from_parts;
    let _: for<'a, 'b> fn(
        &'a MailboxRegistration,
        &'b VersionFloor<'b>,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> = MailboxRegistration::verify;
    let _: fn(
        &MailboxRegistration,
    ) -> Result<VerifiedMailboxRegistration, MailboxRegistrationError> =
        MailboxRegistration::verify_signature;
    let _: for<'a> fn(&'a VerifiedMailboxRegistration) -> &'a MailboxRegistration =
        VerifiedMailboxRegistration::record;
    let _: for<'a, 'b> fn(
        &'a VerifiedMailboxRegistration,
        &'b VersionFloor<'b>,
    ) -> Result<RegistrationOutcome, MailboxRegistrationError> =
        VerifiedMailboxRegistration::check_floor;
    let _: fn(&MailboxRegistration) -> MailboxId = MailboxRegistration::mailbox_id;
    let _: for<'a> fn(&'a MailboxRegistration) -> &'a MailboxPublicKey =
        MailboxRegistration::mailbox_public_key;
    let _: fn(&MailboxRegistration) -> u64 = MailboxRegistration::version;
    let _: for<'a> fn(&'a MailboxRegistration) -> &'a MailboxWritePublicKey =
        MailboxRegistration::write_public_key;
    let _: for<'a> fn(&'a MailboxRegistration) -> &'a MailboxSignature =
        MailboxRegistration::signature;
    let _: fn(&MailboxRegistration) -> [u8; REGISTRATION_FIELDS_LEN] =
        MailboxRegistration::signed_fields;
    let _: fn(&MailboxRegistration) -> [u8; REGISTRATION_CONTENT_LEN] =
        MailboxRegistration::content_bytes;
    assert_eq!(MAILBOX_SIGNATURE_LEN, 64);
    assert_eq!(
        MAILBOX_KEYS_DOMAIN.as_bytes().len() + REGISTRATION_FIELDS_LEN,
        96
    );
    assert_eq!(REGISTRATION_CONTENT_LEN, 138);
}

/// `pigeon_crypto::clock::Clock` is a re-export, so its signature lives in
/// `pigeon-platform` and the inventory only lists the `use` line (ADR 0004
/// section 4). This binds both: the coercions below compile in both directions
/// only if the two paths name the same trait, and the method keeps its signature.
#[test]
fn the_clock_is_the_platform_trait_with_the_documented_signature() {
    fn into_crypto(clock: &dyn pigeon_platform::clock::Clock) -> &dyn Clock {
        clock
    }
    fn into_platform(clock: &dyn Clock) -> &dyn pigeon_platform::clock::Clock {
        clock
    }
    // `Session` keeps the clock behind an `Arc` shared across threads.
    fn assert_shareable<T: Send + Sync + ?Sized>() {}

    let _: fn(&dyn pigeon_platform::clock::Clock) -> &dyn Clock = into_crypto;
    let _: fn(&dyn Clock) -> &dyn pigeon_platform::clock::Clock = into_platform;
    let _: fn(&(dyn Clock + 'static)) -> SystemTime = <dyn Clock>::now;
    assert_shareable::<dyn Clock>();
}

/// `DeviceId`, its error, `ACCOUNT_ID_LEN` and the work counts are re-exports of
/// `pigeon-crypto-base` (ADR 0004 section 3): one item under both paths, and a refused
/// device id is `CryptoError::InvalidDeviceId` after the conversion that `?` applies.
#[test]
fn the_device_id_the_account_id_length_and_the_work_counts_are_the_base_items() {
    let _: fn(pigeon_crypto_base::device::DeviceId) -> DeviceId = |id| id;
    let _: fn(pigeon_crypto_base::error::BaseError) -> pigeon_crypto::error::BaseError =
        |error| error;
    assert_eq!(ACCOUNT_ID_LEN, pigeon_crypto_base::account::ACCOUNT_ID_LEN);
    let _: fn(pigeon_crypto_base::work_count::WorkCounts) -> WorkCounts = |counts| counts;
    let (_, _): (fn() -> WorkCounts, fn()) = (work_count::take, work_count::reset);
    assert_eq!(NO_WORK, WorkCounts::default());
    let refused = DeviceId::new(0).map_err(CryptoError::from);
    assert_eq!(refused, Err(CryptoError::InvalidDeviceId));
}

#[test]
fn the_public_limits_have_the_documented_values() {
    // Spec 4.5: the largest mailbox blob is 256 KiB; the plaintext limit is that
    // minus the overhead reserve (framing + libsignal + padding header).
    assert_eq!(CIPHERTEXT_OVERHEAD_BYTES, 4_096);
    assert_eq!(MAX_PLAINTEXT_BYTES, 256 * 1024 - CIPHERTEXT_OVERHEAD_BYTES);
    assert_eq!(MAX_PLAINTEXT_BYTES, 258_048);
    assert_eq!(MAX_CIPHERTEXT_BYTES, 256 * 1024);
    assert_eq!(SIGNATURE_LEN, 64);
    assert_eq!(ACCOUNT_ID_LEN, 32);
    // ADR 0014 section 2.6 rule 4: one-time prekey ids are 1..=0xFFFFFF.
    assert_eq!(MAX_PREKEY_ID, 0x00FF_FFFF);
    // ADR 0014 section 2.8 / spec section 4.5: 100 one-time prekeys per device.
    assert_eq!(MAX_HELD_ONE_TIME_PREKEYS, 100);
    // ADR 0001 section 2.14 row "Seed confirmation": 16 display groups of 4
    // characters.
    assert_eq!(GROUP_COUNT, 16);
    assert_eq!(GROUP_LEN, 4);
    // ADR 0002 section 2.5: unlock budget 250 to 3000 ms, default 1000 ms.
    assert_eq!(UnlockBudget::MIN, Duration::from_millis(250));
    assert_eq!(UnlockBudget::MAX, Duration::from_millis(3000));
    assert_eq!(UnlockBudget::DEFAULT.get(), Duration::from_millis(1000));
    // The longest wrap: 4-byte preamble, 30-byte KDF header, 12-byte nonce,
    // 32-byte sealed root key and 16-byte tag.
    assert_eq!(WrappedRootKey::MAX_LEN, 94);
    // version, 12-byte nonce, 32-byte sealed database key, 16-byte tag.
    assert_eq!(WrappedDatabaseKey::LEN, 61);
    // ADR 0019 sections 2.4, 2.5 and 2.9: 3 version bytes and a 32-byte object
    // id; the writer writes version 1 of each field.
    assert_eq!(HEADER_LEN, 35);
    assert_eq!(OBJECT_ID_LEN, 32);
    assert_eq!((FORMAT_VERSION, CIPHER_ID, KEY_VERSION), (1, 1, 1));
}

/// ADR 0025 sections 2.1 to 2.4, 2.6.2, 2.6.5, 2.8.1: the
/// temporary identity, the linking bundle and its witnesses, the close proof
/// and the verified linking target.
#[test]
fn every_linking_bundle_function_has_the_documented_signature() {
    // temporary.rs
    let _: fn(&dyn Clock) -> Result<TemporaryIdentity, LinkingBundleError> =
        TemporaryIdentity::generate;
    let _: fn(&TemporaryIdentity) -> LinkingTemporaryId = TemporaryIdentity::temporary_id;
    // temporary_id.rs
    let _: fn(&IdentityPublicKey) -> LinkingTemporaryId = LinkingTemporaryId::of;
    let _: for<'a> fn(&'a LinkingTemporaryId) -> &'a [u8; LINKING_TEMPORARY_ID_LEN] =
        LinkingTemporaryId::as_bytes;
    assert_eq!(LINKING_TEMPORARY_ID_LEN, 32);
    let _: for<'a> fn(&'a TemporaryIdentity) -> &'a IdentityPublicKey =
        TemporaryIdentity::identity_public_key;
    let _: for<'a> fn(&'a TemporaryIdentity) -> &'a DeviceAuthPublicKey =
        TemporaryIdentity::device_auth_public_key;
    let _: fn(
        &TemporaryIdentity,
        &[u8],
        &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> = TemporaryIdentity::sign_intro_read;
    let _: fn(&TemporaryIdentity) -> RegistrationId = TemporaryIdentity::registration_id;
    let _: fn(&TemporaryIdentity) -> u32 = TemporaryIdentity::signed_prekey_id;
    let _: fn(&TemporaryIdentity) -> u32 = TemporaryIdentity::kyber_prekey_id;
    let _: fn(&TemporaryIdentity, &[u8]) -> bool = TemporaryIdentity::nonce_matches;
    let _: fn(&TemporaryIdentity, fn(&[u8; LINKING_NONCE_BYTES]) -> u8) -> u8 =
        TemporaryIdentity::with_nonce::<u8>;
    let _: fn(
        &TemporaryIdentity,
        &[u8],
        &ChallengeNonce,
    ) -> Result<LinkingCloseProof, MailboxProofError> = TemporaryIdentity::sign_linking_close;
    let _: fn(&TemporaryIdentity, u64) -> Result<VerifiedLinkingBundle, LinkingBundleError> =
        sign_linking_bundle;
    // bundle.rs: a parsed bundle is not a witness.
    let _: fn(&[u8]) -> Result<LinkingBundle, LinkingBundleError> = LinkingBundle::parse;
    let _: fn(&LinkingBundle) -> &[u8; 1881] = LinkingBundle::as_bytes;
    let _: fn(&LinkingBundle) -> u64 = LinkingBundle::created_at_ms;
    let _: fn(&LinkingBundle) -> LinkingFingerprint = LinkingBundle::fingerprint;
    let _: fn(LinkingBundle) -> Result<CanonicalLinkingBundle, LinkingBundleError> =
        LinkingBundle::check_keys;
    // fingerprint.rs
    let _: fn(&[u8]) -> Result<LinkingFingerprint, LinkingBundleError> =
        LinkingFingerprint::from_bytes;
    let _: fn(&LinkingFingerprint) -> &[u8; LINKING_FINGERPRINT_BYTES] =
        LinkingFingerprint::as_bytes;
    // verified.rs: the only constructors of the witness.
    let _: fn(CanonicalLinkingBundle) -> Result<VerifiedLinkingBundle, LinkingBundleError> =
        CanonicalLinkingBundle::verify;
    let _: fn(LinkingBundle) -> Result<VerifiedLinkingBundle, LinkingBundleError> =
        VerifiedLinkingBundle::verify;
    let _: fn(
        LinkingBundle,
        &[u8; 32],
        &LinkingFingerprint,
    ) -> Result<VerifiedLinkingBundle, LinkingBundleError> = VerifiedLinkingBundle::verify_for_code;
    let _: for<'a> fn(&'a CanonicalLinkingBundle) -> &'a LinkingTemporaryId =
        CanonicalLinkingBundle::temporary_id;
    let _: for<'a> fn(&'a VerifiedLinkingBundle) -> &'a LinkingTemporaryId =
        VerifiedLinkingBundle::temporary_id;
    let _: for<'a> fn(&'a VerifiedLinkingTarget) -> &'a LinkingTemporaryId =
        VerifiedLinkingTarget::temporary_id;
    let _: fn(&VerifiedLinkingBundle) -> DeviceId = VerifiedLinkingBundle::device_id;
    let _: fn(&VerifiedLinkingBundle) -> IntroQueueKey = VerifiedLinkingBundle::intro_queue_key;
    let _: fn(&VerifiedLinkingBundle) -> LinkingBundleBytes = VerifiedLinkingBundle::to_wire;
    let _: fn(&VerifiedLinkingBundle) -> LinkingFingerprint = VerifiedLinkingBundle::fingerprint;
    let _: u8 = LINKING_DEVICE_ID;
    // close_proof.rs
    let _: fn(&[u8]) -> Result<LinkingCloseProof, MailboxProofError> =
        LinkingCloseProof::from_bytes;
    let _: fn(
        &LinkingCloseProof,
        &VerifiedLinkingBundle,
        &[u8],
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = LinkingCloseProof::verify;
    // target.rs: the only constructor takes the witness.
    let _: fn(&VerifiedLinkingBundle) -> Result<VerifiedLinkingTarget, LinkingBundleError> =
        VerifiedLinkingTarget::from_verified_bundle;
    // `VerifiedLinkingTarget::public_bundle` is crate-private: the
    // one session that starts from the target is `ProvisioningSession::start`.
}

/// ADR 0025 section 2.8.1, 2.8.2 and 2.8.4: the provisioning
/// session of the existing device, the open of the new device, the padded
/// plaintext and the seed's provisioning exit.
#[test]
fn every_provisioning_function_has_the_documented_signature() {
    // initiator: started from a verified linking target only.
    let _: fn(
        &IdentityPrivateKey,
        &AccountKeys,
        DeviceId,
        RegistrationId,
        &VerifiedLinkingTarget,
        Arc<dyn Clock>,
    ) -> Result<ProvisioningSession, ProvisioningError> = ProvisioningSession::start;
    let _: for<'a> fn(
        &'a mut ProvisioningSession,
        &DeviceAuthKey,
        &VerifiedDeviceList,
    ) -> Result<PendingProvisioning<'a>, ProvisioningError> = ProvisioningSession::bind;
    let _: fn(&mut ProvisioningSession, &[u8]) -> Result<Zeroizing<Vec<u8>>, ProvisioningError> =
        ProvisioningSession::open_reply;
    let _: for<'a> fn(&'a PendingProvisioning<'static>) -> &'a SessionBinding =
        PendingProvisioning::binding;
    let _: fn(
        PendingProvisioning<'static>,
        ProvisioningPlaintext,
    ) -> Result<Vec<u8>, ProvisioningError> = PendingProvisioning::seal;
    // plaintext: one `SecretPayload` of the full size, no read-back.
    let _: fn(usize) -> Result<ProvisioningPlaintext, ProvisioningError> =
        ProvisioningPlaintext::new;
    let _: fn(&mut ProvisioningPlaintext, &[u8]) -> Result<(), ProvisioningError> =
        ProvisioningPlaintext::extend_from_slice;
    let _: fn(&mut ProvisioningPlaintext, &WriteGrant) -> Result<(), ProvisioningError> =
        ProvisioningPlaintext::append_grant;
    let _: fn(&mut ProvisioningPlaintext, &ReceivedWriteGrant) -> Result<(), ProvisioningError> =
        ProvisioningPlaintext::append_received_grant;
    let _: fn(&ProvisioningPlaintext) -> usize = ProvisioningPlaintext::remaining_frame_bytes;
    let _: fn(&Seed, &mut ProvisioningPlaintext) -> Result<(), ProvisioningError> =
        Seed::provision_into;
    assert_eq!(PROVISIONING_PLAINTEXT_BYTES, 258_048);
    assert_eq!(PROVISIONING_PADDING_HEADER_BYTES, 5);
    assert_eq!(PROVISIONING_SEED_SLOT_BYTES, 64);
    assert_eq!(MAX_PROVISIONING_FRAME_BYTES, 257_979);
    // responder: opened with the temporary identity, bound, one reply.
    let _: fn(
        &'static TemporaryIdentity,
        &IdentityPublicKey,
        &ClaimedPqKeyHash,
        DeviceId,
        &[u8],
        Arc<dyn Clock>,
    ) -> Result<UnboundProvisioning<'static>, ProvisioningError> = UnboundProvisioning::open;
    let _: for<'a> fn(&'a UnboundProvisioning<'static>) -> &'a [u8] =
        UnboundProvisioning::untrusted_frame;
    let _: for<'a> fn(&'a UnboundProvisioning<'static>) -> &'a IdentityPublicKey =
        UnboundProvisioning::sender_identity_key;
    let _: fn(
        UnboundProvisioning<'static>,
        &SessionPeer,
        &SessionBinding,
    ) -> Result<BoundProvisioning, ProvisioningError> = UnboundProvisioning::bind;
    let _: for<'a> fn(&'a BoundProvisioning) -> &'a [u8] = BoundProvisioning::frame;
    let _: for<'a> fn(&'a BoundProvisioning) -> &'a RemoteDevice = BoundProvisioning::initiator;
    let _: for<'a> fn(&'a BoundProvisioning) -> &'a IdentityPublicKey =
        BoundProvisioning::sender_identity_key;
    let _: fn(
        &BoundProvisioning,
        &FetchedAnswers,
        &[u8],
        &AccountKeys,
    ) -> Result<R3Outcome, RecordError> = BoundProvisioning::decide_reply;
    let _: fn(
        &mut BoundProvisioning,
        SendReadyConfirmation,
        &SecretPayload,
    ) -> Result<Vec<u8>, ProvisioningError> = BoundProvisioning::seal_confirmed_reply;
    let _: fn(&mut BoundProvisioning, &SecretPayload) -> Result<Vec<u8>, ProvisioningError> =
        BoundProvisioning::seal_refused_reply;
    let _: [u8; 2] = REFUSED_REPLY_BODY;
    let _: fn(&mut BoundProvisioning) -> Result<Seed, ProvisioningError> =
        BoundProvisioning::take_seed;
}

/// ADR 0008 sections 2.7-2.9: the factor module and the factor modes
/// of the root-key wrap. Every entry takes the adapter itself
/// (`dyn FactorSource`), never a factor value or a presence report.
#[test]
fn every_factor_function_has_the_documented_signature() {
    use pigeon_crypto::factor::FactorError;
    use pigeon_platform::keystore::{FactorSource, FactorSourceError, KeyLocator, RecordedAttempt};

    let _: fn(&dyn FactorSource, &KeyLocator) -> Result<Factor, FactorError> = derive_factor;
    let _: fn(&FactorError) -> bool = FactorError::is_key_loss;
    let _: fn(FactorSourceError) -> FactorError = FactorError::from;
    // The lifetime is the impl's (early bound), so the binding names one.
    let _: fn(&'static dyn FactorSource, &'static KeyLocator) -> FactorAccess<'static> =
        FactorAccess::new;
    let _: for<'a, 'b> fn(
        Option<&Password>,
        FactorAccess<'a>,
        &Seed,
        &dyn Clock,
        &UnlockEnvironment<'b>,
        &KeyProtectionCharter,
    ) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> = create_with_factor;
    let _: for<'a, 'b> fn(
        &WrappedRootKey,
        Option<&Password>,
        FactorAccess<'a>,
        RamPolicy,
        &dyn Fn(),
        &UnlockEnvironment<'b>,
        &KeyProtectionCharter,
    ) -> Result<Unlocked, LocalProtectionError> = unlock_with_factor;
    let _: for<'a, 'b> fn(
        &WrappedRootKey,
        &Password,
        &Password,
        FactorAccess<'a>,
        &UnlockEnvironment<'b>,
        &KeyProtectionCharter,
    ) -> Result<WrappedRootKey, LocalProtectionError> = change_password_with_factor;
    // The T1 set-up takes the store adapter and returns the locator
    // of the item it stored; the T1 value never leaves `crypto` but to it.
    // It consumes the recorded attempt whose name the item gets.
    // It hands the attempt (and the profile lock it holds) back with
    // the wrap, for `KeyFiles::create_t1`.
    let _: for<'a, 'lock> fn(
        &Password,
        &dyn FactorSource,
        RecordedAttempt<'lock>,
        &Seed,
        &dyn Clock,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<
        (RootKey, WrappedRootKey, Protection, RecordedAttempt<'lock>),
        LocalProtectionError,
    > = create_with_os_keychain;
    // The T1 re-wrap of an existing root key takes the current T2 wrap
    // and its database-key wrap (no root key in or out) and returns the token
    // `pigeon-store` writes onto T1; the token is read by reference and gives
    // up its attempt by value.
    let _: for<'a, 'lock> fn(
        &WrappedRootKey,
        &WrappedDatabaseKey,
        &Password,
        &dyn FactorSource,
        RecordedAttempt<'lock>,
        &dyn Clock,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> = rewrap_onto_os_keychain;
    let _: for<'a> fn(&'a ExistingRootKeyT1Wrap<'static>) -> &'a WrappedRootKey =
        ExistingRootKeyT1Wrap::wrap;
    let _: for<'a> fn(&'a ExistingRootKeyT1Wrap<'static>) -> &'a WrappedRootKey =
        ExistingRootKeyT1Wrap::replaced;
    let _: for<'a> fn(&'a ExistingRootKeyT1Wrap<'static>) -> &'a WrappedDatabaseKey =
        ExistingRootKeyT1Wrap::database_key;
    let _: fn(ExistingRootKeyT1Wrap<'static>, &KeyProtectionCharter) -> RecordedAttempt<'static> =
        ExistingRootKeyT1Wrap::into_attempt;
    // The set-up of a hybrid hardware key takes no locator and no attempt: the
    // key is made inside, and its locator comes out only with the wrap.
    let _: for<'a> fn(
        &Password,
        &dyn FactorSource,
        &Seed,
        &dyn Clock,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<
        (RootKey, WrappedRootKey, Protection, KeyLocator),
        LocalProtectionError,
    > = create_with_new_hardware_key;
    let _: for<'a> fn(
        &WrappedRootKey,
        &WrappedDatabaseKey,
        &Password,
        &dyn FactorSource,
        &UnlockEnvironment<'a>,
        &KeyProtectionCharter,
    ) -> Result<ExistingRootKeyHardwareWrap, LocalProtectionError> = rewrap_onto_new_hardware_key;
    let _: for<'a> fn(&'a ExistingRootKeyHardwareWrap) -> &'a WrappedRootKey =
        ExistingRootKeyHardwareWrap::wrap;
    let _: for<'a> fn(&'a ExistingRootKeyHardwareWrap) -> &'a WrappedRootKey =
        ExistingRootKeyHardwareWrap::replaced;
    let _: for<'a> fn(&'a ExistingRootKeyHardwareWrap) -> &'a WrappedDatabaseKey =
        ExistingRootKeyHardwareWrap::database_key;
    let _: for<'a> fn(&'a ExistingRootKeyHardwareWrap) -> &'a KeyLocator =
        ExistingRootKeyHardwareWrap::locator;
}

/// The functions of `node_keys` that draw, build, seal or open a node key:
/// each takes the node charter as its first argument (ADR 0031 sections 5.1
/// and 5.2, ADR 0013 rows 11, 39, 40 and 44).
const NODE_KEY_CHARTER_FUNCTIONS: [&str; 9] = [
    "fn node_keys::draw_operator_key(",
    "fn node_keys::OperatorKey::from_file_block(",
    "fn node_keys::seal_new_node_secret(",
    "fn node_keys::seal_new_identity_seed(",
    "fn node_keys::open_node_secret(",
    "fn node_keys::open_identity_seed(",
    "fn node_keys::open_network_key(",
    "test-support fn node_keys::seal_network_key_for_tests(",
    "fn node_keys::NodeHedgeKey::derive(",
];

/// The two draws of the node (ADR 0013 rows 12 and 45) have the documented
/// signatures: each takes the node charter first and returns a typed result.
#[test]
fn the_node_draws_have_the_documented_signatures() {
    // ADR 0013 row 12: the node challenge nonce draw takes the node charter, the
    // node hedge key and the clock, and returns a typed result.
    let _: fn(
        &pigeon_node_charter::NodeCharter,
        &pigeon_crypto::node_keys::NodeHedgeKey,
        &dyn Clock,
    ) -> Result<[u8; pigeon_proto::challenge::CHALLENGE_NONCE_BYTES], CryptoError> =
        pigeon_crypto::random::node_challenge_nonce;
    // ADR 0013 row 45: the admission token draw takes the node charter, the node
    // secret (never a hedge key) and the clock, and returns a typed result.
    let _: fn(
        &pigeon_node_charter::NodeCharter,
        &pigeon_crypto::node_keys::NodeSecret,
        &dyn Clock,
    ) -> Result<pigeon_crypto::admission_token::AdmissionToken, CryptoError> =
        pigeon_crypto::admission_token::AdmissionToken::draw;
}

/// The draw of an admission token (ADR 0013 row 45): like the challenge nonce
/// draw, it takes the node charter first.
const ADMISSION_TOKEN_DRAW: &str = "fn admission_token::AdmissionToken::draw(";

/// The node charter (ADR 0013 rows 12 and 45, ADR 0004 section 3) enters this
/// crate's public surface only as the first argument of the challenge nonce
/// draw, of the admission token draw and of the node key functions: no public
/// item returns it, holds it or re-exports it or its crate, so a member without an edge to
/// `pigeon-node-charter` cannot obtain one through `pigeon-crypto`, and each
/// node key function that draws, builds, seals or opens names it.
#[test]
fn the_node_charter_is_named_only_by_the_first_argument_of_the_node_functions() {
    let inventory = include_str!("../../public_items.txt");
    let naming: Vec<&str> = inventory
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter(|line| line.contains("NodeCharter") || line.contains("node_charter"))
        .collect();
    let challenge: Vec<&&str> = naming
        .iter()
        .filter(|line| line.starts_with("fn random::node_challenge_nonce("))
        .collect();
    let [challenge] = challenge.as_slice() else {
        panic!("the challenge nonce draw is listed once: {naming:#?}");
    };
    assert_eq!(
        challenge.matches("NodeCharter").count(),
        1,
        "the challenge nonce draw names the charter once and never returns it: {challenge}"
    );
    assert!(
        challenge.starts_with(
            "fn random::node_challenge_nonce(_charter:&NodeCharter,hedge_key:&NodeHedgeKey,\
             clock:&dyn Clock)->Result<[u8;CHALLENGE_NONCE_BYTES],CryptoError>"
        ),
        "the challenge nonce draw takes the charter, the node hedge key and the clock: {challenge}"
    );
    let admission: Vec<&&str> = naming
        .iter()
        .filter(|line| line.starts_with(ADMISSION_TOKEN_DRAW))
        .collect();
    let [admission] = admission.as_slice() else {
        panic!("the admission token draw is listed once: {naming:#?}");
    };
    assert_eq!(
        admission.matches("NodeCharter").count(),
        1,
        "the admission token draw names the charter once and never returns it: {admission}"
    );
    assert!(
        admission.ends_with(
            "(charter:&NodeCharter,node_secret:&NodeSecret,clock:&dyn Clock)->Result<Self,CryptoError>"
        ),
        "the admission token draw takes the charter, the node secret (never a hedge key) \
         and the clock: {admission}"
    );
    for prefix in NODE_KEY_CHARTER_FUNCTIONS {
        let lines: Vec<&&str> = naming
            .iter()
            .filter(|line| line.starts_with(prefix))
            .collect();
        let [line] = lines.as_slice() else {
            panic!("{prefix}..) is listed once with the charter: {naming:#?}");
        };
        assert!(
            line[prefix.len()..].starts_with("_charter:&NodeCharter,"),
            "the charter is the first argument: {line}"
        );
        assert_eq!(
            line.matches("NodeCharter").count(),
            1,
            "the charter is named once and never returned: {line}"
        );
    }
    let other: Vec<&&str> = naming
        .iter()
        .filter(|line| {
            !line.starts_with("fn random::node_challenge_nonce(")
                && !line.starts_with(ADMISSION_TOKEN_DRAW)
                && !NODE_KEY_CHARTER_FUNCTIONS
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
        })
        .collect();
    assert!(
        other.is_empty(),
        "public items that name the node charter outside the node functions: {other:#?}"
    );
}

/// ADR 0009 section 2.1: a verified manifest and a verified block have no
/// constructor from parts, and the maker gives only what it computed.
#[test]
fn the_object_block_functions_have_the_documented_signatures() {
    let _: fn(&ObjectRoot, &[u8]) -> Result<VerifiedManifest, ManifestError> =
        VerifiedManifest::open;
    let _: fn(&VerifiedManifest) -> &ObjectRoot = VerifiedManifest::object_root;
    let _: fn(&VerifiedManifest) -> &ObjectManifest = VerifiedManifest::manifest;
    let _: fn(&VerifiedManifest, u64, u64) -> Result<RangeVerifier, RangeError> =
        VerifiedManifest::range;
    let _: for<'block> fn(
        &mut RangeVerifier,
        &[u8],
        &'block [u8],
    ) -> Result<VerifiedBlock<'block>, BlockError> = RangeVerifier::accept;
    let _: fn(BlockSize) -> ObjectBuilder = ObjectBuilder::new;
    let _: fn(&mut ObjectBuilder, &[u8]) -> Result<(), BuildError> = ObjectBuilder::push;
    let _: fn(ObjectBuilder) -> Result<(VerifiedManifest, BlockTree), BuildError> =
        ObjectBuilder::finish;
    let _: fn(&BlockTree, u64) -> Option<Vec<u8>> = BlockTree::proof;
}
