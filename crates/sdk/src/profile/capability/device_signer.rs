// SPDX-License-Identifier: AGPL-3.0-only
//! The state of the device key of the profile, and the only signatures made
//! with it (ADR 0028 section 2.5.2, rules H1 to H3 of section 2.5.5).
//!
//! [`DeviceSigner`] owns the [`DeviceState`] by value, so nobody holds a second
//! handle to the key. No code of this crate reads the key: every signature
//! below is one of the typed operations of [`DeviceState`] in `pigeon-store`,
//! over the statement of one purpose. [`Profile::permitted_signer`] is the one way to a
//! [`PermittedSigner`], and it refuses a removed device; each method that signs
//! takes the signer by value, so one refusal covers one signature. A method that
//! takes an account, account keys or a seed refuses one of another profile
//! before it signs.
//!
//! The `SendingDevice`, `BatchSigner` and `SigningDevice` of `pigeon-core` that
//! those operations lend hold the key for the length of one call: they are
//! built and spent in this file and are never a parameter, field or return
//! value of another item.
//!
//! None of the types here has `Debug`, `Display`, `Serialize`, `Deserialize`,
//! `Clone`, `Copy` or `Default`: they hold or lend a private key.

use pigeon_core::{
    account::{Account, seed_account_keys},
    error::CoreError,
    outbound::OutboundConversation,
    payload::{OutgoingPayload, SizeClass},
    recovery::{RecoveryBundle, recovery_bundle},
    registration::{DrawnPrekeys, FirstRecords, sign_drawn_batch, sign_drawn_one_time_prekeys},
};
#[cfg(feature = "test-support")]
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    creation::CreationWitness,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::{CryptoError, DirectoryError},
    identity_records::{AccountKeys, device_list::VerifiedDeviceList},
    intro_confirm_proof::IntroConfirmProof,
    intro_notify_proof::IntroNotifySubscribe,
    intro_read_proof::IntroReadProof,
    mailbox_proof::MailboxProofError,
    network_access_proof::{AccessConnection, NetworkAccessProofError},
    prekeys::{PrivateOneTimePrekeys, PrivatePrekeys, PublicBundle},
    registration_id::RegistrationId,
    seed::Seed,
    session::linking::{
        error::ProvisioningError,
        initiator::{PendingProvisioning, ProvisioningSession},
    },
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::{DeviceBundle, PrekeyBatch, ProveAccess},
    identity_records::NetworkId,
    mailbox_v1::IntroBlobNames,
};
use pigeon_store::device_state::DeviceState;

use crate::{
    error::SdkError,
    profile::{Profile, devices::own_records::PublishedRecords},
};

/// The device key state of a profile, owned: its registration id and the public
/// half of its authentication key, no signing method. Only this file calls the
/// typed signatures of its state.
pub(crate) struct DeviceSigner {
    state: DeviceState,
}

impl DeviceSigner {
    /// The signer of `state`, made once when a profile opens.
    pub(in crate::profile) const fn new(state: DeviceState) -> Self {
        Self { state }
    }

    /// The registration id of this device: a public datum, no refusal.
    pub(crate) const fn registration_id(&self) -> RegistrationId {
        self.state.registration_id()
    }

    /// The public half of the authentication key: a public datum, no refusal.
    ///
    /// # Errors
    /// [`CryptoError`] when the derived key is not canonical.
    pub(crate) fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        self.state.public_key()
    }
}

/// What a batch is signed for: the node it verifies at and its sequence.
#[derive(Clone, Copy)]
pub(crate) struct BatchOrder<'a> {
    /// The peer id the handshake proved: the batch verifies at that node only.
    pub(crate) node_peer_id: &'a [u8],
    /// The sequence the batch is signed as.
    pub(crate) sequence: u64,
}

/// The device key of one profile, usable once: made only by
/// [`Profile::permitted_signer`], which refuses a removed device. The account
/// and the device id are those of the same profile, so no method signs for
/// another.
#[must_use = "a permitted signer is spent by the one signature it was made for"]
pub(crate) struct PermittedSigner<'a> {
    signer: &'a DeviceSigner,
    account_id: AccountId,
    device_id: DeviceId,
}

impl<'a> PermittedSigner<'a> {
    /// The device bundle `public` of this device, signed at `version` for the
    /// account of `keys`.
    ///
    /// # Errors
    /// [`DirectoryError::WrongAccount`] when `keys` are not the account of this
    /// profile or `public` is the bundle of another device id, and the errors
    /// of `sign_device_bundle`.
    pub(crate) fn device_bundle(
        self,
        keys: &AccountKeys,
        version: u64,
        public: &PublicBundle,
    ) -> Result<DeviceBundle, DirectoryError> {
        self.refuse_other_account_id(keys.account_id())?;
        if public.device_id() != self.device_id {
            return Err(DirectoryError::WrongAccount);
        }
        self.signer.state.device_bundle(keys, version, public)
    }

    /// The first records of `account`: a new account, one device, no
    /// revocation. `creation` is the witness that the confirmation of the
    /// account's seed makes, spent by the first list, so no other path signs a
    /// first list (ADR 0028 section 2.5).
    ///
    /// # Errors
    /// [`DirectoryError::WrongAccount`], as [`CoreError::Directory`], when
    /// `account` is not this profile's account, device id and registration id,
    /// and the errors of `first_records` (`WrongAccount` as [`CoreError::Record`]
    /// for the witness of another account).
    pub(crate) fn first_records(
        self,
        account: &Account,
        networks: Vec<NetworkId>,
        clock: &dyn Clock,
        creation: CreationWitness,
    ) -> Result<FirstRecords, CoreError> {
        self.refuse_other_account(account)?;
        self.signer
            .state
            .first_records(account, networks, clock, creation)
    }

    /// The bundle of this device for the recovered `account`, at `version`, with
    /// the private halves that go with it.
    ///
    /// # Errors
    /// [`DirectoryError::WrongAccount`], as [`CoreError::Directory`], when
    /// `account` is not this profile's account, device id and registration id,
    /// and the errors of `recovery_bundle`.
    pub(crate) fn recovery_bundle(
        self,
        account: &Account,
        version: u64,
        clock: &dyn Clock,
    ) -> Result<RecoveryBundle, CoreError> {
        self.refuse_other_account(account)?;
        recovery_bundle(
            &self.signer.state.account_signing_device(account)?,
            version,
            clock,
        )
    }

    /// The bundle of this device for the account of `seed` (a device being
    /// linked holds the seed by reference), at `version`, with the private
    /// halves that go with it.
    ///
    /// # Errors
    /// [`DirectoryError::WrongAccount`], as [`CoreError::Directory`], when the
    /// account of `seed` is not this profile's, and the errors of
    /// `recovery_bundle`.
    pub(crate) fn linked_device_bundle(
        self,
        seed: &Seed,
        version: u64,
        clock: &dyn Clock,
    ) -> Result<RecoveryBundle, CoreError> {
        self.refuse_other_account_id(seed_account_keys(seed)?.account_id())
            .map_err(CoreError::Directory)?;
        let device = self
            .signer
            .state
            .seed_signing_device(seed, self.device_id)?;
        recovery_bundle(&device, version, clock)
    }

    /// The batch of the keys `drawn` (whose ids are claimed already), signed as
    /// `order` says, behind the public halves of held keys the draw was given,
    /// with the private halves of the new keys only.
    ///
    /// # Errors
    /// The errors of `sign_drawn_batch`.
    pub(crate) fn prekey_batch(
        self,
        order: BatchOrder<'_>,
        drawn: DrawnPrekeys,
    ) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError> {
        sign_drawn_batch(
            &self
                .signer
                .state
                .batch_signer(&self.account_id, self.device_id),
            order.node_peer_id,
            order.sequence,
            drawn,
        )
    }

    /// The batch of the keys `drawn` before the node was reached, signed as
    /// `node_peer_id` and `sequence` say, whose private halves are added to
    /// `private`.
    ///
    /// # Errors
    /// The errors of `sign_drawn_one_time_prekeys`.
    pub(crate) fn sign_drawn_prekeys(
        self,
        node_peer_id: &[u8],
        sequence: u64,
        drawn: DrawnPrekeys,
        private: &mut PrivatePrekeys,
    ) -> Result<PrekeyBatch, CoreError> {
        sign_drawn_one_time_prekeys(
            &self
                .signer
                .state
                .batch_signer(&self.account_id, self.device_id),
            private,
            node_peer_id,
            sequence,
            drawn,
        )
    }

    /// Seals `payload` on `conversation` as this device, with the own records
    /// `own_records` attached when the conversation starts.
    ///
    /// # Errors
    /// [`SdkError::Core`] for a record the receiver would refuse unread or a
    /// message that does not seal, and the errors of handing the records out.
    pub(crate) fn seal_from_device(
        self,
        conversation: &mut OutboundConversation,
        payload: &OutgoingPayload<'_>,
        class: SizeClass,
        own_records: &PublishedRecords,
    ) -> Result<Vec<u8>, SdkError> {
        let (identity_doc, device_list) = own_records.records_to_hand_out()?;
        let sending = self
            .signer
            .state
            .sending_device(own_records.device_list_crypto(), identity_doc, device_list)
            .map_err(CoreError::from)?;
        Ok(conversation.seal_from_device(payload, class, &sending)?)
    }

    /// Binds the provisioning of `session` as this device, which `own_devices`
    /// must list as active.
    ///
    /// # Errors
    /// The errors of `ProvisioningSession::bind`.
    pub(crate) fn bind_provisioning<'session>(
        self,
        session: &'session mut ProvisioningSession,
        own_devices: &VerifiedDeviceList,
    ) -> Result<PendingProvisioning<'session>, ProvisioningError> {
        self.signer.state.bind_provisioning(session, own_devices)
    }

    /// The signer of the proofs of reading and confirming the own intro queue.
    pub(crate) const fn intro_signer(self) -> IntroSigner<'a> {
        IntroSigner {
            signer: self.signer,
            account_id: self.account_id,
            device_id: self.device_id,
        }
    }

    /// The signer of the one proof of the account on a connection to `network`.
    pub(super) const fn access_signer(self, network: NetworkId) -> AccessSigner<'a> {
        AccessSigner {
            signer: self.signer,
            account_id: self.account_id,
            device_id: self.device_id,
            network,
        }
    }

    /// Refuses an account id that is not the one of this profile: the one
    /// comparison that every account id handed in by a caller goes through.
    /// Batches, seals and intro proofs sign for the own id that this signer
    /// holds, and compare nothing.
    fn refuse_other_account_id(&self, account_id: &AccountId) -> Result<(), DirectoryError> {
        if *account_id == self.account_id {
            Ok(())
        } else {
            Err(DirectoryError::WrongAccount)
        }
    }

    /// Refuses an account that is not the one of this profile: the account id,
    /// the device id and the registration id are compared.
    fn refuse_other_account(&self, account: &Account) -> Result<(), CoreError> {
        let own = account.account_id().map_err(CoreError::from)?;
        self.refuse_other_account_id(&own)
            .map_err(CoreError::Directory)?;
        if account.device_id() != self.device_id
            || account.registration_id() != self.signer.registration_id()
        {
            return Err(wrong_account());
        }
        Ok(())
    }
}

fn wrong_account() -> CoreError {
    CoreError::Directory(DirectoryError::WrongAccount)
}

/// The proofs of reading, confirming and subscribing to the own intro queue (ADR 0021
/// section 2.7, ADR 0036), signed with the device key of one profile for its account and device
/// id. Each method takes `self`, so one signer makes one proof. The input is the
/// typed statement, never bytes to sign.
#[must_use = "an intro signer is spent by the one proof it was made for"]
pub struct IntroSigner<'a> {
    signer: &'a DeviceSigner,
    account_id: AccountId,
    device_id: DeviceId,
}

impl IntroSigner<'_> {
    /// The proof of a read of the own intro queue over the peer id the
    /// handshake proved and the nonce of the node.
    ///
    /// # Errors
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn sign_intro_read(
        self,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> {
        self.signer
            .state
            .intro_read_proof(node_peer_id, &self.account_id, self.device_id, nonce)
    }

    /// The subscribe of the notify stream of the own intro queue over the peer id the handshake
    /// proved and the nonce the node drew for this one stream (ADR 0036 rule 3).
    ///
    /// # Errors
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn sign_intro_notify(
        self,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<IntroNotifySubscribe, MailboxProofError> {
        self.signer.state.intro_notify_subscribe(
            node_peer_id,
            &self.account_id,
            self.device_id,
            nonce,
        )
    }

    /// The proof of a confirm of `names` of the own intro queue over the peer id
    /// the handshake proved and the nonce of the node.
    ///
    /// # Errors
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id.
    pub fn sign_intro_confirm(
        self,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<IntroConfirmProof, MailboxProofError> {
        self.signer.state.intro_confirm_proof(
            node_peer_id,
            &self.account_id,
            self.device_id,
            nonce,
            names,
        )
    }
}

/// The proof of the account on one connection to a private network (ADR 0039 section 2.1),
/// signed with the device key of one profile for its account and device id. The network is fixed
/// when the signer is made, and [`AccessSigner::sign`] takes `self`, so one signer makes one proof
/// for one network. The input is the typed statement, never bytes to sign.
#[must_use = "an access signer is spent by the one proof it was made for"]
pub struct AccessSigner<'a> {
    signer: &'a DeviceSigner,
    account_id: AccountId,
    device_id: DeviceId,
    network: NetworkId,
}

impl AccessSigner<'_> {
    /// The network that the connection opens, and that the proof names.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// The account that the challenge is asked for: a public datum.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The proof over the two peer ids that the handshake of the connection proved and the
    /// `nonce` of the node.
    ///
    /// # Errors
    /// [`NetworkAccessProofError::Statement`] for a peer id that is not of an Ed25519 key.
    pub fn sign(
        self,
        node_peer_id: &[u8],
        client_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Result<ProveAccess, NetworkAccessProofError> {
        let connection = AccessConnection {
            network_id: &self.network,
            node_peer_id,
            client_peer_id,
        };
        self.signer
            .state
            .network_access_proof(&connection, &self.account_id, self.device_id, nonce)
    }
}

/// The signer of an intro proof is held across the `await` of the one request
/// it signs, and the signer of the account proof across the dial, in futures that must be `Send`
/// (`crate::port`), so both are `Send` and `Sync`. Checked when the crate compiles, not when a test runs.
const _: () = {
    const fn assert_send_and_sync<T: Send + Sync>() {}
    assert_send_and_sync::<IntroSigner<'static>>();
    assert_send_and_sync::<AccessSigner<'static>>();
};

impl Profile {
    /// The device key of this profile, usable once, for the account and device
    /// id of this profile. The one refusal of the removed state before a
    /// signature (ADR 0027 section 2.4).
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; the errors of
    /// reading the observed set.
    pub(crate) fn permitted_signer(&self) -> Result<PermittedSigner<'_>, SdkError> {
        let _permit = self.refuse_sending_when_removed()?;
        Ok(PermittedSigner {
            signer: &self.signer,
            account_id: *self.account_id(),
            device_id: self.crypto_device_id(),
        })
    }

    /// The device key of this profile, for tests only; with `test-support`,
    /// which a product never enables (ADR 0004 section 9, ADR 0028 section
    /// 2.5.5).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn device_key_for_test(&self) -> &DeviceAuthKey {
        self.signer.state.auth_key_for_tests()
    }

    /// The signer of the intro proofs of this profile, for tests that drive a
    /// node adapter: the refusal of a removed device applies. With
    /// `test-support`, which a product never enables.
    ///
    /// # Errors
    /// As [`Profile::permitted_signer`].
    #[cfg(feature = "test-support")]
    pub fn intro_signer_for_test(&self) -> Result<IntroSigner<'_>, SdkError> {
        Ok(self.permitted_signer()?.intro_signer())
    }
}

#[cfg(test)]
mod tests;
