// SPDX-License-Identifier: AGPL-3.0-only
//! The secret values of one device-linking invitation (ADR 0025 §2.1) and the
//! signer of the linking bundle (§2.3).
//!
//! The new device makes a [`TemporaryIdentity`] per invitation. It lives in
//! memory only and is wiped when the invitation ends. It is the **only** type
//! that can sign the domain `pigeon.linking-bundle.v1`: the account identity
//! has no function that does, and a `TemporaryIdentity` is never built from a
//! seed.
//!
//! It holds, each in a wiped heap block: the identity private key (a scalar
//! drawn by the OS generator through the aborting draw path, ADR 0013 row 14),
//! the temporary device authentication key (row 9, OS only), the private halves
//! of the signed prekey and the Kyber prekey (rows 13 and 14; no one-time
//! prekey) as the prekey set of device [`LINKING_DEVICE_ID`](super::verified::LINKING_DEVICE_ID),
//! and the 16-byte linking nonce (row 16, OS only, no domain). The registration
//! id and the public halves are public data. The identity key and the prekey
//! set are held in the types a first message is opened with, so the
//! provisioning open (`session::linking`, ADR 0025 §2.8.1) borrows them and
//! never copies a secret out.
//!
//! No `Clone`, `Debug`, `Display`, `Serialize`, bytes getter, wrap or store.
//! The libsignal `PrivateKey` and `KeyPair` values that exist for the length of
//! one call during generation and signing are `Copy` and cannot be wiped (ADR
//! 0001 \[A1\], \[A15\]); the same residual as every other key of this crate.

use libsignal_protocol::{KeyPair, KyberPreKeyId, PrivateKey, SignedPreKeyId, Timestamp, kem};
use rand09::Rng as _;
use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use super::bundle::{Fields, LinkingBundle};
use super::close_proof::LinkingCloseProof;
use super::error::{LinkingBundleError, internal};
use super::verified::{LINKING_DEVICE, VerifiedLinkingBundle, signed_message};
use crate::account::AccountId;
use crate::bundle_wire::KYBER_PUBLIC_KEY_LEN as KYBER_KEY_LEN;
use crate::clock::{Clock, epoch_millis};
use crate::curve_key::{PUBLIC_KEY_LEN as CURVE_KEY_LEN, SIGNATURE_LEN};
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::intro_read_proof::IntroReadProof;
use crate::mailbox_proof::MailboxProofError;
use crate::prekeys::{KyberPrekeySecret, MAX_PREKEY_ID, PrivatePrekeys, SignedPrekeySecret};
use crate::random::{self, AbortingRng};
use crate::registration_id::RegistrationId;
use crate::secret::Secret;
use crate::session::first_message::ReceiverDevice;
use pigeon_proto::challenge::ChallengeNonce;

/// Length of the linking nonce (ADR 0025 §2.1, value LV4): 128 random bits.
pub const LINKING_NONCE_BYTES: usize = 16;

/// The permission to draw a random identity key
/// (`IdentityPrivateKey::draw_for_linking`). Its field is private to this
/// module, so only the temporary identity of a linking invitation draws one:
/// every other identity key of the crate is derived from a seed (ADR 0001
/// section 2.3, ADR 0025 §2.1).
pub(crate) struct LinkingIdentityDraw(());

/// The secret values of one linking invitation.
///
/// Wiped on drop: every secret field is a type that implements
/// `ZeroizeOnDrop` (the unit test `temporary_identity_secret_fields_are_zeroize_on_drop`
/// binds each field type, so a field that stops being wiped does not compile).
pub struct TemporaryIdentity {
    /// The identity private scalar; libsignal clamps it when it reads it.
    identity: IdentityPrivateKey,
    device_key: DeviceAuthKey,
    /// The signed and the Kyber prekey of device 1, no one-time prekey.
    prekeys: PrivatePrekeys,
    nonce: Secret<[u8; LINKING_NONCE_BYTES]>,
    /// Public data: everything of the bundle except the creation time and the
    /// bundle signature.
    pub(super) template: Fields,
    identity_public_key: IdentityPublicKey,
    device_public_key: DeviceAuthPublicKey,
}

impl ZeroizeOnDrop for TemporaryIdentity {}

impl TemporaryIdentity {
    /// Makes the values of one invitation: an identity key pair, a device
    /// authentication key pair, a registration id, a signed prekey and a Kyber
    /// prekey signed by the identity (no one-time prekey), and the nonce. Every
    /// draw is the crate's aborting OS draw path. `clock` stamps the prekey
    /// records, as `generate_static_prekeys_with_registration_id` does.
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::ClockBeforeEpoch`] if `clock` is before 1970;
    /// [`LinkingBundleError::Internal`] if libsignal refuses a key or a
    /// signature, which an honest draw never causes.
    pub fn generate(clock: &dyn Clock) -> Result<Self, LinkingBundleError> {
        Self::generate_with(clock, RegistrationId::generate())
    }

    /// The same values as [`Self::generate`], with `registration_id` instead of
    /// a fresh draw (PS-611). Compiled only with the `test-support` feature, so
    /// a product build cannot choose the registration id of a temporary
    /// device; it exists so a real signed linking bundle can be tested at both
    /// ends of the accepted range (`1` and `0x3FFC`).
    ///
    /// # Errors
    ///
    /// The same as [`Self::generate`].
    #[cfg(feature = "test-support")]
    pub fn generate_with_registration_id(
        clock: &dyn Clock,
        registration_id: RegistrationId,
    ) -> Result<Self, LinkingBundleError> {
        Self::generate_with(clock, registration_id)
    }

    /// The body of [`Self::generate`] and of the test-only constructor: every
    /// value is drawn here, and `registration_id` is the only value a caller
    /// chooses.
    fn generate_with(
        clock: &dyn Clock,
        registration_id: RegistrationId,
    ) -> Result<Self, LinkingBundleError> {
        let created = creation_timestamp(clock)?;
        let identity = IdentityPrivateKey::draw_for_linking(LinkingIdentityDraw(()));
        let signer = libsignal_signer(&identity)?;
        let identity_public_key = identity.public_key().map_err(internal)?;
        let device_key = DeviceAuthKey::generate().map_err(internal)?;
        let device_public_key = device_key.public_key().map_err(internal)?;
        let prekeys = NewPrekeys::sign_with(&signer)?;
        let template =
            prekeys.template(&identity_public_key, &device_public_key, registration_id)?;
        let mut nonce = Secret::<[u8; LINKING_NONCE_BYTES]>::zeroed();
        random::fill(nonce.fill_in_place());
        let prekeys = PrivatePrekeys {
            registration_id: registration_id.get(),
            device_id: LINKING_DEVICE,
            one_time: Vec::new(),
            signed: prekeys.signed_secret(created)?,
            kyber: prekeys.kyber_secret(created)?,
        };
        Ok(Self {
            identity,
            device_key,
            prekeys,
            nonce,
            template,
            identity_public_key,
            device_public_key,
        })
    }

    /// The temporary `AccountId`: the hash of the identity public key, as every
    /// reader derives it from the bundle.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::of(&self.identity_public_key)
    }

    /// The temporary identity public key.
    #[must_use]
    pub const fn identity_public_key(&self) -> &IdentityPublicKey {
        &self.identity_public_key
    }

    /// The temporary device authentication public key.
    #[must_use]
    pub const fn device_auth_public_key(&self) -> &DeviceAuthPublicKey {
        &self.device_public_key
    }

    /// The registration id of the temporary device.
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        self.template.registration_id
    }

    /// The id of the signed prekey in the bundle.
    #[must_use]
    pub fn signed_prekey_id(&self) -> u32 {
        u32::from(self.prekeys.signed.id())
    }

    /// The id of the Kyber prekey in the bundle.
    #[must_use]
    pub fn kyber_prekey_id(&self) -> u32 {
        u32::from(self.prekeys.kyber.id())
    }

    /// Runs `show` on the 16-byte linking nonce, to write it into the code and
    /// the provisioning check. The borrow cannot outlive the call; no copy is
    /// made here.
    pub fn with_nonce<R>(&self, show: impl FnOnce(&[u8; LINKING_NONCE_BYTES]) -> R) -> R {
        show(self.nonce.expose())
    }

    /// Whether `candidate` is the linking nonce, in constant time (ADR 0025
    /// §2.8.3: the provisioning's nonce must equal the one in the code).
    #[must_use]
    pub fn nonce_matches(&self, candidate: &[u8]) -> bool {
        bool::from(self.nonce.expose().as_slice().ct_eq(candidate))
    }

    /// Signs the proof that withdraws this invitation at the node that issued
    /// `challenge_nonce` (ADR 0025 §2.6.5), with the temporary device key.
    /// `node_peer_id` is the peer id the authenticated connection proved.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails.
    pub fn sign_linking_close(
        &self,
        node_peer_id: &[u8],
        challenge_nonce: &ChallengeNonce,
    ) -> Result<LinkingCloseProof, MailboxProofError> {
        LinkingCloseProof::sign(
            &self.device_key,
            &self.account_id(),
            node_peer_id,
            challenge_nonce,
        )
    }

    /// Signs the read proof of the temporary intro queue (device id
    /// [`LINKING_DEVICE_ID`](super::verified::LINKING_DEVICE_ID)) at the node
    /// that issued `challenge_nonce`, with the temporary device key (ADR 0025
    /// §2.6.4 and ADR 0021 §2.7). The key itself stays inside this type: it
    /// signs only this proof and the close proof, and has no wrap, store or
    /// other signing exit (ADR 0025 §2.1). `node_peer_id` is the peer id the
    /// authenticated connection proved.
    ///
    /// # Errors
    ///
    /// [`MailboxProofError::NodePeerId`] for an empty or over-long peer id;
    /// [`MailboxProofError::Internal`] if signing fails.
    pub fn sign_intro_read(
        &self,
        node_peer_id: &[u8],
        challenge_nonce: &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> {
        IntroReadProof::sign(
            &self.device_key,
            node_peer_id,
            &self.account_id(),
            LINKING_DEVICE,
            challenge_nonce,
        )
    }

    /// This invitation as the receiver of the provisioning (ADR 0025 §2.8.1,
    /// new device): the temporary identity key, the temporary device key (the
    /// responder key of the CB1 binding) and the temporary prekeys, borrowed.
    /// Crate-private: only `session::linking` opens a provisioning with it.
    pub(crate) const fn receiver(&self) -> ReceiverDevice<'_> {
        ReceiverDevice::new(&self.identity, self.device_public_key, &self.prekeys)
    }

    /// The identity signer for the length of one call. Private: a libsignal
    /// `PrivateKey` is `Copy` and never wiped, so only this module makes one.
    fn signer(&self) -> Result<PrivateKey, LinkingBundleError> {
        libsignal_signer(&self.identity)
    }

    /// The same signer, for the tests that forge bundles with it.
    #[cfg(test)]
    pub(super) fn test_signer(&self) -> Result<PrivateKey, LinkingBundleError> {
        self.signer()
    }
}

/// Signs the linking bundle of `identity` with `created_at_ms`, the new
/// device's time in milliseconds since the Unix epoch (the caller applies the
/// node's offset after a `TimestampRefusedResponse`), and returns it as the
/// witness the signer itself passes: the fresh bundle goes through the same
/// reader and the same three checks as one from the network.
///
/// The domain is `pigeon.linking-bundle.v1`, the account id is derived from the
/// identity key, and the signature is `XEdDSA` by the temporary identity key
/// (ADR 0025 §2.3).
///
/// # Errors
///
/// [`LinkingBundleError::Internal`] if libsignal refuses to sign or the fresh
/// bundle does not verify.
pub fn sign_linking_bundle(
    identity: &TemporaryIdentity,
    created_at_ms: u64,
) -> Result<VerifiedLinkingBundle, LinkingBundleError> {
    let mut fields = identity.template.clone();
    fields.created_at_ms = created_at_ms;
    let message = signed_message(&identity.account_id(), &fields);
    let mut rng = AbortingRng;
    let signature = identity
        .signer()?
        .calculate_signature(&message, &mut rng)
        .map_err(internal)?;
    fields.bundle_signature = fixed(&signature)?;
    let bundle = LinkingBundle::from_fields(&fields)?;
    VerifiedLinkingBundle::verify(bundle).map_err(|_| LinkingBundleError::Internal)
}

/// libsignal's view of the temporary identity scalar, for the length of one
/// call (a `PrivateKey` is `Copy` and never wiped).
fn libsignal_signer(identity: &IdentityPrivateKey) -> Result<PrivateKey, LinkingBundleError> {
    identity
        .libsignal_pair()
        .map(|pair| *pair.private_key())
        .map_err(internal)
}

/// The time that stamps the prekey records, from the injected clock.
fn creation_timestamp(clock: &dyn Clock) -> Result<Timestamp, LinkingBundleError> {
    epoch_millis(clock)
        .map(Timestamp::from_epoch_millis)
        .map_err(|error| match error {
            CryptoError::ClockBeforeEpoch => LinkingBundleError::ClockBeforeEpoch,
            _ => LinkingBundleError::Internal,
        })
}

/// A fresh signed prekey and Kyber prekey with their ids and the identity
/// key's signatures over their public halves (ADR 0025 §2.1, ADR 0013 rows 13
/// and 14), before they are split into public fields and wiped secrets.
struct NewPrekeys {
    signed_pair: KeyPair,
    signed_signature: [u8; SIGNATURE_LEN],
    signed_id: SignedPreKeyId,
    kyber_pair: kem::KeyPair,
    kyber_signature: [u8; SIGNATURE_LEN],
    kyber_id: KyberPreKeyId,
}

impl NewPrekeys {
    fn sign_with(signer: &PrivateKey) -> Result<Self, LinkingBundleError> {
        let mut rng = AbortingRng;
        let signed_pair = KeyPair::generate(&mut rng);
        let kyber_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signed_signature = signer
            .calculate_signature(&signed_pair.public_key.serialize(), &mut rng)
            .map_err(internal)?;
        let kyber_signature = signer
            .calculate_signature(&kyber_pair.public_key.serialize(), &mut rng)
            .map_err(internal)?;
        Ok(Self {
            signed_pair,
            signed_signature: fixed(&signed_signature)?,
            signed_id: SignedPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID)),
            kyber_pair,
            kyber_signature: fixed(&kyber_signature)?,
            kyber_id: KyberPreKeyId::from(rng.random_range(1..=MAX_PREKEY_ID)),
        })
    }

    /// The public fields of the bundle, without the creation time and the
    /// bundle signature. `registration_id` is the value the caller chose (the
    /// fresh draw of [`RegistrationId::generate`] in a product build).
    fn template(
        &self,
        identity: &IdentityPublicKey,
        device_key: &DeviceAuthPublicKey,
        registration_id: RegistrationId,
    ) -> Result<Fields, LinkingBundleError> {
        Ok(Fields {
            identity_public_key: identity.serialize(),
            device_auth_public_key: device_key.serialize(),
            registration_id,
            signed_prekey_id: u32::from(self.signed_id),
            signed_prekey: fixed::<CURVE_KEY_LEN>(&self.signed_pair.public_key.serialize())?,
            signed_prekey_signature: self.signed_signature,
            kyber_prekey_id: u32::from(self.kyber_id),
            kyber_prekey: Box::new(fixed::<KYBER_KEY_LEN>(
                &self.kyber_pair.public_key.serialize(),
            )?),
            kyber_prekey_signature: self.kyber_signature,
            created_at_ms: 0,
            bundle_signature: [0; SIGNATURE_LEN],
        })
    }

    fn signed_secret(&self, created: Timestamp) -> Result<SignedPrekeySecret, LinkingBundleError> {
        SignedPrekeySecret::new(
            self.signed_id,
            created,
            &self.signed_pair,
            &self.signed_signature,
        )
        .map_err(internal)
    }

    fn kyber_secret(&self, created: Timestamp) -> Result<KyberPrekeySecret, LinkingBundleError> {
        KyberPrekeySecret::new(
            self.kyber_id,
            created,
            &self.kyber_pair,
            &self.kyber_signature,
        )
        .map_err(internal)
    }
}

/// `bytes` as an array of exactly `N` bytes.
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], LinkingBundleError> {
    <[u8; N]>::try_from(bytes).map_err(internal)
}

#[cfg(test)]
mod tests;
