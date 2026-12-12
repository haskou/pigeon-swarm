// SPDX-License-Identifier: AGPL-3.0-only
//! The checks that turn a parsed [`LinkingBundle`] into a witness
//! (ADR 0025 §2.3 and §2.6.2): the canonical key forms and the derived
//! account ([`CanonicalLinkingBundle`]), then the three signatures
//! ([`VerifiedLinkingBundle`]).
//!
//! A [`VerifiedLinkingBundle`] has private fields and one constructor,
//! [`CanonicalLinkingBundle::verify`], in this module. `IntroService::open_linking_queue`
//! takes `&VerifiedLinkingBundle` and nothing else, so no code path
//! can bind a temporary queue, or build a [`VerifiedLinkingTarget`], without
//! the three checks having passed on the same bytes.
//!
//! [`VerifiedLinkingTarget`]: super::target::VerifiedLinkingTarget

use std::fmt;

use pigeon_proto::mailbox_v1::limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES};
use pigeon_proto::mailbox_v1::{IntroQueueKey, LINKING_BUNDLE_DOMAIN, LinkingBundleBytes};

use super::bundle::{Fields, LinkingBundle};
use super::error::LinkingBundleError;
use super::fingerprint::LinkingFingerprint;
use super::temporary_id::LinkingTemporaryId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::identity::IdentityPublicKey;
use crate::intro_queue_key::intro_queue_key;
use crate::registration_id::RegistrationId;
use pigeon_keys::curve::CurvePublicKey;
use pigeon_keys::kem::KemPublicKey;

/// The device id of every temporary identity (ADR 0025 §2.1): a constant, not
/// a field. It names the intro queue
/// (`SHA-256("pigeon.intro-queue-key.v1" || account_id || 0x01)`), the libsignal
/// address and the responder of the CB1 binding.
pub const LINKING_DEVICE_ID: u8 = 1;

/// [`LINKING_DEVICE_ID`] as a `DeviceId`, built at compile time: a constant
/// outside `1..=127` does not compile, so no caller handles an error that
/// cannot occur.
pub(super) const LINKING_DEVICE: DeviceId = match DeviceId::new(LINKING_DEVICE_ID) {
    Ok(device_id) => device_id,
    Err(_) => panic!("the linking device id is a valid device id"),
};

/// The keys of a bundle after the canonical-form check (step 7), as the types
/// the later steps use.
#[derive(Clone)]
struct CheckedKeys {
    identity: IdentityPublicKey,
    device_key: DeviceAuthPublicKey,
    signed_prekey: CurvePublicKey,
    kyber_prekey: KemPublicKey,
}

/// A linking bundle whose three curve keys are in canonical form and whose
/// account is derived from the identity key (ADR 0025 §2.6.1 steps 7 and 8).
/// **No signature has been checked**: nothing in it is authenticated except
/// that the account is the hash of the identity key the bundle names. Anyone
/// can build a canonical bundle for any key they know.
///
/// It exists so a node can do its lookups, byte-identical retry and caps
/// (steps 9 to 11) with the account id before it spends three signature
/// verifications (step 12). It has no accessor for a key, and cannot be used
/// as a witness.
#[derive(Clone)]
pub struct CanonicalLinkingBundle {
    bundle: LinkingBundle,
    temporary_id: LinkingTemporaryId,
    keys: CheckedKeys,
}

impl CheckedKeys {
    fn of(fields: &Fields) -> Result<Self, LinkingBundleError> {
        fn invalid<E>(_cause: E) -> LinkingBundleError {
            LinkingBundleError::InvalidKey
        }
        Ok(Self {
            identity: IdentityPublicKey::from_serialized(&fields.identity_public_key)
                .map_err(invalid)?,
            device_key: DeviceAuthPublicKey::from_serialized(&fields.device_auth_public_key)
                .map_err(invalid)?,
            signed_prekey: CurvePublicKey::from_serialized(&fields.signed_prekey)
                .map_err(invalid)?,
            kyber_prekey: KemPublicKey::from_serialized(&*fields.kyber_prekey).map_err(invalid)?,
        })
    }
}

impl CanonicalLinkingBundle {
    /// Checks the three curve keys for canonical form (ADR 0001 section 2.9),
    /// then derives the account id from the checked identity key. The
    /// canonical check comes first and nothing is hashed before it, so one
    /// identity has one temporary id. Reached through
    /// [`LinkingBundle::check_keys`], which is where a caller finds it; the
    /// private fields of this type are why the body lives here.
    pub(super) fn from_bundle(bundle: LinkingBundle) -> Result<Self, LinkingBundleError> {
        let keys = CheckedKeys::of(bundle.fields())?;
        let temporary_id = LinkingTemporaryId::of(&keys.identity);
        Ok(Self {
            bundle,
            temporary_id,
            keys,
        })
    }
}

impl CanonicalLinkingBundle {
    /// The temporary id derived from the identity key:
    /// `SHA-256("pigeon.account-id.v1" || identity key)` (spec section 3.13.7).
    /// Not received from anyone, and never an `AccountId`.
    #[must_use]
    pub const fn temporary_id(&self) -> &LinkingTemporaryId {
        &self.temporary_id
    }

    /// The exact bytes, for the node's byte-identical retry comparison
    /// (ADR 0025 §2.6.1 step 9).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        self.bundle.as_bytes()
    }

    /// The creation time of the bundle (unauthenticated until
    /// [`Self::verify`]).
    #[must_use]
    pub const fn created_at_ms(&self) -> u64 {
        self.bundle.created_at_ms()
    }

    /// Verifies the three `XEdDSA` signatures under the identity key, each
    /// with a canonical scalar (`s < L`): the bundle signature over the bytes
    /// rebuilt by ADR 0025 §2.3, then the signed prekey, then the Kyber prekey
    /// (§2.6.1 step 12). The first failure ends the check.
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::InvalidSignature`].
    pub fn verify(self) -> Result<VerifiedLinkingBundle, LinkingBundleError> {
        let fields = self.bundle.fields();
        let identity = &self.keys.identity;
        let signed_message = signed_message(&self.temporary_id, fields);
        let checks: [(&[u8], &[u8; 64]); 3] = [
            (&signed_message, &fields.bundle_signature),
            (
                self.keys.signed_prekey.as_bytes(),
                &fields.signed_prekey_signature,
            ),
            (
                self.keys.kyber_prekey.as_bytes(),
                &fields.kyber_prekey_signature,
            ),
        ];
        for (message, signature) in checks {
            if !identity.verify_xeddsa(message, signature) {
                return Err(LinkingBundleError::InvalidSignature);
            }
        }
        Ok(VerifiedLinkingBundle {
            bundle: self.bundle,
            temporary_id: self.temporary_id,
            keys: self.keys,
        })
    }
}

/// `pigeon.linking-bundle.v1 || temporary id (32) || bundle[0 .. 1817]`, 1 873
/// bytes, rebuilt from the parsed fields (ADR 0025 §2.3, ADR 0011 §2.1).
pub(super) fn signed_message(temporary_id: &LinkingTemporaryId, fields: &Fields) -> Vec<u8> {
    let signed_part = fields.signed_part();
    let mut message =
        Vec::with_capacity(LINKING_BUNDLE_DOMAIN.len() + ACCOUNT_ID_BYTES + signed_part.len());
    message.extend_from_slice(LINKING_BUNDLE_DOMAIN);
    message.extend_from_slice(temporary_id.as_bytes());
    message.extend_from_slice(&signed_part);
    message
}

/// A linking bundle whose structure, key forms, derived account and three
/// signatures were checked on the same bytes (ADR 0025 §2.6.2). The witness
/// that a node needs to open a temporary intro queue and that an existing
/// device needs to build the verified linking target.
///
/// Public data. The fields are private and the only constructor is
/// [`CanonicalLinkingBundle::verify`], in this module: a caller cannot name a
/// raw account, key or byte string and get one.
#[derive(Clone)]
pub struct VerifiedLinkingBundle {
    bundle: LinkingBundle,
    temporary_id: LinkingTemporaryId,
    keys: CheckedKeys,
}

impl VerifiedLinkingBundle {
    /// All checks of ADR 0025 §2.6.1 steps 2, 3, 7, 8 and 12 in order, for a
    /// caller that has nothing to do between them: [`LinkingBundle::check_keys`]
    /// then [`CanonicalLinkingBundle::verify`].
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::InvalidKey`], then
    /// [`LinkingBundleError::InvalidSignature`].
    pub fn verify(bundle: LinkingBundle) -> Result<Self, LinkingBundleError> {
        bundle.check_keys()?.verify()
    }

    /// The existing device's check of a fetched bundle against its code (ADR
    /// 0025 §2.7): the fingerprint first (a byte comparison, before any key
    /// work), then the key forms, then the derived account against the code's
    /// `temporary_account_id`, and only then the three signatures. The account
    /// is compared with the one derived from the verified key, never with a
    /// value the node sent.
    ///
    /// # Errors
    ///
    /// [`LinkingBundleError::FingerprintMismatch`],
    /// [`LinkingBundleError::InvalidKey`],
    /// [`LinkingBundleError::AccountMismatch`] or
    /// [`LinkingBundleError::InvalidSignature`], the first that applies.
    pub fn verify_for_code(
        bundle: LinkingBundle,
        code_account_id: &[u8; ACCOUNT_ID_BYTES],
        code_fingerprint: &LinkingFingerprint,
    ) -> Result<Self, LinkingBundleError> {
        if bundle.fingerprint() != *code_fingerprint {
            return Err(LinkingBundleError::FingerprintMismatch);
        }
        let canonical = bundle.check_keys()?;
        if canonical.temporary_id.as_bytes() != code_account_id {
            return Err(LinkingBundleError::AccountMismatch);
        }
        canonical.verify()
    }

    /// The temporary id: the hash of the identity key, derived (spec section
    /// 3.13.7). Never an `AccountId`.
    #[must_use]
    pub const fn temporary_id(&self) -> &LinkingTemporaryId {
        &self.temporary_id
    }

    /// The temporary device id, always [`LINKING_DEVICE_ID`].
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        LINKING_DEVICE
    }

    /// The key of the temporary intro queue: the intro queue key of (temporary
    /// account, [`LINKING_DEVICE_ID`]), which is also the subject of a
    /// `LINKING_CLOSE` challenge.
    #[must_use]
    pub fn intro_queue_key(&self) -> IntroQueueKey {
        intro_queue_key(self.temporary_id.as_bytes(), LINKING_DEVICE_ID)
    }

    /// The temporary identity public key.
    #[must_use]
    pub const fn identity_public_key(&self) -> &IdentityPublicKey {
        &self.keys.identity
    }

    /// The temporary device authentication public key: the key that proves
    /// every `ReadIntro` and `CloseLinking`.
    #[must_use]
    pub const fn device_auth_public_key(&self) -> &DeviceAuthPublicKey {
        &self.keys.device_key
    }

    /// The registration id of the temporary device.
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        self.bundle.fields().registration_id
    }

    /// The creation time the signer chose, now authenticated.
    #[must_use]
    pub const fn created_at_ms(&self) -> u64 {
        self.bundle.created_at_ms()
    }

    /// The 1 881 bytes, exactly as published.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        self.bundle.as_bytes()
    }

    /// The bundle as the wire carries it, for `PublishLinkingBundle` and
    /// `FetchLinkingBundle`.
    #[must_use]
    pub fn to_wire(&self) -> LinkingBundleBytes {
        LinkingBundleBytes::new(*self.bundle.as_bytes())
    }

    /// The fingerprint of the bundle, for the code of the invitation.
    #[must_use]
    pub fn fingerprint(&self) -> LinkingFingerprint {
        self.bundle.fingerprint()
    }

    /// The keys and ids a session start reads (ADR 0025 §2.8.1).
    pub(super) fn prekey_parts(&self) -> PrekeyParts<'_> {
        PrekeyParts {
            signed_prekey: &self.keys.signed_prekey,
            kyber_prekey: &self.keys.kyber_prekey,
            fields: self.bundle.fields(),
        }
    }
}

/// What the verified linking target copies from a witness.
pub(super) struct PrekeyParts<'a> {
    pub(super) signed_prekey: &'a CurvePublicKey,
    pub(super) kyber_prekey: &'a KemPublicKey,
    pub(super) fields: &'a Fields,
}

impl fmt::Debug for CanonicalLinkingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanonicalLinkingBundle")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for VerifiedLinkingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedLinkingBundle")
            .finish_non_exhaustive()
    }
}
