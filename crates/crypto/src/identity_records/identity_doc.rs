// SPDX-License-Identifier: AGPL-3.0-only
//! `IdentityDoc`: the record that carries the account's two public keys, so
//! the one every other record of the account is checked against.

use pigeon_proto::identity_records::{
    IdentityDoc, IdentityRecordFields, NetworkId, RecordExtras, Signed,
};

use super::{AccountKeys, RecordCodec, RecordSigner, verify_decoded_with};
use crate::account::AccountId;
use crate::error::RecordError;
use crate::identity::IdentityPublicKey;
use crate::identity_pq::IdentityPqPublicKey;
use crate::signature_gate::{Gated, Slot};

/// An `IdentityDoc` whose canonical form, account binding, version and both
/// signatures were checked. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedIdentityDoc {
    keys: AccountKeys,
    version: u64,
    network_ids: Vec<NetworkId>,
    extras: RecordExtras,
}

impl VerifiedIdentityDoc {
    /// Verifies a received `IdentityDoc` for `expected_account`.
    ///
    /// The identity key must be canonical, the PQ key exactly 2 592 bytes, and
    /// the two keys must hash to `expected_account` (spec section 3.13.7)
    /// before any signature; the record's `account_id` must be that account,
    /// the version must be newer than `known_version` (spec §3.1), and both
    /// signatures must verify under the record's own two keys; the PQ key is
    /// inside the bytes the classical signature covers (ADR 0012 section 2.8).
    /// `pinned_pq` is the PQ key this verifier pinned for the account, if any:
    /// a different one is refused.
    ///
    /// # Errors
    ///
    /// The first check that fails, as a [`RecordError`].
    pub fn verify(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
    ) -> Result<Self, RecordError> {
        Self::verify_with(bytes, expected_account, pinned_pq, known_version, || Ok(()))
    }

    /// [`Self::verify`] for a node: `slot` is asked after every check that needs
    /// no signature and right before the first signature.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify`].
    pub fn verify_gated(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
        slot: &mut Slot<'_>,
    ) -> Result<Self, Gated<RecordError>> {
        Self::verify_with(bytes, expected_account, pinned_pq, known_version, || {
            slot.before_signature()
        })
    }

    /// The one body of [`Self::verify`] and [`Self::verify_gated`].
    fn verify_with<R: From<RecordError>>(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<Self, R> {
        // Both keys hash to the account before any signature (spec section
        // 3.13.7): a doc with another PQ key next to the real classical key names
        // another account and costs no signature verify.
        let (signed, keys) = decode_with_keys(bytes)?;
        if keys.account_id != *expected_account {
            return Err(RecordError::WrongAccount.into());
        }
        verify_decoded_with(&signed, &keys, pinned_pq, known_version, before_signature)?;
        let Signed { fields, .. } = signed;
        Ok(Self {
            keys,
            version: fields.version,
            network_ids: fields.network_ids,
            extras: fields.extras,
        })
    }

    /// The account's keys, to verify its `DeviceList` and `Profile` and to pin
    /// the PQ key.
    #[must_use]
    pub const fn keys(&self) -> &AccountKeys {
        &self.keys
    }

    /// The record version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The networks that list the identity, in ascending order.
    #[must_use]
    pub fn network_ids(&self) -> &[NetworkId] {
        &self.network_ids
    }

    /// The capabilities and extensions, as signed (spec §3.10.3).
    #[must_use]
    pub const fn extras(&self) -> &RecordExtras {
        &self.extras
    }
}

/// The account the two keys of an `IdentityDoc` name: a lookup key, never a
/// proof.
///
/// It runs the steps of [`VerifiedIdentityDoc::verify`] that need no signature
/// and no expected account, with the same body: decode, canonical identity
/// key, exact 2 592-byte PQ key, then the `AccountId` of both keys (spec
/// section 3.13.7). It checks neither the record's `account_id` field nor any
/// signature, so the doc may be forged: a caller uses the result only to find
/// which account to check, then verifies the same bytes with
/// [`VerifiedIdentityDoc::verify`] (or compares the doc's PQ key with a pin it
/// holds). The result is never stored, cached or pinned as trust. It gives no
/// [`AccountKeys`]: those come only from a verified doc or the own seed.
///
/// # Errors
///
/// [`RecordError::Encoding`] when the bytes are not a canonical `IdentityDoc`;
/// [`RecordError::InvalidKey`] when a key is not in canonical form.
pub fn account_of_doc(bytes: &[u8]) -> Result<AccountId, RecordError> {
    let (_, keys) = decode_with_keys(bytes)?;
    Ok(keys.account_id)
}

/// The one decode of an `IdentityDoc`, shared by [`account_of_doc`] and
/// [`VerifiedIdentityDoc::verify`]: the canonical record, its two keys in
/// canonical form and the `AccountId` computed from both. No signature.
fn decode_with_keys(bytes: &[u8]) -> Result<(Signed<IdentityDoc>, AccountKeys), RecordError> {
    let signed = <IdentityDoc as RecordCodec>::decode(bytes)?;
    let identity = IdentityPublicKey::from_serialized(&signed.fields.identity_public_key)
        .map_err(|_| RecordError::InvalidKey)?;
    let identity_pq =
        IdentityPqPublicKey::from_bytes(signed.fields.identity_pq_public_key.as_slice())
            .map_err(|_| RecordError::InvalidKey)?;
    let keys = AccountKeys::of(identity, identity_pq);
    Ok((signed, keys))
}

impl RecordSigner<'_> {
    /// Signs an `IdentityDoc` of `version` listing `network_ids`, with both
    /// keys of the account. The list is sorted and deduplicated first, so
    /// the caller does not have to (the record has one order). `replaces` is
    /// the account's own doc this one replaces, `None` for the first: its
    /// unknown capabilities and unknown non-critical extensions are carried
    /// into the new doc byte-exact (spec §3.10.3, writer carry-forward).
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when `replaces` is another account's doc;
    /// [`RecordError::Encoding`] when the list breaks a structural rule (too
    /// many networks); [`RecordError::Internal`] if a library refuses to sign.
    pub fn identity_doc(
        &self,
        version: u64,
        network_ids: Vec<NetworkId>,
        replaces: Option<&VerifiedIdentityDoc>,
    ) -> Result<Vec<u8>, RecordError> {
        let extras = match replaces {
            Some(previous) if previous.keys.account_id != self.keys().account_id => {
                return Err(RecordError::WrongAccount);
            }
            Some(previous) => IdentityDoc::carried_from(&previous.extras),
            None => RecordExtras::empty(),
        };
        self.sign(IdentityDoc {
            extras,
            ..identity_doc_fields(self.keys(), version, network_ids)
        })
    }
}

/// The fields of an `IdentityDoc` of `version` carrying both keys of `keys`
/// and `network_ids`, sorted and deduplicated (the record has one order), with
/// no capability and no extension.
pub(super) fn identity_doc_fields(
    keys: &AccountKeys,
    version: u64,
    network_ids: Vec<NetworkId>,
) -> IdentityDoc {
    let mut network_ids = network_ids;
    network_ids.sort_unstable();
    network_ids.dedup();
    IdentityDoc {
        account_id: *keys.account_id().as_bytes(),
        version,
        identity_public_key: keys.identity_public_key().serialize(),
        identity_pq_public_key: Box::new(*keys.identity_pq_public_key().as_bytes()),
        network_ids,
        extras: RecordExtras::empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::IdentityPqKeyHash;
    use crate::identity::IdentityPrivateKey;
    use crate::identity_pq::IdentityPqKey;
    use crate::work_count::{self, WorkCounts};

    /// Fixed lengths of spec section 3.13.7: the `pq_key_hash` input (prefix,
    /// kind byte, 2 592-byte key) and the `AccountId` input (prefix, identity
    /// key, kind byte, `pq_key_hash`). Literals, so a changed input length is seen.
    const PQ_KEY_HASH_INPUT_BYTES: usize = 2623;
    const ACCOUNT_ID_INPUT_BYTES: usize = 86;

    /// The identity key and the PQ key of a test mother seed, both derived from it.
    fn keys_of(
        seed: fn() -> Result<crate::seed::Seed, crate::error::SeedError>,
    ) -> (IdentityPrivateKey, IdentityPqKey) {
        let seed = seed().expect("canonical");
        (
            seed.identity().expect("identity"),
            seed.identity_pq().expect("pq"),
        )
    }

    /// The `IdentityDoc` of test account A, signed by its own seed pair.
    fn doc_of_account_a() -> Vec<u8> {
        let (identity, identity_pq) = keys_of(crate::mothers::seed_a);
        RecordSigner::new(&identity, &identity_pq)
            .expect("the pair of one seed")
            .identity_doc(1, Vec::new(), None)
            .expect("signed")
    }

    /// `bytes` re-encoded after `change` of its fields, without re-signing.
    fn tampered(bytes: &[u8], change: impl FnOnce(&mut IdentityDoc)) -> Vec<u8> {
        let mut signed = <IdentityDoc as RecordCodec>::decode(bytes).expect("decodes");
        change(&mut signed.fields);
        <IdentityDoc as RecordCodec>::encode(&signed).expect("encodes")
    }

    /// `bytes` with a PQ key field one byte short: the tag of field 4 and the
    /// varint of 2 592 (`0xa0 0x14`) become 2 591 (`0x9f 0x14`), and the last key
    /// byte is dropped. Built on the wire because the proto type cannot hold a
    /// key of another length.
    fn with_a_short_pq_key(bytes: &[u8], identity_key: &[u8; 33]) -> Vec<u8> {
        let mut marker = identity_key.to_vec();
        marker.extend_from_slice(&[0x22, 0xa0, 0x14]);
        let field = bytes
            .windows(marker.len())
            .position(|window| window == marker.as_slice())
            .expect("field 4 follows the identity key")
            + identity_key.len();
        let key_end = field + 3 + 2592;
        let mut short = bytes[..field].to_vec();
        short.extend_from_slice(&[0x22, 0x9f, 0x14]);
        short.extend_from_slice(&bytes[field + 3..key_end - 1]);
        short.extend_from_slice(&bytes[key_end..]);
        short
    }

    /// Account A's own doc names account A, the `AccountId` of its two keys.
    #[test]
    fn the_account_of_a_doc_is_the_account_of_its_two_keys() {
        let own = crate::mothers::account_keys_a().expect("account a");
        let expected = AccountId::of(
            own.identity_public_key(),
            &IdentityPqKeyHash::of(own.identity_pq_public_key()),
        );
        assert_eq!(&expected, own.account_id());
        assert_eq!(account_of_doc(&doc_of_account_a()), Ok(expected));
    }

    /// A lookup key, never a proof: the unsigned `account_id` field does not
    /// move the result, and the verifier refuses the same bytes for that account.
    #[test]
    fn the_account_of_a_doc_comes_from_its_keys_and_not_from_its_account_field() {
        let own = crate::mothers::account_keys_a().expect("account a");
        let other = crate::mothers::account_keys_b().expect("account b");
        let claimed = tampered(&doc_of_account_a(), |fields| {
            fields.account_id = *other.account_id().as_bytes();
        });
        assert_eq!(account_of_doc(&claimed), Ok(*own.account_id()));
        assert_eq!(
            VerifiedIdentityDoc::verify(&claimed, own.account_id(), None, None),
            Err(RecordError::WrongAccount)
        );
    }

    /// F6 mode (b): the classical key of account A with the PQ key of account B
    /// is a third account. Mode (a), the same pair under A's `account_id` field,
    /// names that third account too, so a check of A's account refuses it.
    #[test]
    fn a_doc_with_the_same_classical_key_and_another_pq_key_names_another_account() {
        let (identity, _) = keys_of(crate::mothers::seed_a);
        let (_, foreign_pq) = keys_of(crate::mothers::seed_b);
        let victim = crate::mothers::account_keys_a().expect("account a");
        let third = AccountId::of(
            victim.identity_public_key(),
            &IdentityPqKeyHash::of(&foreign_pq.public_key().expect("pq public")),
        );
        assert_ne!(&third, victim.account_id());
        let shared = RecordSigner::shared_classical_key_identity_doc_for_tests(
            &identity,
            &foreign_pq,
            2,
            Vec::new(),
        )
        .expect("signed");
        assert_eq!(account_of_doc(&shared), Ok(third));
        let conflicting = RecordSigner::conflicting_identity_doc_for_tests(
            &identity,
            &victim,
            &foreign_pq,
            2,
            Vec::new(),
        )
        .expect("signed");
        assert_eq!(account_of_doc(&conflicting), Ok(third));
    }

    /// The canonical-form checks of the verifier run first: a second encoding
    /// of the identity key and a PQ key one byte short name no account.
    #[test]
    fn a_doc_with_a_non_canonical_identity_key_or_a_short_pq_key_names_no_account() {
        let own = crate::mothers::account_keys_a().expect("account a");
        let aliased = tampered(&doc_of_account_a(), |fields| {
            fields.identity_public_key[32] |= 0x80; // bit 255 set: a second encoding
        });
        assert_eq!(account_of_doc(&aliased), Err(RecordError::InvalidKey));
        let short =
            with_a_short_pq_key(&doc_of_account_a(), &own.identity_public_key().serialize());
        assert_eq!(
            account_of_doc(&short),
            Err(RecordError::Encoding(
                pigeon_proto::identity_records::RecordEncodingError::FieldLength {
                    field: pigeon_proto::identity_records::RecordField::IdentityPqPublicKey,
                    len: 2591,
                }
            ))
        );
    }

    /// The work of one lookup: one canonical key check, one `pq_key_hash` input
    /// and one `AccountId` input hashed, and no signature checked.
    #[test]
    fn the_account_of_a_doc_costs_two_hashes_and_no_signature() {
        let bytes = doc_of_account_a();
        work_count::reset();
        assert!(account_of_doc(&bytes).is_ok());
        assert_eq!(
            work_count::take(),
            WorkCounts {
                classical_signature_checks: 0,
                post_quantum_signature_checks: 0,
                canonical_key_checks: 1,
                hashed_bytes: PQ_KEY_HASH_INPUT_BYTES + ACCOUNT_ID_INPUT_BYTES,
            }
        );
    }
}
