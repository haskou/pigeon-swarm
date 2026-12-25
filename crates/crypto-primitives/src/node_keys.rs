// SPDX-License-Identifier: AGPL-3.0-only
//! The node key blocks (ADR 0031 sections 5.1, 5.2 and 6.2; ADR 0013 rows 11,
//! 12, 37 to 40 and 45): the operator key, the node secret of one network and
//! its node hedge key `NHK`, each a locked block with no byte exit.
//!
//! The operator key seals and opens the 60-byte body (nonce ‖ ciphertext ‖ tag)
//! of a sealed node key file under AES-256-GCM; its AES key and its hedge key
//! `OHK` (row 37) are made inside each call and never returned. A new node
//! secret (row 39, `S = OHK`) or identity seed (row 40, `S = NHK`) leaves this
//! module only sealed, under a nonce hedged over its plaintext and the AAD (row
//! 38). The `NHK` also hedges the challenge nonce of a node (row 12) and the
//! admission token (row 45), each from the process context that `pigeon-crypto`
//! makes. The labels are private, no row is a `HedgeDomain`, and a shape that
//! does not fit is refused before `R` is drawn. The slot, the file header and
//! the AAD are built in `pigeon-crypto`. Details: ADR 0013 section 3.9,
//! `node_keys.rs`.

use core::fmt;

use hkdf::Hkdf;
use pigeon_crypto_base::secret::Secret;
use pigeon_keys::aead::{self, WrapKey};
use pigeon_keys::error::KeysError;
use sha2::Sha256;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::lengths::{KEY_LEN, NONCE_LEN, PROCESS_CONTEXT_LEN, TAG_LEN};
use crate::random::all_zero;
use crate::random::hedge::{ShapeError, hedged_node_value};

/// Length of the sealed body of a node key file: nonce ‖ ciphertext ‖ tag.
const BODY_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// The longest network id, the most its one-byte length can say (ADR 0031
/// section 5.2).
const MAX_NETWORK_ID_LEN: usize = 255;
/// The longest AAD: `pigeon.node.sealed-key.v1` (25) ‖ version, kind, n (3) ‖
/// the longest network id (ADR 0031 section 5.2).
const MAX_AAD_LEN: usize = 25 + 3 + MAX_NETWORK_ID_LEN;

/// `info` of `OHK` (ADR 0013 row 37).
const OPERATOR_HEDGE_KEY_LABEL: &[u8] = b"pigeon.random.operator-hedge-key.v1";
/// `info` of `NHK` (ADR 0013 row 11).
const NODE_HEDGE_KEY_LABEL: &[u8] = b"pigeon.random.node-hedge-key.v1";
/// Domain of a node challenge nonce (ADR 0013 row 12).
const CHALLENGE_NONCE_LABEL: &[u8] = b"pigeon.random.challenge-nonce.v1";
/// Domain of an admission token (ADR 0013 row 45).
const ADMISSION_TOKEN_LABEL: &[u8] = b"pigeon.random.admission-token.v1";
/// Domain of the nonce of a sealed node key file (ADR 0013 row 38).
const NODE_FILE_NONCE_LABEL: &[u8] = b"pigeon.random.node-file-nonce.v1";
/// Domain of a node secret (ADR 0013 row 39).
const NODE_SECRET_LABEL: &[u8] = b"pigeon.random.node-secret.v1";
/// Domain of a node identity seed (ADR 0013 row 40).
const NODE_IDENTITY_KEY_LABEL: &[u8] = b"pigeon.random.node-identity-key.v1";

/// The operator key (ADR 0031 section 5.1): the 32 bytes of the operator key
/// file in a locked block, never all zero. A secret type: zeroized on drop, no
/// `Debug`, `Display`, `Clone`, `PartialEq`, `Serialize` or byte exit; its
/// AES-256-GCM key and its hedge key `OHK` are made inside each seal or open.
pub struct OperatorKey(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for OperatorKey {}

/// The node secret of one network (ADR 0031 section 2, ADR 0013 row 39): the
/// one input of its node hedge key. A secret type with no byte exit, built only
/// by [`OperatorKey::open_node_secret`].
pub struct NodeSecret(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for NodeSecret {}

/// The node hedge key `NHK` of one network (ADR 0013 section 3.2 and row 11):
/// plain HKDF of a node secret. A secret type with no byte exit; the `S` of the
/// identity seed (row 40).
pub struct NodeHedgeKey(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for NodeHedgeKey {}

/// The operator key file holds 32 zero bytes (ADR 0031 section 5.1 rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllZeroKey;

impl fmt::Display for AllZeroKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the operator key is all zero")
    }
}

impl std::error::Error for AllZeroKey {}

/// Why a sealed body did not open. Carries no byte of a key or a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The tag does not verify: another operator key, or a changed nonce,
    /// ciphertext, tag or AAD.
    TagMismatch,
    /// The AEAD refused its key or nonce (unreachable: their lengths are fixed
    /// by their types).
    Internal,
}

impl fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TagMismatch => "the sealed node key does not authenticate",
            Self::Internal => "an internal step of the node key open failed",
        })
    }
}

impl std::error::Error for OpenError {}

impl OperatorKey {
    /// The key of the 32 bytes read from the operator key file, copied in
    /// place; the one home of the all-zero refusal (ADR 0031 section 5.1 rule 4).
    ///
    /// # Errors
    ///
    /// [`AllZeroKey`] when every byte is zero.
    pub fn from_file_bytes(bytes: &[u8; KEY_LEN]) -> Result<Self, AllZeroKey> {
        let mut key = Self(Secret::zeroed());
        key.0.fill_in_place().copy_from_slice(bytes);
        if all_zero(key.0.expose()) {
            return Err(AllZeroKey);
        }
        Ok(key)
    }

    /// A new node secret (ADR 0013 row 39), sealed at once: `S = OHK`, no `X`,
    /// context `context ‖ u8 len(network id) ‖ network id`; returns the body
    /// `nonce ‖ ciphertext ‖ tag` under `aad` (row 38).
    ///
    /// # Errors
    ///
    /// [`ShapeError`] for an AAD over 283 bytes or a network id over 255 bytes,
    /// before `R` is drawn, and for the unreachable refusal of the AEAD.
    pub fn seal_new_node_secret(
        &self,
        aad: &[u8],
        context: &[u8; PROCESS_CONTEXT_LEN],
        network_id: &[u8],
    ) -> Result<[u8; BODY_LEN], ShapeError> {
        let info = drawn_value_info(NODE_SECRET_LABEL, aad, context, network_id)?;
        let operator_hedge_key = self.operator_hedge_key();
        let mut node_secret = Secret::<[u8; KEY_LEN]>::zeroed();
        hedged_node_value(
            operator_hedge_key.expose(),
            &[],
            &info,
            node_secret.fill_in_place(),
        );
        self.seal(&operator_hedge_key, aad, &node_secret)
    }

    /// A new identity seed of the network of `node_secret` (ADR 0013 row 40),
    /// sealed at once: `S = NHK` derived here, no `X`, the context of row 39;
    /// returns the body under `aad` (row 38).
    ///
    /// # Errors
    ///
    /// As [`OperatorKey::seal_new_node_secret`].
    pub fn seal_new_identity_seed(
        &self,
        node_secret: &NodeSecret,
        aad: &[u8],
        context: &[u8; PROCESS_CONTEXT_LEN],
        network_id: &[u8],
    ) -> Result<[u8; BODY_LEN], ShapeError> {
        let info = drawn_value_info(NODE_IDENTITY_KEY_LABEL, aad, context, network_id)?;
        let node_hedge_key = NodeHedgeKey::derive(node_secret);
        let mut seed = Secret::<[u8; KEY_LEN]>::zeroed();
        hedged_node_value(node_hedge_key.0.expose(), &[], &info, seed.fill_in_place());
        self.seal(&self.operator_hedge_key(), aad, &seed)
    }

    /// Opens the body of a node secret file under `aad` into a new node secret.
    ///
    /// # Errors
    ///
    /// [`OpenError::TagMismatch`] when the tag does not verify (no value is
    /// built), [`OpenError::Internal`] (unreachable).
    pub fn open_node_secret(
        &self,
        aad: &[u8],
        body: &[u8; BODY_LEN],
    ) -> Result<NodeSecret, OpenError> {
        let mut node_secret = NodeSecret(Secret::zeroed());
        self.open_into(aad, body, node_secret.0.fill_in_place())?;
        Ok(node_secret)
    }

    /// Opens the body of an identity seed file or of a `pnet` key file under
    /// `aad`, which separates the kinds, into `out`, the locked block of the
    /// value in `pigeon-crypto`.
    ///
    /// # Errors
    ///
    /// As [`OperatorKey::open_node_secret`]; `out` is all zero after an error.
    pub fn open_block_into(
        &self,
        aad: &[u8],
        body: &[u8; BODY_LEN],
        out: &mut [u8; KEY_LEN],
    ) -> Result<(), OpenError> {
        self.open_into(aad, body, out)
    }

    /// Seals the `pnet` key of a private network under `aad` (row 38), for the
    /// tests: the only sealer of that kind, and no product build compiles it
    /// (ADR 0031 section 5.8).
    ///
    /// # Errors
    ///
    /// [`ShapeError`] for an AAD over 283 bytes, before `R` is drawn, and for
    /// the unreachable refusal of the AEAD.
    #[cfg(feature = "test-support")]
    #[inline(never)]
    pub fn seal_network_key_for_tests(
        &self,
        aad: &[u8],
        pnet_key: &[u8; KEY_LEN],
    ) -> Result<[u8; BODY_LEN], ShapeError> {
        check_aad_len(aad)?;
        let mut plaintext = Secret::<[u8; KEY_LEN]>::zeroed();
        plaintext.fill_in_place().copy_from_slice(pnet_key);
        self.seal(&self.operator_hedge_key(), aad, &plaintext)
    }

    /// `OHK` (ADR 0013 row 37): plain HKDF of this key, made for one seal.
    fn operator_hedge_key(&self) -> Secret<[u8; KEY_LEN]> {
        plain_hkdf(self.0.expose(), OPERATOR_HEDGE_KEY_LABEL)
    }

    /// The AES-256-GCM key of this operator key, for one seal or open.
    fn wrap_key(&self) -> WrapKey {
        let mut secret = Secret::<[u8; KEY_LEN]>::zeroed();
        secret.fill_in_place().copy_from_slice(self.0.expose());
        WrapKey::new(secret)
    }

    /// Seals `plaintext` under `aad`: the nonce of row 38 (`S = OHK`, `X` =
    /// the plaintext, context `u16 BE len(AAD) ‖ AAD`), then AES-256-GCM.
    fn seal(
        &self,
        operator_hedge_key: &Secret<[u8; KEY_LEN]>,
        aad: &[u8],
        plaintext: &Secret<[u8; KEY_LEN]>,
    ) -> Result<[u8; BODY_LEN], ShapeError> {
        let mut nonce = [0_u8; NONCE_LEN];
        hedged_node_value(
            operator_hedge_key.expose(),
            plaintext.expose(),
            &nonce_info(aad)?,
            &mut nonce,
        );
        let mut body = [0_u8; BODY_LEN];
        let (head, tag) = body.split_at_mut(NONCE_LEN + KEY_LEN);
        let (nonce_part, ciphertext) = head.split_at_mut(NONCE_LEN);
        nonce_part.copy_from_slice(&nonce);
        ciphertext.copy_from_slice(plaintext.expose());
        let Ok(made) = aead::seal_wrap(&self.wrap_key(), &nonce, aad, ciphertext) else {
            ciphertext.zeroize();
            return Err(ShapeError);
        };
        tag.copy_from_slice(&made);
        Ok(body)
    }

    /// Decrypts the ciphertext of `body` into `out` and checks the tag; any
    /// failure zeroes `out`, which holds unauthenticated bytes then.
    fn open_into(
        &self,
        aad: &[u8],
        body: &[u8; BODY_LEN],
        out: &mut [u8; KEY_LEN],
    ) -> Result<(), OpenError> {
        let (nonce, rest) = body
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(OpenError::Internal)?;
        let (ciphertext, tag) = rest
            .split_first_chunk::<KEY_LEN>()
            .ok_or(OpenError::Internal)?;
        let tag = <&[u8; TAG_LEN]>::try_from(tag).map_err(|_| OpenError::Internal)?;
        out.copy_from_slice(ciphertext);
        aead::open_wrap(&self.wrap_key(), nonce, aad, out, tag).map_err(|error| {
            out.zeroize();
            match error {
                KeysError::DecryptionFailed => OpenError::TagMismatch,
                _ => OpenError::Internal,
            }
        })
    }
}

impl NodeHedgeKey {
    /// `NHK` of a node secret (ADR 0013 row 11): plain HKDF, no `R`.
    #[must_use]
    pub fn derive(node_secret: &NodeSecret) -> Self {
        Self(plain_hkdf(node_secret.0.expose(), NODE_HEDGE_KEY_LABEL))
    }

    /// A node challenge nonce (ADR 0013 row 12): `S = NHK`, no `X`, context =
    /// the process `context` (start time ‖ counter), from a fresh `R`.
    #[must_use]
    pub fn challenge_nonce(&self, context: &[u8; PROCESS_CONTEXT_LEN]) -> [u8; KEY_LEN] {
        let mut nonce = [0_u8; KEY_LEN];
        self.hedged_by_context(CHALLENGE_NONCE_LABEL, context, &mut nonce);
        nonce
    }

    /// An admission token (ADR 0013 row 45), written into `out`: `S = NHK`, no
    /// `X`, context = the process `context`, from a fresh `R`. The caller's
    /// block receives the secret; no copy is returned.
    pub fn admission_token_into(
        &self,
        context: &[u8; PROCESS_CONTEXT_LEN],
        out: &mut [u8; KEY_LEN],
    ) {
        self.hedged_by_context(ADMISSION_TOKEN_LABEL, context, out);
    }

    /// The hedged value of a row with `S = NHK`, no `X` and the process
    /// context: `info = label ‖ 0x00 ‖ context`.
    fn hedged_by_context(
        &self,
        label: &[u8],
        context: &[u8; PROCESS_CONTEXT_LEN],
        out: &mut [u8; KEY_LEN],
    ) {
        let info = [label, &[0x00], context].concat();
        hedged_node_value(self.0.expose(), &[], &info, out);
    }

    /// The bytes, for the canary scans and the vectors of the tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn test_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }
}

impl NodeSecret {
    /// The bytes, for the canary scans of the tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn test_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }
}

/// `HKDF-Expand(HKDF-Extract(salt = none, IKM = key), label, 32)`, written in
/// place (rows 11 and 37).
fn plain_hkdf(key: &[u8; KEY_LEN], label: &[u8]) -> Secret<[u8; KEY_LEN]> {
    let mut output = Secret::<[u8; KEY_LEN]>::zeroed();
    // 32 bytes is far below HKDF-SHA-256's limit of 255 · 32 bytes, so the only
    // error of `expand` cannot happen.
    let _cannot_fail = Hkdf::<Sha256>::new(None, key).expand(label, output.fill_in_place());
    output
}

/// `info` of row 39 or 40: `label ‖ 0x00 ‖ context ‖ u8 len(network id) ‖
/// network id`, after the shape of the seal (its AAD and network id) is checked.
fn drawn_value_info(
    label: &[u8],
    aad: &[u8],
    context: &[u8; PROCESS_CONTEXT_LEN],
    network_id: &[u8],
) -> Result<Vec<u8>, ShapeError> {
    check_aad_len(aad)?;
    // The one-byte length refuses a network id over 255 bytes.
    let network_id_len = u8::try_from(network_id.len()).map_err(|_| ShapeError)?;
    Ok([label, &[0x00], context, &[network_id_len], network_id].concat())
}

/// Refuses an AAD that no slot of a sealed node key file has.
const fn check_aad_len(aad: &[u8]) -> Result<(), ShapeError> {
    if aad.len() > MAX_AAD_LEN {
        return Err(ShapeError);
    }
    Ok(())
}

/// `info` of row 38: `label ‖ 0x00 ‖ u16 BE len(AAD) ‖ AAD`.
fn nonce_info(aad: &[u8]) -> Result<Vec<u8>, ShapeError> {
    let aad_len = u16::try_from(aad.len()).map_err(|_| ShapeError)?;
    Ok([NODE_FILE_NONCE_LABEL, &[0x00], &aad_len.to_be_bytes(), aad].concat())
}

#[cfg(test)]
mod error_tests;
#[cfg(test)]
mod tests;
