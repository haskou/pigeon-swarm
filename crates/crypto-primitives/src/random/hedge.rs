// SPDX-License-Identifier: AGPL-3.0-only
//! The hedged derivation C1 of ADR 0013 section 3.2 and the client hedge key
//! `HK` of row 4.
//!
//! `hedged(S, X, R, domain, context)` is HKDF-SHA-256 with `R` as the extract
//! salt over `S ‖ X`, expanded with `domain ‖ 0x00 ‖ context`: unpredictable
//! when `R` or `S` is good. Nothing here takes `R`, a label, or an output
//! length that the domain does not fix: a [`HedgeDomain`] is one row of the ADR
//! table and owns the length of its `X`, the fields of its context (each a fixed
//! length, or an AAD whose `u16` BE length prefix this module writes), and the
//! length of its output. A shape that does not match is refused before `R` is
//! drawn, so one input has one encoding and no caller can omit or forge a
//! prefix. `R` is drawn inside, from the aborting path (an all-zero `R` aborts).
//! Rows: ADR 0013 section 3.9, `random/hedge.rs`.

use hkdf::{Hkdf, HkdfExtract};
use pigeon_crypto_base::secret::Secret;
use sha2::Sha256;
#[cfg(feature = "test-support")]
use std::sync::{Mutex, PoisonError};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use super::{R_LEN, draw_nonzero_r};
use crate::local_protection::RootKey;

/// Length of the hedge key `HK`, of a root key and of the 32-byte secrets that
/// are the `X` of a nonce row.
const KEY_LEN: usize = 32;
/// Length of the 64 canonical seed bytes, the `S` of the root-key row.
const SEED_LEN: usize = 64;
/// Length of the process context: `u64` BE start time ‖ `u64` BE counter.
const PROCESS_CONTEXT_LEN: usize = 16;
/// Length of an AES-256-GCM nonce.
const NONCE_LEN: usize = 12;
/// Length of the salt of a wrap.
const SALT_LEN: usize = 16;
/// Length of the preamble that a wrap salt is bound to.
const PREAMBLE_LEN: usize = 4;
/// Length of the format version byte that a database key is bound to.
const VERSION_LEN: usize = 1;
/// Length of the history versions ‖ process context of an object id.
const OBJECT_CONTEXT_LEN: usize = 3 + PROCESS_CONTEXT_LEN;
/// Length of a history object id.
const OBJECT_ID_LEN: usize = 32;
/// Length of one try of a uniform draw.
const UNIFORM_TRY_LEN: usize = 8;

/// `info` of `HK` (ADR 0013 row 4).
const HEDGE_KEY_LABEL: &[u8] = b"pigeon.random.hedge-key.v1";
/// `info` of the root key (ADR 0013 row 3).
const ROOT_KEY_LABEL: &[u8] = b"pigeon.random.root-key.v1";

/// The client hedge key `HK` (ADR 0013 section 3.2, row 4):
/// `HKDF-Expand(HKDF-Extract(salt = none, IKM = root key), "pigeon.random.hedge-key.v1", 32)`.
///
/// The secret `S` of every hedged value made while a profile is unlocked. It
/// is derived when needed and never stored; deriving it rather than using the
/// root key keeps the root key out of every other derivation. A secret type in
/// a locked block: zeroized on drop, no byte exit, no `Debug`, `Display`,
/// `Clone`, `PartialEq` or `Serialize`; the only reader is [`hedged`].
pub struct HedgeKey(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for HedgeKey {}

impl HedgeKey {
    /// `HK` of a root key.
    ///
    /// # Errors
    ///
    /// [`HedgeError`] never in practice (32 bytes is a valid HKDF length);
    /// typed so that nothing panics.
    pub fn derive(root_key: &RootKey) -> Result<Self, HedgeError> {
        let mut hedge_key = Self(Secret::zeroed());
        Hkdf::<Sha256>::new(None, root_key.hedge_input())
            .expand(HEDGE_KEY_LABEL, hedge_key.0.fill_in_place())
            .map_err(|_| HedgeError)?;
        Ok(hedge_key)
    }

    /// A key of the given bytes, for the tests of the callers.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn from_test_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let mut hedge_key = Self(Secret::zeroed());
        hedge_key.0.fill_in_place().copy_from_slice(&bytes);
        hedge_key
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub fn test_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }
}

/// HKDF refused the length of `HK` (unreachable for 32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HedgeError;

impl core::fmt::Display for HedgeError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("the hedge key derive refused its output length")
    }
}

impl std::error::Error for HedgeError {}

/// The inputs do not have the shape that the domain's row fixes: a wrong length
/// of `X`, of a context field or of the output, a wrong number of context
/// fields, an AAD above 65535 bytes, a plaintext above `u32::MAX` bytes, or the
/// entry that does not match the row's `X`. Refused before `R` is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeError;

impl core::fmt::Display for ShapeError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("the hedged inputs do not have the shape of their domain")
    }
}

impl std::error::Error for ShapeError {}

/// One row of ADR 0013 section 3.3 whose `S` is `HK`: its label, the shape of
/// its inputs and its output length. Closed (not `non_exhaustive`): a new row is
/// a new variant, reviewed with its label in the ADR table. The rows 5 to 9 are
/// the wrap and the device and database keys, 20 the T1 value, 22 the history
/// object id, 23 to 30 the sealed-record nonces and the mailbox scalars, 32 to
/// 34 and 36 the uniform draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HedgeDomain {
    /// Row 5: the Argon2 salt or the no-password HKDF salt of a wrap.
    WrapSalt,
    /// Row 6: the AES-GCM nonce of a root-key wrap.
    WrapNonce,
    /// Row 7: the `SQLCipher` database key.
    DatabaseKey,
    /// Row 8: the AES-GCM nonce of the wrapped database key.
    DatabaseKeyNonce,
    /// Row 9: the device auth key of an unlocked profile.
    DeviceAuthKey,
    /// Row 23: the AES-GCM nonce of the wrapped device auth key.
    DeviceAuthKeyNonce,
    /// Row 20: the 32-byte value of the T1 kind `os-keychain`.
    OsKeychainValue,
    /// Row 24: the AES-GCM nonce of the sealed private prekeys.
    PrivatePrekeysNonce,
    /// Row 29: the AES-GCM nonce of the sealed seed.
    SeedNonce,
    /// Row 26: a mailbox key `MK`.
    MailboxKey,
    /// Row 28: the AES-GCM nonce of a sealed mailbox key.
    MailboxKeyNonce,
    /// Row 27: a mailbox write key `WK`.
    MailboxWriteKey,
    /// Row 28: the AES-GCM nonce of a sealed mailbox write key.
    MailboxWriteKeyNonce,
    /// Row 30: the AES-GCM nonce of a sealed received write key.
    ReceivedWriteKeyNonce,
    /// Row 22: the object id of a history object.
    HistoryObjectId,
    /// Row 32: the rotation delay of a uniform draw.
    RotationDelay,
    /// Row 33: the re-check interval of a uniform draw.
    RecheckInterval,
    /// Row 34: the node of a re-check, a uniform draw.
    RecheckNode,
    /// Row 36: the retry jitter of the outbox, a uniform draw.
    OutboxRetryJitter,
}

/// What a row fixes about its `X`.
#[derive(Clone, Copy)]
enum Extra {
    /// `X` is empty.
    None,
    /// `X` is a secret of exactly this many bytes.
    Fixed(usize),
    /// `X = u32 BE length ‖ plaintext`, the plaintext given in pieces.
    Pieces,
}

/// What a row fixes about one field of its context.
#[derive(Clone, Copy)]
enum Field {
    /// A field of exactly this many bytes.
    Fixed(usize),
    /// An AAD, written as `u16 BE length ‖ bytes`.
    Aad,
}

/// The shape of one row: `X`, the context fields in order, the output length.
struct Shape {
    extra: Extra,
    context: &'static [Field],
    output: usize,
}

/// The process context of a row that is made many times (ADR 0013 section 3.2).
const PROCESS: &[Field] = &[Field::Fixed(PROCESS_CONTEXT_LEN)];
/// The AAD of a sealed record.
const AAD: &[Field] = &[Field::Aad];
/// The preamble of a wrap.
const PREAMBLE: &[Field] = &[Field::Fixed(PREAMBLE_LEN)];
/// The format version of a record.
const VERSION: &[Field] = &[Field::Fixed(VERSION_LEN)];
/// The history versions and process context of an object id.
const OBJECT: &[Field] = &[Field::Fixed(OBJECT_CONTEXT_LEN)];

impl HedgeDomain {
    /// The registered label (`pigeon.random.*`), private to this module.
    const fn label(self) -> &'static [u8] {
        match self {
            Self::WrapSalt => b"pigeon.random.wrap-salt.v1",
            Self::WrapNonce => b"pigeon.random.wrap-nonce.v1",
            Self::DatabaseKey => b"pigeon.random.database-key.v1",
            Self::DatabaseKeyNonce => b"pigeon.random.database-key-nonce.v1",
            Self::DeviceAuthKey => b"pigeon.random.device-auth-key.v1",
            Self::DeviceAuthKeyNonce => b"pigeon.random.device-auth-key-nonce.v1",
            Self::OsKeychainValue => b"pigeon.random.os-keychain-value.v1",
            Self::PrivatePrekeysNonce => b"pigeon.random.private-prekeys-nonce.v1",
            Self::SeedNonce => b"pigeon.random.seed-nonce.v1",
            Self::MailboxKey => b"pigeon.random.mailbox-key.v1",
            Self::MailboxKeyNonce => b"pigeon.random.mailbox-key-nonce.v1",
            Self::MailboxWriteKey => b"pigeon.random.mailbox-write-key.v1",
            Self::MailboxWriteKeyNonce => b"pigeon.random.mailbox-write-key-nonce.v1",
            Self::ReceivedWriteKeyNonce => b"pigeon.random.received-write-key-nonce.v1",
            Self::HistoryObjectId => b"pigeon.random.history-object-id.v1",
            Self::RotationDelay => b"pigeon.random.rotation-delay.v1",
            Self::RecheckInterval => b"pigeon.random.recheck-interval.v1",
            Self::RecheckNode => b"pigeon.random.recheck-node.v1",
            Self::OutboxRetryJitter => b"pigeon.random.outbox-retry-jitter.v1",
        }
    }

    /// The shape of the row, the one table of the inputs.
    const fn shape(self) -> Shape {
        let (extra, context, output) = match self {
            Self::WrapSalt => (Extra::None, PREAMBLE, SALT_LEN),
            Self::DatabaseKey => (Extra::None, VERSION, KEY_LEN),
            Self::WrapNonce
            | Self::DatabaseKeyNonce
            | Self::DeviceAuthKeyNonce
            | Self::MailboxKeyNonce
            | Self::MailboxWriteKeyNonce
            | Self::ReceivedWriteKeyNonce => (Extra::Fixed(KEY_LEN), AAD, NONCE_LEN),
            Self::SeedNonce => (Extra::Fixed(SEED_LEN), AAD, NONCE_LEN),
            Self::PrivatePrekeysNonce => (Extra::Pieces, AAD, NONCE_LEN),
            Self::DeviceAuthKey
            | Self::OsKeychainValue
            | Self::MailboxKey
            | Self::MailboxWriteKey => (Extra::None, PROCESS, KEY_LEN),
            Self::HistoryObjectId => (Extra::Pieces, OBJECT, OBJECT_ID_LEN),
            Self::RotationDelay
            | Self::RecheckInterval
            | Self::RecheckNode
            | Self::OutboxRetryJitter => (Extra::None, PROCESS, UNIFORM_TRY_LEN),
        };
        Shape {
            extra,
            context,
            output,
        }
    }
}

/// The hedged value of `domain` for `hedge_key`, with `X = extra` and
/// `context`, written into `out`, from a fresh `R`.
///
/// `extra` is the plaintext secret that the row binds (empty for a row with no
/// `X`); `context` lists the fields of the row's context in the order of the
/// ADR table, an AAD without its length prefix. `out` is the row's output.
///
/// # Errors
///
/// [`ShapeError`] when `extra`, a field of `context` or `out` has another length
/// than the row fixes, or when the row takes its `X` in pieces
/// ([`hedged_pieces`]); refused before `R` is drawn. A generator failure aborts
/// the process instead (ADR 0013 section 3.6).
pub fn hedged(
    domain: HedgeDomain,
    hedge_key: &HedgeKey,
    extra: &[u8],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ShapeError> {
    derive_checked(None, domain, hedge_key, Entry::Plain(extra), context, out)
}

/// [`hedged`] for a row whose `X` is a variable-length plaintext, given in
/// `extra` pieces whose concatenation is the plaintext: `X = u32 BE length ‖
/// plaintext`, the length written here. The pieces are fed to HMAC one after the
/// other and never joined.
///
/// # Errors
///
/// [`ShapeError`] as [`hedged`], when the pieces together are longer than
/// `u32::MAX` bytes, and when the row has no variable `X`.
pub fn hedged_pieces(
    domain: HedgeDomain,
    hedge_key: &HedgeKey,
    extra: &[&[u8]],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ShapeError> {
    derive_checked(None, domain, hedge_key, Entry::Pieces(extra), context, out)
}

/// The root key hedged with the seed (ADR 0013 row 3): `S` = the 64 canonical
/// seed bytes, no `X`, `context` = the 16 bytes of the process context, from a
/// fresh `R`.
pub(crate) fn hedged_root_key(
    seed: &[u8; SEED_LEN],
    context: &[u8; PROCESS_CONTEXT_LEN],
    out: &mut [u8; KEY_LEN],
) {
    let mut info = Vec::with_capacity(ROOT_KEY_LABEL.len() + 1 + context.len());
    info.extend_from_slice(ROOT_KEY_LABEL);
    info.push(0x00);
    info.extend_from_slice(context);
    derive_from_pieces(None, seed, &[], &info, out);
}

/// A node row of ADR 0013 (rows 38 to 40, `crate::node_keys`): `S` is the
/// operator hedge key `OHK` or a node hedge key `NHK`, not `HK`, so these rows
/// are no [`HedgeDomain`]. `extra` is the row's `X` (empty or the 32-byte
/// plaintext) and `info` the row's `domain ‖ 0x00 ‖ context`, built and checked
/// by the caller; `R` is fresh (an all-zero `R` aborts).
pub(crate) fn hedged_node_value(secret: &[u8; KEY_LEN], extra: &[u8], info: &[u8], out: &mut [u8]) {
    derive_from_pieces(None, secret, &[extra], info, out);
}

/// The `X` of a hedged call, by the entry that carries it.
#[derive(Clone, Copy)]
enum Entry<'a> {
    /// The plaintext of a row with an empty or a fixed `X`.
    Plain(&'a [u8]),
    /// The pieces of the plaintext of a row with a variable `X`.
    Pieces(&'a [&'a [u8]]),
}

/// The checks of the shape, then the derivation: the entry must match the
/// row's `X`.
fn derive_checked(
    r: Option<&[u8; R_LEN]>,
    domain: HedgeDomain,
    hedge_key: &HedgeKey,
    entry: Entry<'_>,
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ShapeError> {
    let shape = domain.shape();
    let info = info_of(domain, &shape, context, out.len())?;
    let length_prefix;
    let mut ikm: Vec<&[u8]> = Vec::new();
    match (shape.extra, entry) {
        (Extra::None, Entry::Plain([])) => {}
        (Extra::Fixed(length), Entry::Plain(extra)) if extra.len() == length => ikm.push(extra),
        (Extra::Pieces, Entry::Pieces(pieces)) => {
            length_prefix = pieces_length(pieces)?;
            ikm.push(&length_prefix);
            ikm.extend_from_slice(pieces);
        }
        _ => return Err(ShapeError),
    }
    derive_from_pieces(r, hedge_key.0.expose(), &ikm, &info, out);
    Ok(())
}

/// The `u32` big-endian length of the concatenated `pieces`.
fn pieces_length(pieces: &[&[u8]]) -> Result<[u8; 4], ShapeError> {
    let mut total: u64 = 0;
    for piece in pieces {
        total = total
            .checked_add(u64::try_from(piece.len()).map_err(|_| ShapeError)?)
            .ok_or(ShapeError)?;
    }
    u32::try_from(total)
        .map(u32::to_be_bytes)
        .map_err(|_| ShapeError)
}

/// `domain ‖ 0x00 ‖ context`, each AAD written as `u16 BE length ‖ bytes`;
/// the fields and the output length are checked against the row's shape.
fn info_of(
    domain: HedgeDomain,
    shape: &Shape,
    context: &[&[u8]],
    output_len: usize,
) -> Result<Vec<u8>, ShapeError> {
    if output_len != shape.output || context.len() != shape.context.len() {
        return Err(ShapeError);
    }
    let mut info = Vec::from(domain.label());
    info.push(0x00);
    for (field, bytes) in shape.context.iter().zip(context) {
        match field {
            Field::Fixed(length) if bytes.len() == *length => {}
            Field::Fixed(_) => return Err(ShapeError),
            Field::Aad => {
                let length = u16::try_from(bytes.len()).map_err(|_| ShapeError)?;
                info.extend_from_slice(&length.to_be_bytes());
            }
        }
        info.extend_from_slice(bytes);
    }
    Ok(info)
}

/// C1 over `secret` and the `ikm` pieces, fed to HMAC one after the other
/// (never joined into a buffer): extract with `R` as the salt, wipe the PRK copy
/// at once, expand with `info`. `r` is `None` for a fresh draw (an all-zero `R`
/// aborts) and a given `R` only in the known-answer tests.
fn derive_from_pieces(
    r: Option<&[u8; R_LEN]>,
    secret: &[u8],
    ikm: &[&[u8]],
    info: &[u8],
    out: &mut [u8],
) {
    let mut drawn = Zeroizing::new([0_u8; R_LEN]);
    if let Some(given) = r {
        drawn.copy_from_slice(given);
    } else {
        draw_nonzero_r(&mut drawn);
    }
    let mut extract = HkdfExtract::<Sha256>::new(Some(&drawn[..]));
    extract.input_ikm(secret);
    for piece in ikm {
        extract.input_ikm(piece);
    }
    let (mut prk, expander) = extract.finalize();
    prk[..].zeroize();
    // The output length is fixed by the row (at most 64 bytes), far below
    // HKDF-SHA-256's limit of 255 · 32 bytes, so the only error of `expand`
    // cannot happen.
    let _cannot_fail = expander.expand(info, out);
}

/// The `R` planted for the process, if any: one scope at a time, because the
/// tests run one per process (nextest) and a scope is held by its test.
#[cfg(feature = "test-support")]
static PLANTED_R: Mutex<Option<[u8; R_LEN]>> = Mutex::new(None);

/// Replaces the fresh `R` by the planted one, if any.
#[cfg(feature = "test-support")]
#[inline(never)]
pub(super) fn plant_r(r: &mut [u8; R_LEN]) {
    if let Some(planted) = *PLANTED_R.lock().unwrap_or_else(PoisonError::into_inner) {
        *r = planted;
    }
}

/// Runs `body` with every hedged draw of the process using `r` (a constant
/// generator, ADR 0013 rule 3.8.2). Only with the `test-support` feature; a
/// product artifact holds no symbol of it (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
#[inline(never)]
pub fn with_planted_r(r: [u8; R_LEN], body: &mut dyn FnMut()) {
    /// Clears the planted `R` when the scope ends, also when `body` panics.
    struct Unplant;
    impl Drop for Unplant {
        fn drop(&mut self) {
            *PLANTED_R.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }
    *PLANTED_R.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
    let _unplant = Unplant;
    body();
}

/// [`with_planted_r`] for a body that returns a value, for the tests of this
/// crate.
#[cfg(test)]
pub(crate) fn planted<T>(r: [u8; R_LEN], body: impl FnOnce() -> T) -> T {
    let mut body = Some(body);
    let mut result = None;
    with_planted_r(r, &mut || result = body.take().map(|run| run()));
    result.expect("the body ran once")
}

/// [`hedged`] with a given `R`, for the known-answer tests of the callers.
///
/// # Errors
///
/// As [`hedged`].
#[cfg(feature = "test-support")]
#[inline(never)]
pub fn derive_with(
    r: &[u8; R_LEN],
    domain: HedgeDomain,
    hedge_key: &HedgeKey,
    extra: &[u8],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ShapeError> {
    derive_checked(
        Some(r),
        domain,
        hedge_key,
        Entry::Plain(extra),
        context,
        out,
    )
}

/// [`hedged_pieces`] with a given `R`, for the known-answer tests of the callers.
///
/// # Errors
///
/// As [`hedged_pieces`].
#[cfg(feature = "test-support")]
#[inline(never)]
pub fn derive_pieces_with(
    r: &[u8; R_LEN],
    domain: HedgeDomain,
    hedge_key: &HedgeKey,
    extra: &[&[u8]],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ShapeError> {
    derive_checked(
        Some(r),
        domain,
        hedge_key,
        Entry::Pieces(extra),
        context,
        out,
    )
}

#[cfg(test)]
mod tests;
