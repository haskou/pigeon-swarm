// SPDX-License-Identifier: AGPL-3.0-only
//! Dual identity signatures: `XEdDSA` and ML-DSA-87 over the same bytes (ADR
//! 0012 section 2.8, user decision Q7 of 2026-10-23; card PS-265).
//!
//! The records `IdentityDoc`, `DeviceList`, `Profile` (and later the
//! governance operations) carry both signatures and a verifier requires both:
//!
//! ```text
//! message   = domain || fields          the same bytes for both signatures
//! classical = `XEdDSA`(identity key, message)                    64 bytes (libsignal)
//! pq        = ML-DSA-87.Sign(ξ, message, context = domain)     4 627 bytes (FIPS 204)
//! ```
//!
//! The domain is the record's registered signing domain (ADR 0011 section 2.2)
//! and doubles as the FIPS 204 context string; the record card (PS-020) owns
//! the domain constants and the `fields` encoding. A record with one signature,
//! a malformed second one, swapped fields, a wrong domain or a PQ key other
//! than the pinned one is refused. Lengths are checked before any decode, and
//! nothing here panics on network input.

use core::fmt;

use crate::error::CryptoError;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::{self, IdentityPqKey, IdentityPqPublicKey, PQ_SIGNATURE_LEN};
use crate::keys::signature_scalar_is_canonical;

/// Length of an `XEdDSA` signature.
pub const CLASSICAL_SIGNATURE_LEN: usize = 64;

/// The two signatures of a dual-signed record. Not secret.
///
/// Built only by [`dual_sign`] or, for received records, by
/// [`DualSignature::from_parts`], which checks both lengths: a missing or
/// truncated second signature cannot be represented.
#[derive(Clone, PartialEq, Eq)]
pub struct DualSignature {
    classical: [u8; CLASSICAL_SIGNATURE_LEN],
    post_quantum: Box<[u8; PQ_SIGNATURE_LEN]>,
}

impl DualSignature {
    /// The two signature fields of a received record.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] unless `classical` is exactly 64
    /// bytes and `post_quantum` exactly 4 627 bytes (so an empty, missing or
    /// swapped field is refused before any decode).
    pub fn from_parts(classical: &[u8], post_quantum: &[u8]) -> Result<Self, CryptoError> {
        let classical: [u8; CLASSICAL_SIGNATURE_LEN] = classical
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let post_quantum: [u8; PQ_SIGNATURE_LEN] = post_quantum
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(Self {
            classical,
            post_quantum: Box::new(post_quantum),
        })
    }

    /// The `XEdDSA` signature field.
    #[must_use]
    pub const fn classical(&self) -> &[u8; CLASSICAL_SIGNATURE_LEN] {
        &self.classical
    }

    /// The ML-DSA-87 signature field.
    #[must_use]
    pub fn post_quantum(&self) -> &[u8; PQ_SIGNATURE_LEN] {
        &self.post_quantum
    }
}

/// Shows only the two lengths, never signature bytes (code review of PS-265,
/// criterion 7 of PS-020): 9 KiB of hex in a log line is noise, and a log is
/// no place to copy a signature from.
impl fmt::Debug for DualSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DualSignature")
            .field("classical_len", &self.classical.len())
            .field("post_quantum_len", &self.post_quantum.len())
            .finish()
    }
}

/// Signs `domain || fields` with the identity key (`XEdDSA`) and with the
/// ML-DSA-87 key (`domain` as the context).
///
/// Both keys must come from the same seed (`Seed::identity` and
/// `Seed::identity_pq`): the PQ key carries the identity public key of its
/// seed, and a pair from two seeds is refused before the domain check and
/// before any signature (ADR 0012 section 2.8, Plan), so no product path
/// signs a record whose PQ key the account never had.
///
/// # Errors
///
/// [`CryptoError::UnpairedIdentityKeys`] when `identity_pq` was not derived
/// from the seed of `identity`;
/// [`CryptoError::InvalidDomain`] for a domain that is empty, longer than 255
/// bytes or not graphic ASCII (no space, no control byte);
/// [`CryptoError::Internal`] if a library refuses
/// to sign. A generator failure aborts the process (ADR 0013 section 3.6).
pub fn dual_sign(
    identity: &IdentityPrivateKey,
    identity_pq: &IdentityPqKey,
    domain: &[u8],
    fields: &[u8],
) -> Result<DualSignature, CryptoError> {
    // A 33-byte compare of public values, before any other work.
    if identity.public_key()?.serialize() != *identity_pq.paired_identity_key() {
        return Err(CryptoError::UnpairedIdentityKeys);
    }
    sign_both(identity, identity_pq, domain, fields)
}

/// [`dual_sign`] without the pairing check: signs with an identity key and a
/// PQ key of another seed, as only a test may (a conflicting record of the
/// same account, ADR 0012 section 2.8). Crate-private, and compiled only for
/// tests and the `test-support` feature, which only dev-dependencies enable.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn dual_sign_unpaired(
    identity: &IdentityPrivateKey,
    identity_pq: &IdentityPqKey,
    domain: &[u8],
    fields: &[u8],
) -> Result<DualSignature, CryptoError> {
    sign_both(identity, identity_pq, domain, fields)
}

/// The one signing body of [`dual_sign`] and `dual_sign_unpaired`: the domain
/// check, then both signatures over `domain || fields`.
fn sign_both(
    identity: &IdentityPrivateKey,
    identity_pq: &IdentityPqKey,
    domain: &[u8],
    fields: &[u8],
) -> Result<DualSignature, CryptoError> {
    check_domain(domain)?;
    let message = [domain, fields].concat();
    let classical: [u8; CLASSICAL_SIGNATURE_LEN] = identity.curve_key().sign(&message)?;
    let post_quantum = identity_pq.sign(&message, domain)?;
    Ok(DualSignature {
        classical,
        post_quantum,
    })
}

/// Verifies both signatures of a record; both must hold. The `XEdDSA`
/// signature is checked first and the ML-DSA-87 one only if that passed (ADR
/// 0014 section 2.5 step 5).
///
/// `identity_pq` must come from a trusted place: the PQ key field inside the
/// dual-signed `IdentityDoc` fields (so the classical identity signature
/// covers it), or the key pinned for the account. Never a key taken from an
/// unsigned field or from the record being verified: then anyone's ML-DSA key
/// and signature would pass next to a valid classical signature (test
/// `dual_signature::tests::a_pq_key_taken_from_outside_the_signed_fields_proves_nothing`).
///
/// `pinned_pq` is the PQ key this verifier saw earlier for the account, if
/// any: a different `identity_pq` is refused before any signature work (a
/// pinned PQ key is never replaced, ADR 0012 section 2.8; a new key needs a new
/// label and a new record format).
///
/// # Errors
///
/// [`CryptoError::PinnedKeyChanged`] for a PQ key other than the pinned one;
/// [`CryptoError::InvalidDomain`] for a malformed domain;
/// [`CryptoError::InvalidSignature`] if either signature does not verify.
pub fn dual_verify(
    identity: &IdentityPublicKey,
    identity_pq: &IdentityPqPublicKey,
    pinned_pq: Option<&IdentityPqPublicKey>,
    domain: &[u8],
    fields: &[u8],
    signature: &DualSignature,
) -> Result<(), CryptoError> {
    if pinned_pq.is_some_and(|pinned| pinned != identity_pq) {
        return Err(CryptoError::PinnedKeyChanged);
    }
    check_domain(domain)?;
    let message = [domain, fields].concat();
    // The classical signature first, and ML-DSA-87 only if it passed (ADR 0014
    // section 2.5 step 5): the expensive check is spent only on a record that
    // already carries a valid classical signature, on every node in the same
    // order. Both are still required. Everything here is public (keys,
    // message, signatures), so the time can tell which one failed without
    // telling anything secret.
    if !classical_signature_holds(identity, &message, &signature.classical) {
        return Err(CryptoError::InvalidSignature);
    }
    #[cfg(test)]
    verification_count::record_post_quantum_check();
    #[cfg(feature = "test-support")]
    crate::work_count::record_post_quantum_signature_check();
    if identity_pq::verify(
        identity_pq,
        &message,
        domain,
        signature.post_quantum.as_slice(),
    ) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

/// Whether `signature` is a valid `XEdDSA` signature of `identity` over
/// `message`, with a canonical scalar.
///
/// The one place where an identity signature has its `s < L` check and its
/// test counter: [`dual_verify`] and the classical-only proof of an identity
/// conflict
/// ([`IdentityConflict::prove`](crate::identity_records::identity_conflict::IdentityConflict::prove))
/// both verify through it, so neither can drop the check alone. `s < L` is
/// required on top of libsignal, which alone also accepts `s + L` (ADR 0011
/// section 2.6, "One encoding of the classical signature"); a non-canonical
/// scalar is refused before the check and is not counted.
pub(crate) fn classical_signature_holds(
    identity: &IdentityPublicKey,
    message: &[u8],
    signature: &[u8; CLASSICAL_SIGNATURE_LEN],
) -> bool {
    signature_scalar_is_canonical(signature) && {
        #[cfg(test)]
        verification_count::record_classical_check();
        identity.verify_xeddsa(message, signature)
    }
}

/// A domain is 1 to 255 bytes (the FIPS 204 context limit) of graphic ASCII
/// (`!` to `~`: no space, no control byte).
/// Which domains exist is the registry's business (ADR 0001 section 2.3 [A4],
/// ADR 0011); this only keeps the context string well formed.
fn check_domain(domain: &[u8]) -> Result<(), CryptoError> {
    let well_formed = !domain.is_empty()
        && domain.len() <= identity_pq::MAX_CONTEXT_LEN
        && domain.iter().all(u8::is_ascii_graphic);
    if well_formed {
        Ok(())
    } else {
        Err(CryptoError::InvalidDomain)
    }
}

/// How many signature checks [`dual_verify`] ran on this thread, for tests
/// that must show a path does no signature work (ADR 0014 section 2.4: a
/// stale list with nothing new, and the tombstones a `CONFLICT` list teaches,
/// are not verified a second time). Thread-local, so parallel tests never
/// see each other's counts; compiled only for this crate's own unit tests,
/// so no counter exists in a release build.
#[cfg(test)]
pub(crate) mod verification_count {
    use std::cell::Cell;

    thread_local! {
        static CLASSICAL: Cell<u32> = const { Cell::new(0) };
        static POST_QUANTUM: Cell<u32> = const { Cell::new(0) };
    }

    /// The checks run since the last [`take`], by algorithm.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct Counts {
        /// `XEdDSA` signatures that were actually checked (a non-canonical
        /// scalar is refused before the check and is not counted).
        pub(crate) classical: u32,
        /// ML-DSA-87 signatures that were actually checked.
        pub(crate) post_quantum: u32,
    }

    /// The counts of one `dual_verify` that ran both checks.
    pub(crate) const ONE_DUAL_VERIFY: Counts = Counts {
        classical: 1,
        post_quantum: 1,
    };

    /// No signature work at all.
    pub(crate) const NONE: Counts = Counts {
        classical: 0,
        post_quantum: 0,
    };

    pub(super) fn record_classical_check() {
        CLASSICAL.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn record_post_quantum_check() {
        POST_QUANTUM.with(|count| count.set(count.get() + 1));
    }

    /// Returns the counts of this thread and resets them to zero. Call it once
    /// before the step under test to drop earlier work (fixtures verify too),
    /// and once after to read the step's own.
    pub(crate) fn take() -> Counts {
        Counts {
            classical: CLASSICAL.with(|count| count.replace(0)),
            post_quantum: POST_QUANTUM.with(|count| count.replace(0)),
        }
    }
}

#[cfg(test)]
mod tests;
