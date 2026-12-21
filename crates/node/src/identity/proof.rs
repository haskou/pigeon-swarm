// SPDX-License-Identifier: AGPL-3.0-only
//! Step 7 of the start (ADR 0031 section 5.3 rules 2 and 9; ADR 0034 sections
//! 2.6 and 2.7): the proof of work of the public key of the public instance.
//!
//! [`ensure_proof`] reads `node-proof.public.v1` under the held data directory
//! lock and uses it when it verifies for the key at the grind target; any other
//! content (a wrong length, another version, another key, fewer bits) is ground
//! again for the same key and written by the replacing atomic write of
//! `pigeon_platform::key_files`. A file that cannot be read for a reason other
//! than "absent" (a link, a file that is not regular, another owner, open to
//! others) refuses the start and is not replaced. The key files are never read
//! or written here: the function takes the public key only, so a regrind never
//! changes a `PeerId`.

use pigeon_crypto::node_pow::{
    NodeProof, PowDifficulty, ProofRefusal, SolveRefusal, solve_node_proof, verify_node_proof,
};
use pigeon_platform::{
    data_dir::DataDirLock,
    key_files::{SealedFileError, read_node_proof, replace_node_proof},
};

#[cfg(test)]
pub(crate) mod test_vectors;
#[cfg(test)]
mod tests;

/// Where the proof the node holds came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofOrigin {
    /// The stored file verified at the target and was not written.
    Stored,
    /// Ground at this start and written.
    Ground,
}

/// The node's own proof for its key at the grind target: a stored proof was
/// verified at the target; a ground one was found at it and is verified at every
/// later start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnProof {
    proof: NodeProof,
    origin: ProofOrigin,
}

impl OwnProof {
    /// The proof `stored`, when it verifies for `key` at `target`.
    ///
    /// # Errors
    ///
    /// The refusal of `verify_node_proof`.
    pub fn from_stored(
        key: &[u8; 32],
        stored: &[u8],
        target: PowDifficulty,
    ) -> Result<Self, ProofRefusal> {
        verify_node_proof(key, stored, target).map(|proof| Self {
            proof,
            origin: ProofOrigin::Stored,
        })
    }

    /// The proof.
    #[must_use]
    pub const fn proof(&self) -> NodeProof {
        self.proof
    }

    /// Whether it was stored or ground.
    #[must_use]
    pub const fn origin(&self) -> ProofOrigin {
        self.origin
    }
}

/// Why step 7 failed.
#[derive(Debug, thiserror::Error)]
pub enum ProofFileError {
    /// The proof file exists and cannot be read (never "absent").
    #[error(transparent)]
    Read(#[from] SealedFileError),
    /// The new proof could not be written.
    #[error(
        "cannot write the proof file node-proof.public.v1; check the disk and the data directory"
    )]
    Write(#[source] std::io::Error),
    /// The key of the identity is not a node key, or no nonce gives it a proof
    /// (never for a key the node made).
    #[error("the node key cannot carry a proof of work")]
    Key(#[source] SolveRefusal),
}

/// The difficulty the node grinds its own proof at: the larger of the accepted
/// difficulty and the one of its release, so it never demands of others more
/// than it holds (ADR 0034 section 2.7).
#[must_use]
pub fn grind_target(accepted: PowDifficulty, own: PowDifficulty) -> PowDifficulty {
    accepted.max(own)
}

/// The proof of `key` at `target`: the stored one when it verifies, else a
/// ground one, written before it is returned. Grinds for about `2^target`
/// hashes: call it off the swarm loop.
///
/// # Errors
///
/// [`ProofFileError`]: the stored file cannot be read, the key is not a node
/// key, or the new proof cannot be written.
pub fn ensure_proof(
    lock: &mut DataDirLock,
    key: &[u8; 32],
    target: PowDifficulty,
) -> Result<OwnProof, ProofFileError> {
    if let Some(stored) = read_node_proof(lock)? {
        match OwnProof::from_stored(key, &stored, target) {
            Ok(own) => return Ok(own),
            Err(refusal) => {
                tracing::debug!(%refusal, "stored proof of work not valid; grinding a new one");
            }
        }
    }
    tracing::info!(
        bits = target.bits(),
        "grinding the proof of work of the node key; the node listens when it is stored"
    );
    let proof = solve_node_proof(key, target).map_err(ProofFileError::Key)?;
    replace_node_proof(lock.proof_target(), &proof.to_bytes()).map_err(ProofFileError::Write)?;
    Ok(OwnProof {
        proof,
        origin: ProofOrigin::Ground,
    })
}
