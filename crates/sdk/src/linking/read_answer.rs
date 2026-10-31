// SPDX-License-Identifier: AGPL-3.0-only
//! What one `ReadIntro` answer means to the new device (ADR 0025 section 2.8.3,
//! "Paging a capped answer" and "The confirm"; card PS-828): which blobs are
//! new, what to confirm, and whether more may follow.
//!
//! The node ends an answer at [`MAX_GET_BLOBS`] blobs or at
//! [`MAX_GET_RESPONSE_BLOB_BYTES`] of blob bytes and does not say that it
//! stopped, so [`answer_is_full`] decides from the blobs alone. Every blob is
//! named here, by [`blob_name`], from the bytes this device holds. A name the
//! node sent with the answer is never used: the adapter drops it, so a node
//! cannot make this code deduplicate, skip or confirm anything by lying about a
//! name.

use std::collections::{BTreeSet, HashSet};

use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_proto::mailbox_v1::{
    IntroBlobName,
    limits::{MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

/// An answer with more blob bytes than this is full: 768 KiB, the response cap
/// minus the largest blob (ADR 0025 section 2.8.3, "Full answer"). A node that
/// stops at the byte cap does so only because the next blob, at most
/// [`MAX_BLOB_BYTES`], did not fit, so a truncated answer always holds more
/// than this; one of this size or less cannot have left a blob out.
pub(super) const FULL_ANSWER_BLOB_BYTES: usize = MAX_GET_RESPONSE_BLOB_BYTES - MAX_BLOB_BYTES;

/// The name the node gives `blob`: its `SHA-256`, computed here from the bytes.
pub(super) fn blob_name(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

/// Whether the node may have left blobs out of an answer holding `blobs`: it
/// holds [`MAX_GET_BLOBS`] blobs, or more than [`FULL_ANSWER_BLOB_BYTES`] bytes
/// of them. A count-only rule is an escape when the per-queue cap is above
/// 1 MiB (ADR 0025 R2).
pub(super) fn answer_is_full(blobs: &[Vec<u8>]) -> bool {
    let bytes = blobs
        .iter()
        .fold(0_usize, |total, blob| total.saturating_add(blob.len()));
    blobs.len() >= MAX_GET_BLOBS || bytes > FULL_ANSWER_BLOB_BYTES
}

/// One answer, split into what to judge and what to confirm.
pub(super) struct ReadAnswer {
    /// The blobs whose name this invitation had not handed out before, oldest
    /// first. A blob that comes back after a failed confirm is not here.
    pub(super) fresh: Vec<Vec<u8>>,
    /// The distinct names of every blob of the answer, in ascending order:
    /// those judged now and those judged in an earlier round that came back.
    pub(super) names: Vec<IntroBlobName>,
    /// The node may have left blobs out ([`answer_is_full`]).
    pub(super) full: bool,
}

impl ReadAnswer {
    /// Splits `blobs` against `handed_out`, the names already given to the
    /// checks, and adds the fresh names to it.
    pub(super) fn of(blobs: Vec<Vec<u8>>, handed_out: &mut HashSet<IntroBlobName>) -> Self {
        let full = answer_is_full(&blobs);
        let mut names = BTreeSet::new();
        let mut fresh = Vec::new();
        for blob in blobs {
            let name = blob_name(&blob);
            names.insert(name);
            if handed_out.insert(name) {
                fresh.push(blob);
            }
        }
        Self {
            fresh,
            names: names.into_iter().collect(),
            full,
        }
    }
}

#[cfg(test)]
mod tests;
