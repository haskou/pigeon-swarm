// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an intro blob (ADR 0025 section 2.8.3, "The confirm"): the
//! `SHA-256` of its bytes, computed by `pigeon-crypto` (the node never hashes,
//! ADR 0004).
//!
//! Why the content hash and not the row id or a random tag: the row id is a
//! counter shared by every queue of the node, so the gaps between the ids a
//! reader sees would tell it how many intro blobs others wrote in the meantime;
//! a random tag would need a schema change or a second table kept in step with
//! every delete. The content hash tells the reader nothing it does not already
//! hold (the blob), is the same on every read and after a restart, needs no
//! storage, and is the name the mailbox store already gives a blob. Two
//! identical blobs of one queue share a name; a confirm of that name deletes
//! both, and the reader has processed that content either way.

use pigeon_crypto::mailbox_write_proof::{BLOB_DIGEST_LEN, BlobDigest};
use pigeon_proto::mailbox_v1::{IntroBlobName, limits::INTRO_BLOB_NAME_BYTES};

const _: () = assert!(BLOB_DIGEST_LEN == INTRO_BLOB_NAME_BYTES);

/// The name of the intro blob `blob`.
#[must_use]
pub fn intro_blob_name(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_blobs_have_different_names() {
        assert_ne!(intro_blob_name(b"first"), intro_blob_name(b"second"));
    }
}
