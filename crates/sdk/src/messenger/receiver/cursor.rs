// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver remembers about the blobs of one source, in memory only.
//!
//! The node returns the whole queue, oldest first, and deletes only what a
//! confirm names, so the receiver cannot count blobs: an index cursor skips an
//! honest blob after the node drops an older one (expiry, or another reader's
//! confirm). The receiver names every blob by the digest of the exact bytes it
//! read (the `SHA-256` the write proof of its `Put` signs, spec section 4.5.9)
//! and never by a name the node told it.
//!
//! Three sets of digests per source, each pruned to the digests of the latest
//! answer, so none holds more than [`MAX_GET_BLOBS`] digests:
//!
//! - `handled`: blobs that were opened, or refused for good, and are not
//!   opened again while the node still serves them (a confirm may be pending or
//!   lost);
//! - `due`: handled blobs whose confirm is to be sent: the ones refused for
//!   good, and the ones whose outcome the caller has taken;
//! - `delivered`: blobs whose outcome [`Receiver::poll`](super::Receiver::poll)
//!   returned and whose confirm waits for the caller to have the message
//!   stored or shown.
//!
//! A blob refused for a local cause is in none of them: it is opened again on
//! every poll. No digest is written to disk or to a log.

use std::collections::BTreeSet;

use pigeon_crypto::mailbox_write_proof::BlobDigest;
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

/// The digest of one blob: the `SHA-256` of its exact bytes, ordered by its
/// bytes so a set of them is ascending and has no repeat.
pub(super) type Digest = [u8; 32];

/// The digest of `blob`, computed here from the bytes this device holds.
pub(super) fn digest_of(blob: &[u8]) -> Digest {
    *BlobDigest::of(blob).as_bytes()
}

/// What the receiver remembers about one source (module documentation).
#[derive(Default)]
pub(super) struct SourceCursor {
    handled: BTreeSet<Digest>,
    due: BTreeSet<Digest>,
    delivered: BTreeSet<Digest>,
}

impl SourceCursor {
    /// Whether the blob with `digest` was already handled.
    pub(super) fn is_handled(&self, digest: &Digest) -> bool {
        self.handled.contains(digest)
    }

    /// Drops every digest that the latest answer does not hold: the node no
    /// longer serves that blob, so nothing is left to confirm or to skip.
    pub(super) fn keep_only(&mut self, answer: &BTreeSet<Digest>) {
        self.handled.retain(|digest| answer.contains(digest));
        self.due.retain(|digest| answer.contains(digest));
        self.delivered.retain(|digest| answer.contains(digest));
    }

    /// The blob can never open: it is handled and its confirm is due now.
    pub(super) fn refused_for_good(&mut self, digest: Digest) {
        self.handled.insert(digest);
        self.due.insert(digest);
    }

    /// The blob opened: it is handled, and its confirm waits for the caller
    /// ([`SourceCursor::deliver`]).
    pub(super) fn opened(&mut self, digest: Digest) {
        self.handled.insert(digest);
    }

    /// The outcome of the blob went to the caller, who has not confirmed that
    /// the message is stored or shown yet.
    pub(super) fn deliver(&mut self, digest: Digest) {
        self.delivered.insert(digest);
    }

    /// The caller has the outcomes it was given: their confirms are due.
    pub(super) fn release_delivered(&mut self) {
        self.due.append(&mut self.delivered);
    }

    /// The digests whose confirm is due, in batches that a confirm takes.
    pub(super) fn due_batches(&self) -> Vec<Vec<Digest>> {
        confirm_batches(self.due.iter().copied())
    }

    /// The node applied the confirm of `batch`: nothing of it is due any more.
    /// The digests stay handled until the node stops serving them.
    pub(super) fn confirmed(&mut self, batch: &[Digest]) {
        for digest in batch {
            self.due.remove(digest);
        }
    }
}

/// `digests` as confirm lists: distinct, strictly ascending, 1 to
/// [`MAX_GET_BLOBS`] per list (one page of a read, ADR 0021 section 2.12), so
/// more than one page goes in more than one confirm.
pub(super) fn confirm_batches(digests: impl IntoIterator<Item = Digest>) -> Vec<Vec<Digest>> {
    let ascending: Vec<Digest> = digests
        .into_iter()
        .collect::<BTreeSet<Digest>>()
        .into_iter()
        .collect();
    ascending
        .chunks(MAX_GET_BLOBS)
        .map(<[Digest]>::to_vec)
        .collect()
}
