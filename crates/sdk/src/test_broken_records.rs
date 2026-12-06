// SPDX-License-Identifier: AGPL-3.0-only
//! The sdk names of the one helper that flips a signature bit of a record
//! (`pigeon_crypto::mothers`), and the list of both signature halves.

pub(crate) use pigeon_crypto::mothers::{
    flipped_device_list as device_list_with_broken,
    flipped_identity_doc as identity_doc_with_broken, flipped_signature as broken,
};

use pigeon_crypto::mothers::SignatureHalf;

/// Both halves, for a test that breaks each in turn.
pub(crate) const BOTH_PARTS: [SignatureHalf; 2] =
    [SignatureHalf::Classical, SignatureHalf::PostQuantum];
