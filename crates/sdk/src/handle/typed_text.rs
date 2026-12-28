// SPDX-License-Identifier: AGPL-3.0-only
//! The wiping copy of a text a user typed into a call of the handle: a password,
//! and with a bound on its size a safety number or a paper copy of the seed.

use zeroize::Zeroizing;

use crate::linking_code::MAX_CODE_INPUT_BYTES;

/// `typed` copied into a wiping buffer of its exact size, so no spare room
/// keeps a copy.
pub(super) fn wiping_copy(typed: &str) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(typed.len()));
    text.push_str(typed);
    text
}

/// The [`wiping_copy`] of `typed`, or `None` above [`MAX_CODE_INPUT_BYTES`]: the bound that
/// keeps the queue of a handle bounded (ADR 0028 section 2.9, "Values").
/// A refused text is not copied.
pub(super) fn bounded_wiping_copy(typed: &str) -> Option<Zeroizing<String>> {
    (typed.len() <= MAX_CODE_INPUT_BYTES).then(|| wiping_copy(typed))
}
