// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded, wiping copy of a text a user typed into a call of the handle
//! (a safety number, a paper copy of the seed): the one rule both use.

use zeroize::Zeroizing;

use crate::linking_code::MAX_CODE_INPUT_BYTES;

/// `typed` copied into a wiping buffer of its exact size, so no spare room
/// keeps a copy, or `None` above [`MAX_CODE_INPUT_BYTES`]: the bound that
/// keeps the queue of a handle bounded (ADR 0028 section 2.9, "Values").
/// A refused text is not copied.
pub(super) fn bounded_wiping_copy(typed: &str) -> Option<Zeroizing<String>> {
    if typed.len() > MAX_CODE_INPUT_BYTES {
        return None;
    }
    let mut text = Zeroizing::new(String::with_capacity(typed.len()));
    text.push_str(typed);
    Some(text)
}
