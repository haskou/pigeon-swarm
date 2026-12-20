// SPDX-License-Identifier: AGPL-3.0-only
//! The one place the cap on held one-time prekeys is computed (spec section
//! 4.5, ADR 0014 section 2.6), and the proof of it.
//!
//! [`PublicationRoom::check`] (a first publication: above the cap is refused)
//! and [`PublicationRoom::up_to`] (a refill or an exit: cut to the cap) are the
//! only ways to make a [`PublicationRoom`], and [`super::draw_one_time_prekeys`]
//! takes it by value (every batch path draws through it), so no batch is drawn
//! without the cap arithmetic and one room serves one batch. The caller reads
//! the held count from its store; `PrivatePrekeys` still refuses a set above
//! the cap when the keys are added.

use pigeon_crypto::prekeys::MAX_HELD_ONE_TIME_PREKEYS;

/// Held and requested one-time prekeys together would go above
/// `MAX_HELD_ONE_TIME_PREKEYS`; nothing was drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the held one-time prekeys and the batch would go above the cap")]
pub struct HeldPrekeysOverCap;

/// The proof that a batch of this many one-time prekeys fits under the cap of
/// held keys: no public constructor, no `Default` and no `Clone`, so a batch is
/// drawn only with a room that [`PublicationRoom::check`] or
/// [`PublicationRoom::up_to`] made for it.
#[must_use = "the room is the proof the cap check ran: a batch is drawn only with it"]
#[derive(Debug)]
pub struct PublicationRoom {
    one_time_prekeys: usize,
}

/// The one place the arithmetic of the cap lives: how many more keys a device
/// holding `held` may take, or `None` when it already holds more than the cap.
fn room_under_cap(held: usize) -> Option<usize> {
    MAX_HELD_ONE_TIME_PREKEYS.checked_sub(held)
}

impl PublicationRoom {
    /// Checks that a device holding `held` private one-time prekeys can take
    /// `requested` more without going above the cap, and returns the proof for
    /// a batch of `requested`: a publication above the cap is refused, not cut.
    ///
    /// # Errors
    /// [`HeldPrekeysOverCap`] when `held + requested` is above the cap.
    pub fn check(held: usize, requested: usize) -> Result<Self, HeldPrekeysOverCap> {
        match room_under_cap(held) {
            Some(room) if requested <= room => Ok(Self {
                one_time_prekeys: requested,
            }),
            _ => Err(HeldPrekeysOverCap),
        }
    }

    /// The room for as many of `wanted` keys as the cap leaves for a device
    /// holding `held` private one-time prekeys, which may be none: a refill and
    /// the exits of a kept publication cut their batch to the room instead of
    /// refusing it. A room of no key is a valid batch of the keys already held.
    pub fn up_to(held: usize, wanted: usize) -> Self {
        Self {
            one_time_prekeys: wanted.min(room_under_cap(held).unwrap_or(0)),
        }
    }

    /// The size of the batch the room was made for; the room is used up.
    pub(super) fn spend(self) -> usize {
        self.one_time_prekeys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_left_up_to_the_cap_and_not_beyond() {
        assert!(PublicationRoom::check(0, MAX_HELD_ONE_TIME_PREKEYS).is_ok());
        assert!(PublicationRoom::check(MAX_HELD_ONE_TIME_PREKEYS, 0).is_ok());
        assert!(PublicationRoom::check(60, 40).is_ok());
        assert_eq!(
            PublicationRoom::check(60, 41).unwrap_err(),
            HeldPrekeysOverCap
        );
        assert_eq!(
            PublicationRoom::check(usize::MAX, 1).unwrap_err(),
            HeldPrekeysOverCap
        );
    }

    #[test]
    fn a_room_up_to_the_cap_is_cut_to_what_the_cap_leaves() {
        let size = |held, wanted| PublicationRoom::up_to(held, wanted).spend();
        assert_eq!(
            size(0, MAX_HELD_ONE_TIME_PREKEYS),
            MAX_HELD_ONE_TIME_PREKEYS
        );
        assert_eq!(
            size(1, MAX_HELD_ONE_TIME_PREKEYS),
            MAX_HELD_ONE_TIME_PREKEYS - 1
        );
        assert_eq!(size(60, 100), 40);
        assert_eq!(size(60, 30), 30);
        assert_eq!(size(99, 100), 1);
        assert_eq!(size(MAX_HELD_ONE_TIME_PREKEYS, 100), 0);
        assert_eq!(size(MAX_HELD_ONE_TIME_PREKEYS + 1, 100), 0);
        assert_eq!(size(usize::MAX, 100), 0);
        assert_eq!(size(0, 0), 0);
    }

    #[test]
    fn the_room_carries_the_size_it_was_checked_for() {
        assert_eq!(PublicationRoom::check(10, 7).unwrap().spend(), 7);
    }
}
