// SPDX-License-Identifier: AGPL-3.0-only
//! The byte cap of one mailbox (spec section 4.5, "Mailbox byte share"; ADR 0021
//! section 2.14), derived once when the store opens.
//!
//! Without it, one write key (or one source) fills the whole node: 10 000 blobs
//! of 256 KiB are 2.5 GiB, more than the 1 GiB default of `--max-total-bytes`,
//! and from then on every `Put` of every mailbox is refused.

use std::num::NonZeroU64;

/// The least a mailbox may be given: the node refuses to start when the total
/// divided over its mailboxes leaves less (spec section 4.5, "Mailbox byte
/// share"). At the floor a 1 GiB node holds at most 1 024 mailboxes.
pub const MIN_MAILBOX_BYTES: u64 = 1 << 20;

/// Why the shares do not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortfall {
    /// A share would be below the floor.
    BelowFloor {
        /// The floor.
        floor: u64,
    },
    /// The shares fit, but blobs already stored beyond a share (a mailbox that
    /// filled an earlier, larger share) plus the shares would pass the total,
    /// so a mailbox below its share could be refused for lack of room.
    StoredBytesOverShare {
        /// Bytes stored above the share, summed over the mailboxes.
        excess: u64,
        /// What the total leaves over after every share (its remainder).
        slack: u64,
    },
}

impl std::fmt::Display for Shortfall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BelowFloor { floor } => {
                write!(f, "below the floor of {floor} bytes per mailbox")
            }
            Self::StoredBytesOverShare { excess, slack } => write!(
                f,
                "and the blobs already stored above those shares add up to {excess} bytes, \
                 more than the {slack} bytes the total leaves after every share, so the \
                 shares could not all be filled"
            ),
        }
    }
}

/// The node cannot give every mailbox its share. Both texts name what to
/// change, so an operator who sees the start refused knows the fix; every
/// value named is one that was proven to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MailboxCapError {
    /// The mailboxes the node already holds are what the total is divided
    /// over. `--max-mailboxes` is not the cause, so only the total can change:
    /// the node has no way to hold fewer mailboxes, nor to delete blobs.
    #[error(
        "the node holds {held} mailboxes and --max-total-bytes {max_total_bytes} gives each of \
         the {divisor} mailboxes it must provide for {cap} bytes, {shortfall}; raise \
         --max-total-bytes to at least {required_total_bytes}"
    )]
    HeldMailboxesBind {
        /// `--max-total-bytes`.
        max_total_bytes: u64,
        /// Mailboxes registered at start.
        held: u64,
        /// Mailboxes the total is divided over: the held ones, or the slots of
        /// `--max-mailboxes` when there are more.
        divisor: u64,
        /// What each mailbox would get.
        cap: u64,
        /// Why that does not fit.
        shortfall: Shortfall,
        /// A `--max-total-bytes` that starts, and every larger one does too.
        required_total_bytes: u64,
    },
    /// `--max-mailboxes` is what leaves too little: fewer slots would pass.
    #[error(
        "--max-mailboxes {max_mailboxes} with --max-total-bytes {max_total_bytes} gives each \
         mailbox {cap} bytes, {shortfall}; raise --max-total-bytes to at least \
         {required_total_bytes} or lower --max-mailboxes to at most {highest_max_mailboxes}"
    )]
    MaxMailboxesBinds {
        /// `--max-total-bytes`.
        max_total_bytes: u64,
        /// `--max-mailboxes`.
        max_mailboxes: u64,
        /// What each mailbox would get.
        cap: u64,
        /// Why that does not fit.
        shortfall: Shortfall,
        /// A `--max-total-bytes` that starts, and every larger one does too.
        required_total_bytes: u64,
        /// The most `--max-mailboxes` that starts at this total.
        highest_max_mailboxes: u64,
    },
}

/// Bytes one mailbox may hold: `max_total_bytes / max(held, mailbox_slots, 1)`.
///
/// `held` is the number of mailboxes registered at start and `mailbox_slots`
/// is `--max-mailboxes` when the node admits new ones (`None` when admission
/// is closed, which never adds a mailbox). The divisor is the larger of the
/// two, so the caps never sum past the total: lowering `--max-mailboxes`
/// below the held count cannot make a held mailbox's share larger than its
/// fair part.
///
/// # Errors
/// [`MailboxCapError`] when the result is below `floor`.
pub(crate) fn mailbox_byte_cap(
    max_total_bytes: u64,
    held: u64,
    mailbox_slots: Option<NonZeroU64>,
    floor: u64,
) -> Result<u64, MailboxCapError> {
    mailbox_byte_cap_over(max_total_bytes, held, mailbox_slots, floor, &[])
}

/// [`mailbox_byte_cap`] for a store that already holds blobs: `stored` is the
/// bytes of each mailbox that holds any.
///
/// A mailbox may hold more than the new share when an earlier start gave it a
/// larger one (more bytes of total, fewer slots, closed admission). Those bytes
/// stay, and the shares must still fit beside them: the excess, the sum of
/// `stored - cap` over the mailboxes, must not pass what the total leaves after
/// the `divisor` shares (its remainder). Otherwise one mailbox that filled the
/// old share and new mailboxes that fill the new ones pass the total, and a
/// mailbox below its share is refused (the crowd-out the cap exists to stop).
///
/// # Errors
/// [`MailboxCapError`] when the share is below `floor` or the excess does not
/// fit. The totals it names start: with a total of `divisor` times the larger of
/// the floor and the largest stored mailbox, every share covers every mailbox,
/// so the excess is zero, and so for any larger total.
pub(crate) fn mailbox_byte_cap_over(
    max_total_bytes: u64,
    held: u64,
    mailbox_slots: Option<NonZeroU64>,
    floor: u64,
    stored: &[u64],
) -> Result<u64, MailboxCapError> {
    let slots = mailbox_slots.map_or(0, NonZeroU64::get);
    let divisor = held.max(slots).max(1);
    let cap = max_total_bytes / divisor;
    let slack = max_total_bytes - divisor.saturating_mul(cap);
    let excess = stored.iter().fold(0_u64, |sum, bytes| {
        sum.saturating_add(bytes.saturating_sub(cap))
    });
    let shortfall = if cap < floor {
        Shortfall::BelowFloor { floor }
    } else if excess > slack {
        Shortfall::StoredBytesOverShare { excess, slack }
    } else {
        return Ok(cap);
    };
    // The share every mailbox must be able to hold for the start to pass.
    let share_needed = floor.max(stored.iter().copied().max().unwrap_or(0));
    let required_total_bytes = share_needed.saturating_mul(divisor);
    // Fewer slots help only while the held mailboxes alone would pass.
    let held_alone_passes = max_total_bytes / held.max(1) >= share_needed;
    if slots > held && held_alone_passes {
        return Err(MailboxCapError::MaxMailboxesBinds {
            max_total_bytes,
            max_mailboxes: slots,
            cap,
            shortfall,
            required_total_bytes,
            highest_max_mailboxes: max_total_bytes
                .checked_div(share_needed)
                .unwrap_or(max_total_bytes),
        });
    }
    Err(MailboxCapError::HeldMailboxesBind {
        max_total_bytes,
        held,
        divisor,
        cap,
        shortfall,
        required_total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = MIN_MAILBOX_BYTES;

    fn slots(count: u64) -> Option<NonZeroU64> {
        NonZeroU64::new(count)
    }

    #[test]
    fn the_cap_is_the_total_over_the_larger_of_the_held_count_and_max_mailboxes() {
        // Fewer held than slots: the slots divide the total.
        assert_eq!(mailbox_byte_cap(8 * MIB, 2, slots(4), MIB), Ok(2 * MIB));
        // More held than slots (max_mailboxes lowered after the node filled):
        // the held mailboxes divide it.
        assert_eq!(mailbox_byte_cap(6 * MIB, 6, slots(4), MIB), Ok(MIB));
        assert_eq!(mailbox_byte_cap(7 * MIB, 6, slots(4), MIB), Ok(7 * MIB / 6));
    }

    #[test]
    fn a_closed_node_divides_by_the_held_count_and_never_by_zero() {
        assert_eq!(mailbox_byte_cap(5 * MIB, 0, None, MIB), Ok(5 * MIB));
        assert_eq!(mailbox_byte_cap(8 * MIB, 4, None, MIB), Ok(2 * MIB));
    }

    #[test]
    fn the_caps_never_sum_past_the_node_total() {
        let totals = [MIB, 3 * MIB + 1, 1 << 30, u64::MAX];
        for total in totals {
            for held in [0, 1, 3, 7, 1024] {
                for max_mailboxes in [None, slots(1), slots(2), slots(5), slots(1024)] {
                    let Ok(cap) = mailbox_byte_cap(total, held, max_mailboxes, 0) else {
                        panic!("a floor of zero never refuses");
                    };
                    let divisor = held.max(max_mailboxes.map_or(0, NonZeroU64::get)).max(1);
                    assert!(
                        u128::from(cap) * u128::from(divisor) <= u128::from(total),
                        "total {total}, held {held}, slots {max_mailboxes:?}: cap {cap}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_floor_is_met_exactly_and_one_byte_below_is_refused() {
        assert_eq!(mailbox_byte_cap(4 * MIB, 0, slots(4), MIB), Ok(MIB));
        assert!(mailbox_byte_cap(4 * MIB - 1, 0, slots(4), MIB).is_err());
        assert_eq!(mailbox_byte_cap(3 * MIB, 3, None, MIB), Ok(MIB));
        assert!(mailbox_byte_cap(3 * MIB - 1, 3, None, MIB).is_err());
    }

    #[test]
    fn a_node_refused_for_its_held_mailboxes_is_told_only_to_raise_the_total() {
        // The total that works divides over the held mailboxes, or over the
        // slots when there are more of them (the operator cannot hold fewer).
        // Each case: held, slots, total, and the divisor the total must cover.
        let cases = [
            (3, None, 3 * MIB - 1, 3),
            (5, slots(2), 5 * MIB - 1, 5),
            // The five held mailboxes alone do not fit 4 MiB, so fewer slots
            // would not pass either.
            (5, slots(8), 4 * MIB, 8),
        ];
        for (held, max_mailboxes, total, divisor) in cases {
            let error = mailbox_byte_cap(total, held, max_mailboxes, MIB).unwrap_err();
            let MailboxCapError::HeldMailboxesBind {
                required_total_bytes,
                ..
            } = error
            else {
                panic!("held {held}, slots {max_mailboxes:?}: {error}");
            };
            assert_eq!(required_total_bytes, divisor * MIB);
            let text = error.to_string();
            assert!(
                text.contains(&format!(
                    "raise --max-total-bytes to at least {}",
                    divisor * MIB
                )),
                "{text}"
            );
            // The operator cannot hold fewer mailboxes, and lowering the slots
            // would not help: it must not be offered.
            assert!(!text.contains("--max-mailboxes"), "{text}");
        }
    }

    #[test]
    fn a_node_refused_for_its_max_mailboxes_is_told_both_fixes() {
        let error = mailbox_byte_cap(4 * MIB, 1, slots(8), MIB).unwrap_err();
        assert_eq!(
            error,
            MailboxCapError::MaxMailboxesBinds {
                max_total_bytes: 4 * MIB,
                max_mailboxes: 8,
                cap: MIB / 2,
                shortfall: Shortfall::BelowFloor { floor: MIB },
                required_total_bytes: 8 * MIB,
                highest_max_mailboxes: 4,
            }
        );
        let text = error.to_string();
        assert!(
            text.contains(&format!("raise --max-total-bytes to at least {}", 8 * MIB)),
            "{text}"
        );
        assert!(
            text.contains("lower --max-mailboxes to at most 4"),
            "{text}"
        );
    }

    #[test]
    fn a_refusal_with_as_many_slots_as_held_mailboxes_names_only_the_total() {
        // Lowering the slots to the held count changes nothing here, so the
        // refusal may never offer it, whichever shortfall caused it. Each case:
        // held (also the slots), total, bytes stored per mailbox, and the total
        // the held mailboxes need.
        let cases = [
            (1, MIB - 1, vec![], MIB),
            (3, 3 * MIB - 1, vec![], 3 * MIB),
            (3, 3 * MIB - 1, vec![MIB, MIB, MIB], 3 * MIB),
            // A mailbox holds 3 MiB, over the share of 2 MiB, and the total has
            // no remainder to put that excess in.
            (2, 4 * MIB, vec![3 * MIB, MIB], 6 * MIB),
            // Every share is met, the remainder of 2 bytes is not room for the
            // 3 bytes that one mailbox holds above its share.
            (3, 3 * MIB + 2, vec![MIB + 3, MIB, MIB], 3 * MIB + 9),
        ];
        for (held, total, stored, required) in cases {
            let error = mailbox_byte_cap_over(total, held, slots(held), MIB, &stored).unwrap_err();
            let MailboxCapError::HeldMailboxesBind {
                divisor,
                required_total_bytes,
                ..
            } = error
            else {
                panic!("held {held}, slots {held}, total {total}: {error}");
            };
            assert_eq!(divisor, held);
            assert_eq!(required_total_bytes, required, "{error}");
            assert!(!error.to_string().contains("--max-mailboxes"), "{error}");
        }
    }

    #[test]
    fn a_refusal_never_offers_a_max_mailboxes_that_the_held_count_would_still_refuse() {
        // Two held mailboxes need 2 MiB: at 1 MiB lowering the slots to the
        // held count cannot pass, so only the total is named.
        let error = mailbox_byte_cap(MIB, 2, slots(8), MIB).unwrap_err();
        assert!(matches!(error, MailboxCapError::HeldMailboxesBind { .. }));
        // At exactly the held count's need it passes with slots lowered, so
        // that fix is offered and is correct.
        let error = mailbox_byte_cap(2 * MIB, 2, slots(8), MIB).unwrap_err();
        let MailboxCapError::MaxMailboxesBinds {
            highest_max_mailboxes,
            ..
        } = error
        else {
            panic!("{error}");
        };
        assert_eq!(highest_max_mailboxes, 2);
        assert!(mailbox_byte_cap(2 * MIB, 2, slots(highest_max_mailboxes), MIB).is_ok());
    }

    #[test]
    fn the_total_that_a_refusal_asks_for_meets_the_floor() {
        for (held, max_mailboxes) in [(0, slots(9)), (7, None), (7, slots(3)), (2, slots(11))] {
            let error = mailbox_byte_cap(MIB + 5, held, max_mailboxes, MIB).unwrap_err();
            let required = match error {
                MailboxCapError::HeldMailboxesBind {
                    required_total_bytes,
                    ..
                }
                | MailboxCapError::MaxMailboxesBinds {
                    required_total_bytes,
                    ..
                } => required_total_bytes,
            };
            assert!(mailbox_byte_cap(required, held, max_mailboxes, MIB).is_ok());
            assert!(mailbox_byte_cap(required - 1, held, max_mailboxes, MIB).is_err());
        }
    }

    #[test]
    fn stored_bytes_above_the_share_are_refused_unless_the_total_leaves_room_for_them() {
        // Two slots over 4 MiB gave a mailbox 2 MiB; four slots give 1 MiB, so
        // that mailbox holds 1 MiB above its share and the total has no
        // remainder to put it in.
        let stored = [2 * MIB];
        let error = mailbox_byte_cap_over(4 * MIB, 0, slots(4), MIB, &stored).unwrap_err();
        assert_eq!(
            error,
            MailboxCapError::MaxMailboxesBinds {
                max_total_bytes: 4 * MIB,
                max_mailboxes: 4,
                cap: MIB,
                shortfall: Shortfall::StoredBytesOverShare {
                    excess: MIB,
                    slack: 0
                },
                required_total_bytes: 8 * MIB,
                highest_max_mailboxes: 2,
            }
        );
        // At the old setting nothing is above the share.
        assert_eq!(
            mailbox_byte_cap_over(4 * MIB, 0, slots(2), MIB, &stored),
            Ok(2 * MIB)
        );
    }

    #[test]
    fn the_remainder_of_the_total_is_room_for_the_excess_and_no_more() {
        // Four shares of one MiB leave 3 bytes of the total over.
        let total = 4 * MIB + 3;
        assert_eq!(
            mailbox_byte_cap_over(total, 0, slots(4), MIB, &[MIB + 3]),
            Ok(MIB)
        );
        assert!(mailbox_byte_cap_over(total, 0, slots(4), MIB, &[MIB + 4]).is_err());
    }

    #[test]
    fn the_excess_is_summed_over_every_mailbox_and_a_mailbox_below_its_share_adds_none() {
        let total = 4 * MIB + 3;
        // 2 + 1 bytes over the share fit in 3 bytes of room; the mailbox of 5
        // bytes is under its share and does not give room back or take it.
        assert!(mailbox_byte_cap_over(total, 0, slots(4), MIB, &[MIB + 2, MIB + 1, 5]).is_ok());
        // 2 + 2 bytes over do not.
        assert!(mailbox_byte_cap_over(total, 0, slots(4), MIB, &[MIB + 2, MIB + 2, 5]).is_err());
    }

    #[test]
    fn the_total_that_a_stored_bytes_refusal_asks_for_starts_and_so_does_every_larger_one() {
        let cases = [
            (4 * MIB, 0, slots(4), vec![2 * MIB]),
            (3 * MIB, 3, None, vec![MIB + 5, MIB, 5]),
            (6 * MIB, 2, slots(6), vec![3 * MIB, 2 * MIB]),
            (5 * MIB, 1, slots(5), vec![4 * MIB]),
        ];
        for (total, held, max_mailboxes, stored) in cases {
            let error =
                mailbox_byte_cap_over(total, held, max_mailboxes, MIB, &stored).unwrap_err();
            let (required, highest) = match error {
                MailboxCapError::HeldMailboxesBind {
                    required_total_bytes,
                    ..
                } => (required_total_bytes, None),
                MailboxCapError::MaxMailboxesBinds {
                    required_total_bytes,
                    highest_max_mailboxes,
                    ..
                } => (required_total_bytes, Some(highest_max_mailboxes)),
            };
            // The named total starts, and so does every larger one.
            for extra in [0, 1, MIB / 3, 7 * MIB] {
                assert!(
                    mailbox_byte_cap_over(required + extra, held, max_mailboxes, MIB, &stored)
                        .is_ok(),
                    "total {total}, held {held}, slots {max_mailboxes:?}: {required} + {extra}"
                );
            }
            // The named slot count starts at the unchanged total, and is a real
            // lowering of what was asked for.
            if let Some(highest) = highest {
                assert!(highest >= held.max(1), "{error}");
                assert!(
                    highest < max_mailboxes.map_or(0, NonZeroU64::get),
                    "{error}"
                );
                assert!(
                    mailbox_byte_cap_over(total, held, slots(highest), MIB, &stored).is_ok(),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn lowering_max_mailboxes_is_not_offered_when_the_stored_bytes_alone_do_not_fit_it() {
        // One held mailbox holds 4 MiB; at 5 MiB the held count alone (one
        // share of 5 MiB) fits it, so lowering the slots passes.
        let error = mailbox_byte_cap_over(5 * MIB, 1, slots(5), MIB, &[4 * MIB]).unwrap_err();
        assert!(matches!(error, MailboxCapError::MaxMailboxesBinds { .. }));
        // At 3 MiB nothing but a bigger total helps: the mailbox holds more
        // than any share of the whole total.
        let error = mailbox_byte_cap_over(3 * MIB, 1, slots(5), MIB, &[4 * MIB]).unwrap_err();
        assert!(
            matches!(error, MailboxCapError::HeldMailboxesBind { .. }),
            "{error}"
        );
        assert!(!error.to_string().contains("--max-mailboxes"), "{error}");
    }

    #[test]
    fn a_node_with_nothing_stored_is_judged_as_before() {
        for (held, max_mailboxes) in [(0, slots(4)), (3, None), (2, slots(9))] {
            for total in [MIB, 4 * MIB - 1, 9 * MIB] {
                assert_eq!(
                    mailbox_byte_cap_over(total, held, max_mailboxes, MIB, &[]),
                    mailbox_byte_cap(total, held, max_mailboxes, MIB)
                );
            }
        }
    }
}
