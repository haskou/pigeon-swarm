// SPDX-License-Identifier: AGPL-3.0-only
//! Which grants go in the provisioning and which follow it (ADR 0025 section
//! 2.8.2, "Room"; ADR 0021 section 2.7, writer side).
//!
//! The provisioning carries every grant that fits, in the strictly ascending
//! order of the payload. The rest, the **overflow**, does not fit the one
//! 256 KiB message: it follows by `Put` into the new device's mailbox after
//! linking step 4 (ADR 0021 section 2.5), and `total_grant_count` in the
//! payload tells the new device to expect it.

use super::payload::{CarriedGrant, PAYLOAD_HEADER_BYTES};

/// Why the grants cannot be planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// Two grants have the same sender and network. One account holds one
    /// grant per (sender, network), so the caller has a bug.
    #[error("two grants have the same sender and network")]
    Duplicate,
    /// More grants than a count of 32 bits holds.
    #[error("there are more grants than the payload counts")]
    TooMany,
}

/// The grants split by what fits.
pub struct GrantPlan {
    /// In the provisioning, ascending.
    pub in_message: Vec<CarriedGrant>,
    /// Not in the provisioning, ascending, for the `Put` after step 4.
    pub overflow: Vec<CarriedGrant>,
    /// Every grant, the two lists together.
    pub total: u32,
}

/// Splits `grants` into the part that fits in `room` bytes of payload (after
/// the payload header) and the overflow.
///
/// The grants are put in the order of the payload; the message takes the
/// longest prefix that fits, so the order of the message is the order of the
/// payload and the overflow is a plain remainder.
///
/// # Errors
///
/// [`GrantError::Duplicate`] for a repeated (sender, network);
/// [`GrantError::TooMany`] past `u32::MAX` grants.
pub fn plan_grants(mut grants: Vec<CarriedGrant>, room: usize) -> Result<GrantPlan, GrantError> {
    let total = u32::try_from(grants.len()).map_err(|_| GrantError::TooMany)?;
    grants.sort_by(|left, right| left.order_key().cmp(&right.order_key()));
    if grants
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left.order_key() == right.order_key()))
    {
        return Err(GrantError::Duplicate);
    }
    let mut used = 0_usize;
    let mut split = 0_usize;
    for grant in &grants {
        let next = used.saturating_add(grant.entry_len());
        if next > room || split >= usize::from(u16::MAX) {
            break;
        }
        used = next;
        split += 1;
    }
    let overflow = grants.split_off(split);
    Ok(GrantPlan {
        in_message: grants,
        overflow,
        total,
    })
}

/// The room for entries in a frame of at most `frame_capacity` bytes whose
/// fixed part (version, binding, the two records) takes `fixed_frame_bytes`.
#[must_use]
pub const fn entry_room(frame_capacity: usize, fixed_frame_bytes: usize) -> usize {
    frame_capacity
        .saturating_sub(fixed_frame_bytes)
        .saturating_sub(PAYLOAD_HEADER_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linking::test_support::{grant, manual_clock};

    /// Bytes of one entry with the network id `public`: 64 for the sender, 80
    /// for the grant record.
    const ENTRY: usize = 144;

    fn senders(grants: &[CarriedGrant]) -> Vec<u8> {
        grants
            .iter()
            .map(|carried| carried.sender().account_id()[0])
            .collect()
    }

    #[test]
    fn the_entries_are_ordered_and_all_fit_in_a_roomy_message() {
        let clock = manual_clock();
        let grants = vec![
            grant(3, b"public", clock.as_ref()),
            grant(1, b"public", clock.as_ref()),
            grant(2, b"public", clock.as_ref()),
        ];
        let plan = plan_grants(grants, 3 * ENTRY).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 2, 3]);
        assert!(plan.overflow.is_empty());
        assert_eq!(plan.total, 3);
    }

    #[test]
    fn the_message_takes_the_longest_prefix_that_fits_and_the_rest_overflows_in_order() {
        let clock = manual_clock();
        let grants = (1..=5)
            .map(|sender| grant(sender, b"public", clock.as_ref()))
            .collect();
        let plan = plan_grants(grants, 2 * ENTRY + ENTRY - 1).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 2]);
        assert_eq!(senders(&plan.overflow), vec![3, 4, 5]);
        assert_eq!(plan.total, 5);
    }

    #[test]
    fn a_message_with_no_room_carries_no_grant_and_all_of_them_overflow() {
        let clock = manual_clock();
        let grants = (1..=2)
            .map(|sender| grant(sender, b"public", clock.as_ref()))
            .collect();
        let plan = plan_grants(grants, ENTRY - 1).expect("plan");
        assert!(plan.in_message.is_empty());
        assert_eq!(plan.overflow.len(), 2);
        assert_eq!(plan.total, 2);
    }

    #[test]
    fn a_repeated_sender_and_network_is_refused() {
        let clock = manual_clock();
        let grants = vec![
            grant(1, b"public", clock.as_ref()),
            grant(1, b"public", clock.as_ref()),
        ];
        assert_eq!(
            plan_grants(grants, 10 * ENTRY).err(),
            Some(GrantError::Duplicate)
        );
    }

    #[test]
    fn the_same_network_from_two_senders_is_two_grants() {
        let clock = manual_clock();
        let grants = vec![
            grant(1, b"public", clock.as_ref()),
            grant(2, b"public", clock.as_ref()),
        ];
        assert!(plan_grants(grants, 10 * ENTRY).is_ok());
    }

    #[test]
    fn the_room_is_the_frame_less_its_fixed_part_and_the_payload_header() {
        assert_eq!(entry_room(1000, 100), 1000 - 100 - PAYLOAD_HEADER_BYTES);
        assert_eq!(entry_room(100, 1000), 0);
    }
}
