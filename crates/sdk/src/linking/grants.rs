// SPDX-License-Identifier: AGPL-3.0-only
//! Which grants go in the provisioning and which follow it (ADR 0025 section
//! 2.8.2, "Room"; ADR 0021 section 2.7, writer side).
//!
//! The provisioning carries the existing device's own grants and then every
//! other grant that fits, in the strictly ascending order of the payload. The
//! rest, the **overflow**, does not fit the one 256 KiB message: it follows
//! after linking step 4 in overflow batches through the new device's intro
//! queue, as own-device messages (ADR 0025 section 2.8.6), and
//! `total_grant_count` in the payload tells the new device to expect it.
//!
//! The entries of that list live here too: a grant on its way out and one a
//! reader got ([`CarriedGrant`], [`ReceivedCarriedGrant`], card PS-864).

use pigeon_crypto::{
    session::linking::{error::ProvisioningError, plaintext::ProvisioningPlaintext},
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::identity_records::{MAX_NETWORKS, NetworkId};

use super::payload::{GRANT_SENDER_BYTES, GrantSender, PAYLOAD_HEADER_BYTES};

/// The record of an entry on its way out: a key this device made or one the
/// account received. The store of the existing device holds the second kind,
/// and a record proves nothing about its key, so the two stay apart (card PS-864,
/// SL-ACCEPT864 A1).
pub(super) enum OutgoingGrant {
    Own(WriteGrant),
    Received(ReceivedWriteGrant),
}

/// One write grant with the device that sent it, as the writer of the payload
/// holds it. It holds a private write key and wipes it on drop. It has no
/// `Debug`, `Clone` or `Display`.
pub struct CarriedGrant {
    pub(super) sender: GrantSender,
    pub(super) grant: OutgoingGrant,
}

impl CarriedGrant {
    /// A grant of a key this device made, for `sender`, this device.
    #[must_use]
    pub const fn new(sender: GrantSender, grant: WriteGrant) -> Self {
        Self {
            sender,
            grant: OutgoingGrant::Own(grant),
        }
    }

    /// A grant `sender` gave to this account, carried on to a new device.
    #[must_use]
    pub const fn received(sender: GrantSender, grant: ReceivedWriteGrant) -> Self {
        Self {
            sender,
            grant: OutgoingGrant::Received(grant),
        }
    }

    /// The device that sent the grant.
    #[must_use]
    pub const fn sender(&self) -> &GrantSender {
        &self.sender
    }

    /// The network of the grant.
    #[must_use]
    pub fn network_id(&self) -> &NetworkId {
        match &self.grant {
            OutgoingGrant::Own(grant) => grant.network_id(),
            OutgoingGrant::Received(grant) => grant.network_id(),
        }
    }

    /// The grant when it is one this account received, for a read of what the
    /// store listed; `None` for a grant of a key this device made.
    #[must_use]
    pub const fn received_grant(&self) -> Option<&ReceivedWriteGrant> {
        match &self.grant {
            OutgoingGrant::Own(_) => None,
            OutgoingGrant::Received(grant) => Some(grant),
        }
    }

    /// The bytes the entry takes in the payload.
    #[must_use]
    pub fn entry_len(&self) -> usize {
        GRANT_SENDER_BYTES
            + match &self.grant {
                OutgoingGrant::Own(grant) => grant.encoded_len(),
                OutgoingGrant::Received(grant) => grant.encoded_len(),
            }
    }

    /// The order of the payload: sender, then network id.
    pub(super) fn order_key(&self) -> (&GrantSender, &[u8]) {
        (&self.sender, self.network_id().as_bytes())
    }

    /// Writes the grant record of the entry.
    pub(super) fn append_to(
        &self,
        plaintext: &mut ProvisioningPlaintext,
    ) -> Result<(), ProvisioningError> {
        match &self.grant {
            OutgoingGrant::Own(grant) => plaintext.append_grant(grant),
            OutgoingGrant::Received(grant) => plaintext.append_received_grant(grant),
        }
    }
}

/// One write grant with the device that sent it, as the reader of a payload
/// gets it: whatever the sender's store held, the key is a received key. It holds
/// a private write key and wipes it on drop. It has no `Debug`, `Clone` or
/// `Display`.
pub struct ReceivedCarriedGrant {
    pub(super) sender: GrantSender,
    pub(super) grant: ReceivedWriteGrant,
}

impl ReceivedCarriedGrant {
    /// A grant `sender` gave to this account.
    #[must_use]
    pub const fn new(sender: GrantSender, grant: ReceivedWriteGrant) -> Self {
        Self { sender, grant }
    }

    /// The device that sent the grant.
    #[must_use]
    pub const fn sender(&self) -> &GrantSender {
        &self.sender
    }

    /// The grant.
    #[must_use]
    pub const fn grant(&self) -> &ReceivedWriteGrant {
        &self.grant
    }

    /// The order of the payload: sender, then network id.
    pub(super) fn order_key(&self) -> (&GrantSender, &[u8]) {
        (&self.sender, self.grant.network_id().as_bytes())
    }
}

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
    /// The existing device holds more own grants than an `IdentityDoc` lists
    /// networks (at most one per network). The provisioning never drops an own
    /// grant, so the caller has a bug and nothing is sent.
    #[error("the existing device holds more own grants than an account has networks")]
    TooManyOwnGrants,
    /// The own grants alone do not fit the room of the provisioning.
    #[error("the existing device's own grants do not fit the provisioning")]
    OwnGrantsDoNotFit,
}

/// The grants split by what fits.
pub struct GrantPlan {
    /// In the provisioning, ascending.
    pub in_message: Vec<CarriedGrant>,
    /// Not in the provisioning, ascending, for the overflow batches after
    /// step 4 (ADR 0025 section 2.8.6).
    pub overflow: Vec<CarriedGrant>,
    /// Every grant, the two lists together.
    pub total: u32,
}

/// Splits `grants` into the part that fits in `room` bytes of payload (after
/// the payload header) and the overflow.
///
/// Only grants for a network in `listed`, the networks of the `IdentityDoc`
/// that goes in the same frame, are planned (ADR 0025 section 2.8.2, "Only the
/// networks of the `IdentityDoc`"): the new device refuses a grant for any
/// other network (N2), and the store keeps the grants of a network the account
/// has left. The others are dropped first, own and not own, before the grants
/// are counted, so [`GrantPlan::total`] is what the new device is to receive
/// and a stale own grant of a left network never counts against the bound of
/// one own grant per listed network.
///
/// The grants of `own`, the existing device itself, are always in the message:
/// the new device needs one of them to send the step-3 reply (ADR 0025 section
/// 2.8.2, "Which entries the message takes"). The rest of the room takes the
/// longest prefix of the other grants in the order of the payload, and the
/// message is written in that order whichever grants it holds, so the overflow
/// is a plain remainder of the other grants.
///
/// # Errors
///
/// [`GrantError::Duplicate`] for a repeated (sender, network) among the grants
/// of a listed network;
/// [`GrantError::TooMany`] past `u32::MAX` grants of listed networks;
/// [`GrantError::TooManyOwnGrants`] for more own grants than an `IdentityDoc`
/// lists networks; [`GrantError::OwnGrantsDoNotFit`] when the own grants alone
/// pass `room`. An own grant is never dropped to make a plan.
pub fn plan_grants(
    mut grants: Vec<CarriedGrant>,
    own: &GrantSender,
    room: usize,
    listed: &[NetworkId],
) -> Result<GrantPlan, GrantError> {
    // First, before any count or bound: what the new device would refuse is
    // not part of the plan (card PS-723, SL-PS720).
    grants.retain(|carried| listed.contains(carried.network_id()));
    let total = u32::try_from(grants.len()).map_err(|_| GrantError::TooMany)?;
    grants.sort_by(|left, right| left.order_key().cmp(&right.order_key()));
    if grants
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left.order_key() == right.order_key()))
    {
        return Err(GrantError::Duplicate);
    }
    let (mut in_message, others): (Vec<CarriedGrant>, Vec<CarriedGrant>) = grants
        .into_iter()
        .partition(|carried| carried.sender() == own);
    if in_message.len() > MAX_NETWORKS {
        return Err(GrantError::TooManyOwnGrants);
    }
    let own_bytes: usize = in_message.iter().map(CarriedGrant::entry_len).sum();
    let others_room = room
        .checked_sub(own_bytes)
        .ok_or(GrantError::OwnGrantsDoNotFit)?;
    let others_count_cap = usize::from(u16::MAX) - in_message.len();
    let (taken, overflow) = split_longest_prefix(others, others_room, others_count_cap);
    in_message.extend(taken);
    in_message.sort_by(|left, right| left.order_key().cmp(&right.order_key()));
    Ok(GrantPlan {
        in_message,
        overflow,
        total,
    })
}

/// Splits ordered `grants` after the longest prefix of at most `count_cap`
/// grants that takes at most `room` bytes.
fn split_longest_prefix(
    mut grants: Vec<CarriedGrant>,
    room: usize,
    count_cap: usize,
) -> (Vec<CarriedGrant>, Vec<CarriedGrant>) {
    let mut used = 0_usize;
    let mut split = 0_usize;
    for grant in &grants {
        let next = used.saturating_add(grant.entry_len());
        if next > room || split >= count_cap {
            break;
        }
        used = next;
        split += 1;
    }
    let overflow = grants.split_off(split);
    (grants, overflow)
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
    use crate::linking::test_support::grant;

    /// The networks of `grants`: an `IdentityDoc` that lists all of them.
    fn networks_of(grants: &[CarriedGrant]) -> Vec<NetworkId> {
        grants
            .iter()
            .map(|carried| carried.network_id().clone())
            .collect()
    }

    /// `plan_grants` for an `IdentityDoc` that lists every network of `grants`.
    fn plan_listing_all(
        grants: Vec<CarriedGrant>,
        own: &GrantSender,
        room: usize,
    ) -> Result<GrantPlan, GrantError> {
        let listed = networks_of(&grants);
        plan_grants(grants, own, room, &listed)
    }

    /// A device that sent none of the test grants (they use bytes 1 to 5 and
    /// 200 for the sender).
    fn nobody() -> GrantSender {
        GrantSender::from_parts([0xEE; 32], [0xEE; 32])
    }

    /// The sender `grant(byte)` makes.
    fn sender_of(byte: u8) -> GrantSender {
        GrantSender::from_parts([byte; 32], [byte ^ 0xFF; 32])
    }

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
        let grants = vec![
            grant(3, b"public"),
            grant(1, b"public"),
            grant(2, b"public"),
        ];
        let plan = plan_listing_all(grants, &nobody(), 3 * ENTRY).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 2, 3]);
        assert!(plan.overflow.is_empty());
        assert_eq!(plan.total, 3);
    }

    #[test]
    fn the_message_takes_the_longest_prefix_that_fits_and_the_rest_overflows_in_order() {
        let grants = (1..=5).map(|sender| grant(sender, b"public")).collect();
        let plan = plan_listing_all(grants, &nobody(), 2 * ENTRY + ENTRY - 1).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 2]);
        assert_eq!(senders(&plan.overflow), vec![3, 4, 5]);
        assert_eq!(plan.total, 5);
    }

    #[test]
    fn an_own_grant_that_sorts_last_is_in_the_message_and_the_prefix_of_the_others_shrinks() {
        let grants = (1..=5)
            .chain(std::iter::once(200))
            .map(|sender| grant(sender, b"public"))
            .collect();
        let plan = plan_listing_all(grants, &sender_of(200), 3 * ENTRY).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 2, 200]);
        assert_eq!(senders(&plan.overflow), vec![3, 4, 5]);
        assert_eq!(plan.total, 6);
    }

    #[test]
    fn the_own_grants_leave_the_others_the_room_that_remains() {
        let grants = (1..=3)
            .chain(std::iter::once(200))
            .map(|sender| grant(sender, b"public"))
            .collect();
        let plan = plan_listing_all(grants, &sender_of(200), ENTRY + ENTRY - 1).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![200]);
        assert_eq!(senders(&plan.overflow), vec![1, 2, 3]);
    }

    #[test]
    fn own_grants_alone_that_pass_the_room_are_refused_not_dropped() {
        let grants = vec![grant(200, b"public"), grant(200, b"private")];
        assert_eq!(
            plan_listing_all(grants, &sender_of(200), 2 * ENTRY - 1).err(),
            Some(GrantError::OwnGrantsDoNotFit)
        );
    }

    #[test]
    fn sixty_four_own_grants_are_planned_and_sixty_five_are_refused() {
        let own_grants = |count: u8| -> Vec<CarriedGrant> {
            (0..count).map(|index| grant(200, &[b'n', index])).collect()
        };
        let plan = plan_listing_all(own_grants(64), &sender_of(200), 64 * 200).expect("plan");
        assert_eq!(plan.in_message.len(), 64);
        assert_eq!(
            plan_listing_all(own_grants(65), &sender_of(200), 1_000_000).err(),
            Some(GrantError::TooManyOwnGrants)
        );
    }

    #[test]
    fn the_message_never_holds_more_than_the_count_cap_even_with_ample_room() {
        let grants: Vec<CarriedGrant> = (1..=5).map(|sender| grant(sender, b"public")).collect();
        let (taken, left) = split_longest_prefix(grants, 100 * ENTRY, 1);
        assert_eq!(senders(&taken), vec![1]);
        assert_eq!(senders(&left), vec![2, 3, 4, 5]);
    }

    #[test]
    fn a_message_with_no_room_carries_no_grant_and_all_of_them_overflow() {
        let grants = (1..=2).map(|sender| grant(sender, b"public")).collect();
        let plan = plan_listing_all(grants, &nobody(), ENTRY - 1).expect("plan");
        assert!(plan.in_message.is_empty());
        assert_eq!(plan.overflow.len(), 2);
        assert_eq!(plan.total, 2);
    }

    #[test]
    fn a_repeated_sender_and_network_is_refused() {
        let grants = vec![grant(1, b"public"), grant(1, b"public")];
        assert_eq!(
            plan_listing_all(grants, &nobody(), 10 * ENTRY).err(),
            Some(GrantError::Duplicate)
        );
    }

    #[test]
    fn the_same_network_from_two_senders_is_two_grants() {
        let grants = vec![grant(1, b"public"), grant(2, b"public")];
        assert!(plan_listing_all(grants, &nobody(), 10 * ENTRY).is_ok());
    }

    fn network(name: &[u8]) -> NetworkId {
        NetworkId::new(name.to_vec()).expect("network id")
    }

    #[test]
    fn grants_of_networks_the_identity_doc_does_not_list_are_dropped_and_not_counted() {
        let grants = vec![
            grant(1, b"public"),
            grant(1, b"left"),
            grant(200, b"public"),
            grant(200, b"left"),
        ];
        let plan =
            plan_grants(grants, &sender_of(200), 10 * ENTRY, &[network(b"public")]).expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 200]);
        assert!(plan.overflow.is_empty());
        assert_eq!(plan.total, 2);
    }

    #[test]
    fn stale_own_grants_of_left_networks_are_dropped_before_the_bound_of_sixty_four() {
        let name = |index: u8| [b'n', index];
        let grants: Vec<CarriedGrant> = (0..65).map(|index| grant(200, &name(index))).collect();
        let listed: Vec<NetworkId> = (0..64).map(|index| network(&name(index))).collect();
        let plan = plan_grants(grants, &sender_of(200), 1_000_000, &listed).expect("plan");
        assert_eq!(plan.in_message.len(), 64);
        assert_eq!(plan.total, 64);
    }

    #[test]
    fn a_plan_with_no_listed_network_carries_nothing() {
        let grants = vec![grant(1, b"public")];
        let plan = plan_grants(grants, &nobody(), 10 * ENTRY, &[]).expect("plan");
        assert!(plan.in_message.is_empty() && plan.overflow.is_empty());
        assert_eq!(plan.total, 0);
    }

    #[test]
    fn the_room_is_the_frame_less_its_fixed_part_and_the_payload_header() {
        assert_eq!(entry_room(1000, 100), 1000 - 100 - PAYLOAD_HEADER_BYTES);
        assert_eq!(entry_room(100, 1000), 0);
    }
}
