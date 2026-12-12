// SPDX-License-Identifier: AGPL-3.0-only
//! Which grants go in the provisioning and which follow it (ADR 0025 section 2.8.2, "Room"; ADR
//! 0021 section 2.7, writer side).
//!
//! The provisioning carries the existing device's own grants, then the accepted correspondents that
//! fit, then every other grant that fits, in the strictly ascending order of the payload. The rest,
//! the overflow, does not fit the one 256 KiB message: it follows after linking step 4 in batches
//! through the new device's intro queue, as own-device messages (section 2.8.6), and
//! `total_grant_count` tells the new device to expect it. A grant that does not arrive heals by
//! itself (the correspondent's first message is answered with a grant, spec section 3.8.11); a
//! correspondent that does not arrive heals only when the user accepts it again, so the
//! correspondents come before the received grants.
//!
//! The entry of that list lives here too: a grant on its way out ([`CarriedGrant`]).

use pigeon_core::linking::payload::{
    EMPTY_PAYLOAD_BYTES, GRANT_SENDER_BYTES, MAX_CARRIED_CORRESPONDENTS,
};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    session::linking::plaintext::ProvisioningPlaintext,
    write_grant::{
        GrantNode, MAX_GRANT_NODE_LEN, MAX_WRITE_GRANT_LEN, ReceivedWriteGrant, WriteGrant,
    },
};
use pigeon_proto::identity_records::{
    MAX_NETWORK_ID_BYTES, MAX_NETWORKS, NetworkId as ProtoNetworkId,
};

use super::payload::{GrantSender, PayloadWriteError};
#[cfg(test)]
use crate::identifiers::NetworkId;
use crate::profile::{
    Profile,
    devices::grants::{gate::network_listed, listing::StoredGrant},
};

/// The bytes of a grant record around its network id and its node (ADR 0021
/// section 2.5: the version, the two lengths, the mailbox id, the private key
/// and the registration version), which `pigeon-crypto` states as the longest
/// record less the longest network id and the longest node. A planned entry
/// takes this, the network id length and the node length, so the planner needs
/// no opened key.
const GRANT_RECORD_FIXED_BYTES: usize =
    MAX_WRITE_GRANT_LEN - MAX_NETWORK_ID_BYTES - MAX_GRANT_NODE_LEN;

/// The record of an entry on its way out: a key this device made, a grant the
/// account received that the store still holds sealed (it holds no key; the
/// writer opens the key for its own append only, ADR 0025 section 2.8.6), or,
/// in a unit test with no store, a received grant already opened. The store of
/// the existing device holds the received kind, and a record proves nothing
/// about its key, so the kinds stay apart.
pub(super) enum OutgoingGrant {
    Own(WriteGrant),
    Stored(StoredGrant),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only a unit test makes one: `OpenedGrant` has no value outside tests"
        )
    )]
    Opened(OpenedGrant),
}

/// What an `Opened` entry holds: a received grant a unit test holds opened, as
/// no store holds its row. Outside tests no opened grant exists: the type is
/// `Infallible`, so the entry cannot be made and `record` is never called.
#[cfg(test)]
type OpenedRecord = ReceivedWriteGrant;
#[cfg(not(test))]
type OpenedRecord = std::convert::Infallible;

/// The `Opened` entry: its grant needs no profile to be written.
pub(super) struct OpenedGrant(OpenedRecord);

#[cfg(test)]
impl OpenedGrant {
    const fn record(&self) -> &ReceivedWriteGrant {
        &self.0
    }
}

#[cfg(not(test))]
impl OpenedGrant {
    const fn record(&self) -> &ReceivedWriteGrant {
        match self.0 {}
    }
}

/// Writes the record of a sealed row: the key is opened under the root key of
/// `profile`, written and dropped before the call returns.
fn append_stored(
    row: &StoredGrant,
    plaintext: &mut ProvisioningPlaintext,
    profile: &Profile,
) -> Result<(), PayloadWriteError> {
    profile
        .with_received_grant(row, |grant| plaintext.append_received_grant(grant))
        .map_err(|_| PayloadWriteError::ReceivedGrantUnreadable)?
        .map_err(PayloadWriteError::from)
}

/// One write grant with the device that sent it, as the planner and the writer
/// of the payload hold it. The planner reads the public fields only (sender,
/// network, entry length); a received grant stays a sealed row of the store
/// until the writer appends it, which opens it for that one append and drops it
/// (ADR 0025 section 2.8.6). A key this device made is held, wiped on drop. It
/// has no `Debug`, `Clone` or `Display`.
pub(crate) struct CarriedGrant {
    pub(super) sender: GrantSender,
    pub(super) grant: OutgoingGrant,
}

impl CarriedGrant {
    /// A grant of a key this device made, for `sender`, this device.
    #[must_use]
    pub(crate) const fn new(sender: GrantSender, grant: WriteGrant) -> Self {
        Self {
            sender,
            grant: OutgoingGrant::Own(grant),
        }
    }

    /// A grant the account received, as the sealed row the store holds it in:
    /// the sender is the one the row is stored under.
    #[must_use]
    pub(crate) fn stored(row: StoredGrant) -> Self {
        Self {
            sender: row.sender(),
            grant: OutgoingGrant::Stored(row),
        }
    }

    /// The device that sent the grant.
    #[must_use]
    pub(crate) const fn sender(&self) -> &GrantSender {
        &self.sender
    }

    /// The network of the grant.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn network_id(&self) -> NetworkId {
        NetworkId::from_proto(self.proto_network_id().clone())
    }

    /// The network of the grant as the lower crates hold it.
    fn proto_network_id(&self) -> &ProtoNetworkId {
        match &self.grant {
            OutgoingGrant::Own(grant) => grant.network_id(),
            OutgoingGrant::Stored(row) => row.network_id(),
            OutgoingGrant::Opened(grant) => grant.record().network_id(),
        }
    }

    /// The node of the mailbox the grant names.
    fn node(&self) -> &GrantNode {
        match &self.grant {
            OutgoingGrant::Own(grant) => grant.node(),
            OutgoingGrant::Stored(row) => row.node(),
            OutgoingGrant::Opened(grant) => grant.record().node(),
        }
    }

    /// The grant when it is one this account received and a test holds opened;
    /// `None` for a grant of a key this device made and for a sealed row.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn received_grant(&self) -> Option<&ReceivedWriteGrant> {
        match &self.grant {
            OutgoingGrant::Opened(grant) => Some(grant.record()),
            OutgoingGrant::Own(_) | OutgoingGrant::Stored(_) => None,
        }
    }

    /// The node the grant names when it is one of a key this device made; `None` for any
    /// other entry.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn own_node(&self) -> Option<&pigeon_crypto::write_grant::GrantNode> {
        match &self.grant {
            OutgoingGrant::Own(grant) => Some(grant.node()),
            OutgoingGrant::Stored(_) | OutgoingGrant::Opened(_) => None,
        }
    }

    /// The sealed row of a received grant the store holds; `None` for any other
    /// entry.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn stored_row(&self) -> Option<&StoredGrant> {
        match &self.grant {
            OutgoingGrant::Stored(row) => Some(row),
            OutgoingGrant::Own(_) | OutgoingGrant::Opened(_) => None,
        }
    }

    /// The bytes the entry takes in the payload, from public fields only.
    #[must_use]
    pub(crate) fn entry_len(&self) -> usize {
        GRANT_SENDER_BYTES
            + GRANT_RECORD_FIXED_BYTES
            + self.proto_network_id().as_bytes().len()
            + self.node().as_bytes().len()
    }

    /// The order of the payload: sender, then network id.
    pub(super) fn order_key(&self) -> (&GrantSender, &[u8]) {
        (&self.sender, self.proto_network_id().as_bytes())
    }

    /// Writes the grant record of the entry. A received grant is opened here,
    /// for this append only: the key is dropped before the call returns, so one
    /// received key is alive at a time however many entries the payload has.
    ///
    /// # Errors
    ///
    /// [`PayloadWriteError::ReceivedGrantUnreadable`] when the row of a
    /// received grant is gone or does not open, and the plaintext's own
    /// refusals.
    pub(super) fn append_to(
        &self,
        plaintext: &mut ProvisioningPlaintext,
        profile: &Profile,
    ) -> Result<(), PayloadWriteError> {
        match &self.grant {
            OutgoingGrant::Own(grant) => Ok(plaintext.append_grant(grant)?),
            OutgoingGrant::Stored(row) => append_stored(row, plaintext, profile),
            OutgoingGrant::Opened(grant) => Ok(plaintext.append_received_grant(grant.record())?),
        }
    }
}

#[cfg(test)]
impl CarriedGrant {
    /// A grant `sender` gave to this account, already opened, for a unit test
    /// that has no store to hold the row.
    #[must_use]
    pub(crate) fn received(sender: GrantSender, grant: ReceivedWriteGrant) -> Self {
        Self {
            sender,
            grant: OutgoingGrant::Opened(OpenedGrant(grant)),
        }
    }
}

/// Why the grants cannot be planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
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

/// The grants and the accepted correspondents split by what fits. It holds
/// the user's contact graph, so it has no `Debug`, `Clone` or `Display`.
pub(crate) struct GrantPlan {
    /// In the provisioning, ascending.
    pub(crate) in_message: Vec<CarriedGrant>,
    /// Not in the provisioning, ascending, for the overflow batches after
    /// step 4 (ADR 0025 section 2.8.6).
    pub(crate) overflow: Vec<CarriedGrant>,
    /// Every grant, the two lists together.
    pub(crate) total: u32,
    /// The accepted correspondents in the provisioning: the longest prefix of
    /// the candidates, in their strictly ascending order, that fits after the
    /// own grants, without the account of the sender.
    pub(crate) correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    /// The candidates the provisioning does not carry: the ones that did not
    /// fit, and the account of the sender if it was among them.
    pub(crate) correspondents_not_carried: usize,
}

/// Splits `grants` into the part that fits in `room` bytes of payload (after
/// the payload header and the correspondent count) and the overflow, and takes
/// from the same room the correspondents that fit.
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
/// The room is shared in this order (ADR 0025 section 2.8.2, "Room"): the own
/// grants, then the longest ascending prefix of `correspondents` (the set,
/// sorted and without a repeat or the account of `own` here, whatever order the
/// caller gave), then the other grants. A missing grant heals when the
/// correspondent writes (spec section 3.8.11); a missing correspondent heals
/// only when the user accepts it again.
///
/// # Errors
///
/// [`GrantError::Duplicate`] for a repeated (sender, network) among the grants
/// of a listed network;
/// [`GrantError::TooMany`] past `u32::MAX` grants of listed networks;
/// [`GrantError::TooManyOwnGrants`] for more own grants than an `IdentityDoc`
/// lists networks; [`GrantError::OwnGrantsDoNotFit`] when the own grants alone
/// pass `room`. An own grant is never dropped to make a plan.
#[cfg(test)]
pub(crate) fn plan_grants(
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    own: &GrantSender,
    room: usize,
    listed: &[NetworkId],
) -> Result<GrantPlan, GrantError> {
    let listed: Vec<ProtoNetworkId> = listed.iter().map(|id| id.as_proto().clone()).collect();
    plan_grants_listed(grants, correspondents, own, room, &listed)
}

/// As [`plan_grants`], for the networks as the lower crates hold them.
///
/// # Errors
///
/// The errors of [`plan_grants`].
pub(in crate::linking) fn plan_grants_listed(
    mut grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    own: &GrantSender,
    room: usize,
    listed: &[ProtoNetworkId],
) -> Result<GrantPlan, GrantError> {
    // First, before any count or bound: what the new device would refuse is
    // not part of the plan.
    grants.retain(|carried| network_listed(listed, carried.proto_network_id()));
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
    let (correspondents, correspondents_not_carried) =
        plan_correspondents(correspondents, own, others_room);
    // At most `MAX_CARRIED_CORRESPONDENTS` entries of 32 bytes, so no underflow.
    let others_room = others_room.saturating_sub(correspondents.len() * ACCOUNT_ID_LEN);
    let others_count_cap = usize::from(u16::MAX) - in_message.len();
    let (taken, overflow) = split_longest_prefix(others, others_room, others_count_cap);
    in_message.extend(taken);
    in_message.sort_by(|left, right| left.order_key().cmp(&right.order_key()));
    Ok(GrantPlan {
        in_message,
        overflow,
        total,
        correspondents,
        correspondents_not_carried,
    })
}

/// The longest prefix of `candidates`, sorted and without a repeat, that takes
/// at most `room` bytes and at most [`MAX_CARRIED_CORRESPONDENTS`] entries, and
/// how many candidates it leaves out. The account of `own` is never carried (the
/// reader refuses a payload that names it), so it is among the ones left out.
fn plan_correspondents(
    mut candidates: Vec<[u8; ACCOUNT_ID_LEN]>,
    own: &GrantSender,
    room: usize,
) -> (Vec<[u8; ACCOUNT_ID_LEN]>, usize) {
    candidates.sort_unstable();
    candidates.dedup();
    let candidate_count = candidates.len();
    candidates.retain(|account| account != own.account_id());
    candidates.truncate((room / ACCOUNT_ID_LEN).min(MAX_CARRIED_CORRESPONDENTS));
    let not_carried = candidate_count - candidates.len();
    (candidates, not_carried)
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

/// The room for grant entries and correspondents in a frame of at most
/// `frame_capacity` bytes whose fixed part (version, binding, the two records)
/// takes `fixed_frame_bytes`: what is left after the payload header and the
/// correspondent count.
#[must_use]
pub(crate) const fn entry_room(frame_capacity: usize, fixed_frame_bytes: usize) -> usize {
    frame_capacity
        .saturating_sub(fixed_frame_bytes)
        .saturating_sub(EMPTY_PAYLOAD_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linking::wire::test_support::grant;
    use crate::test_network::network;

    /// The networks of `grants`: an `IdentityDoc` that lists all of them.
    fn networks_of(grants: &[CarriedGrant]) -> Vec<NetworkId> {
        grants.iter().map(CarriedGrant::network_id).collect()
    }

    /// `plan_grants` for an `IdentityDoc` that lists every network of `grants`.
    fn plan_listing_all(
        grants: Vec<CarriedGrant>,
        own: &GrantSender,
        room: usize,
    ) -> Result<GrantPlan, GrantError> {
        let listed = networks_of(&grants);
        plan_grants(grants, Vec::new(), own, room, &listed)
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
    /// for the grant record up to its node, then the node field (a length byte and the 45 bytes
    /// of the test node: ip4, tcp and a peer id).
    const ENTRY: usize = 64 + 80 + 1 + 45;

    #[test]
    fn the_entry_size_of_the_tests_is_that_of_their_grants() {
        assert_eq!(grant(1, b"public").entry_len(), ENTRY);
    }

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

    #[test]
    fn grants_of_networks_the_identity_doc_does_not_list_are_dropped_and_not_counted() {
        let grants = vec![
            grant(1, b"public"),
            grant(1, b"left"),
            grant(200, b"public"),
            grant(200, b"left"),
        ];
        let plan = plan_grants(
            grants,
            Vec::new(),
            &sender_of(200),
            10 * ENTRY,
            &[NetworkId::from_proto(network(b"public"))],
        )
        .expect("plan");
        assert_eq!(senders(&plan.in_message), vec![1, 200]);
        assert!(plan.overflow.is_empty());
        assert_eq!(plan.total, 2);
    }

    #[test]
    fn stale_own_grants_of_left_networks_are_dropped_before_the_bound_of_sixty_four() {
        let name = |index: u8| [b'n', index];
        let grants: Vec<CarriedGrant> = (0..65).map(|index| grant(200, &name(index))).collect();
        let listed: Vec<NetworkId> = (0..64)
            .map(|index| NetworkId::from_proto(network(&name(index))))
            .collect();
        let plan =
            plan_grants(grants, Vec::new(), &sender_of(200), 1_000_000, &listed).expect("plan");
        assert_eq!(plan.in_message.len(), 64);
        assert_eq!(plan.total, 64);
    }

    #[test]
    fn a_plan_with_no_listed_network_carries_nothing() {
        let grants = vec![grant(1, b"public")];
        let plan = plan_grants(grants, Vec::new(), &nobody(), 10 * ENTRY, &[]).expect("plan");
        assert!(plan.in_message.is_empty() && plan.overflow.is_empty());
        assert_eq!(plan.total, 0);
    }

    /// Account bytes for the correspondents of the plan tests.
    fn account(byte: u8) -> [u8; ACCOUNT_ID_LEN] {
        [byte; ACCOUNT_ID_LEN]
    }

    fn plan_with_set(
        grants: Vec<CarriedGrant>,
        set: Vec<[u8; ACCOUNT_ID_LEN]>,
        own: &GrantSender,
        room: usize,
    ) -> GrantPlan {
        let listed = networks_of(&grants);
        plan_grants(grants, set, own, room, &listed).expect("plan")
    }

    #[test]
    fn the_correspondents_are_sorted_and_a_repeat_is_carried_once() {
        let plan = plan_with_set(
            Vec::new(),
            vec![account(9), account(2), account(9), account(5)],
            &nobody(),
            10 * ENTRY,
        );
        assert_eq!(
            plan.correspondents,
            vec![account(2), account(5), account(9)]
        );
        assert_eq!(plan.correspondents_not_carried, 0);
    }

    #[test]
    fn the_account_of_the_sender_is_never_carried_and_is_counted_as_left_out() {
        let own = sender_of(200);
        let plan = plan_with_set(
            Vec::new(),
            vec![account(1), *own.account_id(), account(3)],
            &own,
            10 * ENTRY,
        );
        assert_eq!(plan.correspondents, vec![account(1), account(3)]);
        assert_eq!(plan.correspondents_not_carried, 1);
    }

    #[test]
    fn the_correspondents_take_the_longest_ascending_prefix_that_fits_the_room() {
        let set = (1..=5).map(account).collect();
        let plan = plan_with_set(Vec::new(), set, &nobody(), 3 * ACCOUNT_ID_LEN + 31);
        assert_eq!(
            plan.correspondents,
            vec![account(1), account(2), account(3)]
        );
        assert_eq!(plan.correspondents_not_carried, 2);
    }

    #[test]
    fn the_correspondents_are_planned_after_the_own_grants_and_before_the_other_grants() {
        // Room for the own grant, one account and one other grant, not two
        // accounts and one other grant: the account is kept and the other
        // grant goes to the overflow.
        let grants = vec![grant(1, b"public"), grant(200, b"public")];
        let room = ENTRY + ACCOUNT_ID_LEN + ENTRY - 1;
        let plan = plan_with_set(grants, vec![account(7)], &sender_of(200), room);
        assert_eq!(senders(&plan.in_message), vec![200]);
        assert_eq!(senders(&plan.overflow), vec![1]);
        assert_eq!(plan.correspondents, vec![account(7)]);
        assert_eq!(plan.correspondents_not_carried, 0);
    }

    #[test]
    fn the_own_grants_come_before_the_correspondents_and_are_never_dropped_for_them() {
        let grants = vec![grant(200, b"public")];
        let plan = plan_with_set(
            grants,
            vec![account(7), account(8)],
            &sender_of(200),
            ENTRY + ACCOUNT_ID_LEN - 1,
        );
        assert_eq!(senders(&plan.in_message), vec![200]);
        assert_eq!(plan.correspondents, Vec::<[u8; ACCOUNT_ID_LEN]>::new());
        assert_eq!(plan.correspondents_not_carried, 2);
    }

    #[test]
    fn the_correspondents_never_pass_the_bound_whatever_the_room() {
        let set = (0..=u16::try_from(MAX_CARRIED_CORRESPONDENTS).unwrap())
            .map(|index| {
                let mut bytes = [0_u8; ACCOUNT_ID_LEN];
                bytes[..2].copy_from_slice(&index.to_be_bytes());
                bytes
            })
            .collect();
        let plan = plan_with_set(Vec::new(), set, &nobody(), usize::MAX / 2);
        assert_eq!(plan.correspondents.len(), MAX_CARRIED_CORRESPONDENTS);
        assert_eq!(plan.correspondents_not_carried, 1);
    }

    #[test]
    fn an_entry_takes_the_sender_and_the_record_whose_length_the_network_id_sets() {
        // Planned from public fields (64 + 75 + network id length + node
        // length), the same bytes the record of the opened grant takes, for the
        // shortest, a usual and the longest network id.
        let longest = vec![b'n'; MAX_NETWORK_ID_BYTES];
        for network in [b"a".as_slice(), b"public".as_slice(), longest.as_slice()] {
            let carried = grant(1, network);
            let record = carried.received_grant().expect("opened in a test");
            assert_eq!(GRANT_RECORD_FIXED_BYTES, 75);
            assert_eq!(
                carried.entry_len(),
                GRANT_SENDER_BYTES + 75 + network.len() + carried.node().as_bytes().len()
            );
            assert_eq!(
                carried.entry_len(),
                GRANT_SENDER_BYTES + record.encoded_len()
            );
        }
    }

    #[test]
    fn the_room_is_the_frame_less_its_fixed_part_the_payload_header_and_the_count() {
        assert_eq!(entry_room(1000, 100), 1000 - 100 - EMPTY_PAYLOAD_BYTES);
        assert_eq!(entry_room(100, 1000), 0);
    }
}
