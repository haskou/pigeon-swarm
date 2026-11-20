// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate: the one place that decides whether a write grant of a
//! received message, a sibling's batch or an outgoing grant is kept, held or
//! dropped (spec section 3.2.1, rows G1, G2, G5, G6, G7 and W10; spec section
//! 4.5.5; ADR 0021 section 2.5). The paths of the rows below call it, and no
//! other code repeats a check of these rows. The linking carriers (G8) and the
//! overflow batch (G9) do not pass through it; the last table says where they
//! stand. The listed-network check is the one function [`network_listed`], which
//! every path calls, the gate and the linking carriers alike:
//!
//! | Row | Path | Function |
//! |---|---|---|
//! | G1, G2 | a grant in a message opened on a session record | [`Profile::receive_grant`], which runs [`Profile::keep_received_grant`] or [`Profile::hold_bound_record_grant`] by the provenance of the record |
//! | G3, G4 | the receive-side R3 of a held grant | `device_send/grant_confirm.rs` keeps it with [`Profile::keep_grant`] |
//! | G5 | a sibling device's one-entry batch | [`Profile::hold_own_grant`] |
//! | G6, G7 | the keep of a sibling's grant | [`Profile::keep_own_grant`] |
//! | W10 | a grant this device offers | [`Profile::grant_refusal`]; before any request for the peer, [`Profile::held_contact_grant_refusal`] asks it on the contact the profile holds |
//! | W10 | the answer to an accepted correspondent's intro message | [`Profile::intro_answer_refusal`], bound B1 and the answer in `gate/answer.rs` |
//!
//! The rows outside the gate, each with its own store step:
//!
//! | Row | Path | Where |
//! |---|---|---|
//! | G8 | the linking carriers: the provisioning on the new device at activation, the A8 grants of the reply on the existing device | the new device checks the networks with [`network_listed`] in `new_device_draft/carried.rs::check_networks` (the whole set is refused when one grant is unlisted) and stores in `carried.rs::store`; the existing device checks them in A8 (`linking/existing/accept.rs`) and stores in `Profile::store_linked_device_grants` (`linked.rs`); the new device's N2 (`linking/receive.rs`) and the grant plan (`linking/grants.rs::plan_grants`) call [`network_listed`] too. These stores are not behind the gate and have no own-mailbox half: the carrier is the user's own linking |
//! | G9 | an overflow batch of a linking | missing (PS-721, PS-709); when it lands it calls [`network_listed`] and goes through this gate or is named here |
//! | G10 | the store every kept grant reaches | `pigeon_store::received_grants::store` and `store_in`: the one implementation of the store rules |
//!
//! The checks of one row run in a fixed order and the first that fails drops
//! the grant (a [`GrantDrop`]), stores nothing and logs nothing. The checks that
//! the rows share (an accepted correspondent, the network listed by the
//! sender's `IdentityDoc`, a mailbox of this device in the network) are one
//! function, `Profile::shared_checks`; the rows compose it with their own
//! first and last checks:
//!
//! - **G1**, a record that is `0x02` send-ready: the sender is the active holder
//!   of its id in the `DeviceList` the profile held before the message (never
//!   the one the message attached); the shared checks without the
//!   correspondent; the sender is another account (own devices carry grants by
//!   the linking provisioning or by G5, never as a contact's). Then the store.
//! - **G2**, a record that is `0x01`: the sender is another account; the shared
//!   checks with the accepted correspondent. The grant is held in memory
//!   ([`HeldGrant`]) until the receive-side R3 keeps it (G3), so a stranger
//!   causes no fetch.
//! - **G5**, a sibling's message: the batch has exactly one entry (a batch of
//!   several is dropped whole, which costs availability only); the entry names
//!   the sending device (its account is the own account and its key hash is the
//!   one computed from the bound sender key, two separate compares, never the
//!   hash parsed from text); the shared checks against the own `IdentityDoc` of
//!   the kept records. The grant is held ([`HeldOwnGrant`]).
//! - **G6, G7**: once a `DeviceList` a node served in this open was observed
//!   (the receiver's one step for it, `Receiver::confirm_own_grant`), the keep
//!   asks again, inside the transaction that stores the grant, whether the
//!   sender is the holder that `Profile::own_holder` answers for its id: the
//!   active holder in the held own list and not revoked in the own lists. The
//!   record the message came on is never
//!   promoted.
//! - **W10**, a grant leaving: the shared checks for the peer. A grant-only
//!   message that fails them seals nothing.
//!
//! The store's own rules (one grant per sender device and network, the mailbox
//! id fixed, a lower version ignored; row G10) judge every grant that passes, in
//! `pigeon_store::received_grants`.

use pigeon_core::payload::{OwnGrantBatch, OwnGrantEntry};
use pigeon_crypto::{
    account::AccountId,
    identity_records::{device_list::RemoteDevice, identity_doc::VerifiedIdentityDoc},
    session::provenance::SessionProvenance,
    write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{correspondents, error::StoreError, own_mailboxes, received_grants};

use super::address::sender_address;
use crate::{
    error::{GrantRefusal, SdkError},
    profile::Profile,
};

mod answer;
mod held;
mod source;

pub(crate) use self::answer::AnswerNode;
pub(in crate::profile) use self::answer::IntroAnswers;
pub(crate) use self::held::{Held, HeldGrant, HeldOwnGrant, IntroAnswer};
pub(in crate::profile) use self::source::GrantSource;

/// Why the gate drops a grant: the first check of its row that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum GrantDrop {
    /// One of the checks the rows share failed (`Profile::shared_checks`).
    Refused(GrantRefusal),
    /// G1: the sender is not the active holder of its id in the list the profile
    /// held before the message.
    SenderNotHeldHolder,
    /// G1, G2: the sender is the own account, whose devices never send a
    /// contact's grant.
    SenderIsThisAccount,
    /// G5: the batch has no entry or several.
    NotOneEntry,
    /// G5: the entry does not name the device the message was opened on.
    EntryNamesAnotherDevice,
    /// G6, G7: the sender key is not the holder of its id that `own_holder`
    /// answers: not the active holder in the held own list, or revoked in the
    /// own lists.
    SenderNotActiveHolder,
    /// A read of the profile failed: it reads as no.
    Unreadable,
}

impl Profile {
    /// Rows G1 and G2 for a grant that arrived in a message opened on a record
    /// of `provenance`: on a `0x02` record the grant is kept when G1 lets it
    /// and nothing is left; on a `0x01` record G2 holds it for the receive-side
    /// R3, or drops it.
    pub(in crate::profile) fn receive_grant(
        &self,
        provenance: SessionProvenance,
        source: &GrantSource<'_>,
        grant: ReceivedWriteGrant,
    ) -> Option<HeldGrant> {
        match provenance {
            SessionProvenance::SendReady => {
                self.keep_received_grant(source, &grant);
                None
            }
            SessionProvenance::BoundNotConfirmed => self.hold_bound_record_grant(source, grant),
        }
    }

    /// Row G1: stores `grant` when every check passes, drops it otherwise.
    pub(in crate::profile) fn keep_received_grant(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) {
        if self.admit_on_send_ready(source, grant).is_ok() {
            self.store_grant(source.sender, grant);
        }
    }

    /// Row G2: the grant, held for the receive-side R3, when every local check
    /// passes; `None` (the grant is dropped) otherwise.
    pub(in crate::profile) fn hold_bound_record_grant(
        &self,
        source: &GrantSource<'_>,
        grant: ReceivedWriteGrant,
    ) -> Option<HeldGrant> {
        self.admit_on_bound_record(source, &grant)
            .ok()
            .map(|()| HeldGrant {
                grant,
                sender: *source.sender,
            })
    }

    /// The checks of row G1, in order.
    fn admit_on_send_ready(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> Result<(), GrantDrop> {
        if source.held_holder != Some(source.sender) {
            return Err(GrantDrop::SenderNotHeldHolder);
        }
        read_as_no(self.shared_checks(None, Some(source.sender_networks), grant.network_id()))?;
        self.other_account(source.sender)
    }

    /// The checks of row G2, in order.
    fn admit_on_bound_record(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> Result<(), GrantDrop> {
        self.other_account(source.sender)?;
        read_as_no(self.shared_checks(
            Some(source.sender.account_id()),
            Some(source.sender_networks),
            grant.network_id(),
        ))
    }

    /// Row G5: the grant of `batch` held for the receiver, or why it is
    /// dropped. The batch is wiped either way.
    pub(in crate::profile) fn hold_own_grant(
        &self,
        batch: OwnGrantBatch,
        sender: &RemoteDevice,
    ) -> Result<Held, GrantDrop> {
        // Availability only: exactly one entry is the one-entry batch a
        // sibling's own send carries (spec section 3.8.11). The overflow batches
        // of a linking carry many entries; the overflow receive of the new device
        // must not drop them under this rule, it builds its own.
        let [entry] = <[OwnGrantEntry; 1]>::try_from(batch.into_entries())
            .map_err(|_| GrantDrop::NotOneEntry)?;
        // Both halves: the account, and the hash of the typed bound key.
        let names_sender = entry.account_id() == self.account_id.as_bytes()
            && *entry.device_key_hash() == sender.key().device_address_hash();
        if !names_sender {
            return Err(GrantDrop::EntryNamesAnotherDevice);
        }
        let own_networks = self.own_listed_networks();
        read_as_no(self.shared_checks(None, Some(&own_networks), entry.grant().network_id()))?;
        Ok(Held::Own(HeldOwnGrant {
            grant: entry.into_grant(),
            sender: *sender,
        }))
    }

    /// Rows G6 and G7: keeps `held` when, inside one transaction, its sender is
    /// still the active holder of its id in the held own list and the observed
    /// set does not hold its key as revoked, else drops it. Nothing is returned
    /// and nothing is logged: a grant that is not kept is gone.
    pub(crate) fn keep_own_grant(&self, held: HeldOwnGrant) {
        let HeldOwnGrant { grant, sender } = held;
        let address = sender_address(&self.account_id, sender.key());
        before_keep();
        // Refused or not written: dropped, as at the receive gate.
        let _ = self.transact_with::<_, StoreError>(|transaction| {
            if self.own_sender_standing(&sender).is_err() {
                return Ok(());
            }
            received_grants::store_in(transaction, &self.root_key, &address, &grant).map(drop)
        });
    }

    /// Whether a list a node served was observed in this open: the condition of
    /// row G6, which the receiver reads before it fetches.
    pub(crate) fn own_list_served(&self) -> bool {
        self.lists_fetched.served()
    }

    /// The two checks of rows G6 and G7, read through the connection of the
    /// profile so a call inside a transaction sees its writes.
    fn own_sender_standing(&self, sender: &RemoteDevice) -> Result<(), GrantDrop> {
        match self.own_holder(sender.device_id()) {
            Ok(Some(holder)) if holder == *sender => Ok(()),
            Ok(Some(_) | None) => Err(GrantDrop::SenderNotActiveHolder),
            Err(_) => Err(GrantDrop::Unreadable),
        }
    }

    /// Row W10: `Ok(Ok(()))` when a grant for `network` may go to `peer`, whose
    /// verified `IdentityDoc` the profile holds as `peer_doc` (`None` when no
    /// contact is held yet: the network is checked on the contact the send path
    /// stores), else why none may. Reads no key.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the correspondents or the own mailboxes cannot
    /// be read.
    pub(in crate::profile) fn grant_refusal(
        &self,
        peer: &AccountId,
        peer_doc: Option<&VerifiedIdentityDoc>,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        let listed = peer_doc.map(VerifiedIdentityDoc::network_ids);
        Ok(self.shared_checks(Some(peer), listed, network)?)
    }

    /// Row W10 on the contact the profile holds for `peer` now: as
    /// [`Profile::grant_refusal`] with the verified `IdentityDoc` of that
    /// contact (`None` when none is held). A caller asks it before it sends any
    /// request about `peer`, so a peer no grant may go to causes no fetch (the
    /// rotation's learning `DeviceList` fetch, the grant-only seal).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record of the contact no longer
    /// verifies; [`SdkError::Store`] when the contact, the correspondents or
    /// the own mailboxes cannot be read.
    pub(crate) fn held_contact_grant_refusal(
        &self,
        peer: &AccountId,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        let held = self.read_contact(peer)?;
        let peer_doc = held.as_ref().map(|read| read.contact.identity_doc());
        self.grant_refusal(peer, peer_doc, network)
    }

    /// The checks the rows share, in order: the account is an accepted
    /// correspondent (when `correspondent` names one), the network is among
    /// `listed` (when the networks are known), and this device has a mailbox in
    /// the network.
    ///
    /// # Errors
    /// [`StoreError`] when the correspondents or the own mailboxes cannot be
    /// read.
    fn shared_checks(
        &self,
        correspondent: Option<&AccountId>,
        listed: Option<&[NetworkId]>,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, StoreError> {
        if let Some(peer) = correspondent
            && !self.is_accepted_correspondent(peer)?
        {
            return Ok(Err(GrantRefusal::NotACorrespondent));
        }
        let own = own_mailboxes::networks(&self.database)?;
        Ok(network_refusal(&own, listed, network).map_or(Ok(()), Err))
    }

    /// The networks a grant of this device may go to for a peer whose verified
    /// `IdentityDoc` lists `listed`: those this device has a mailbox in and the
    /// peer lists (the network checks of row W10, for the work a fan-out still
    /// has to do).
    ///
    /// # Errors
    /// [`StoreError`] when the own mailboxes cannot be read.
    pub(in crate::profile) fn grantable_networks(
        &self,
        listed: &[NetworkId],
    ) -> Result<Vec<NetworkId>, StoreError> {
        let own = own_mailboxes::networks(&self.database)?;
        Ok(own
            .iter()
            .filter(|network| network_refusal(&own, Some(listed), network).is_none())
            .cloned()
            .collect())
    }

    /// Whether `peer` is an accepted correspondent: the one reading of the
    /// set for every row (`pigeon_store::correspondents`).
    fn is_accepted_correspondent(&self, peer: &AccountId) -> Result<bool, StoreError> {
        correspondents::contains(&self.database, peer)
    }

    /// The sender is another account than this one (rows G1, G2 and W10 for
    /// the intro answer).
    fn other_account(&self, sender: &RemoteDevice) -> Result<(), GrantDrop> {
        if sender.account_id() == &self.account_id {
            Err(GrantDrop::SenderIsThisAccount)
        } else {
            Ok(())
        }
    }

    /// The networks the own `IdentityDoc` of the kept records lists. A record
    /// that cannot be read or verified lists nothing.
    fn own_listed_networks(&self) -> Vec<NetworkId> {
        match self.published_records(&self.account_id) {
            Ok(Some(kept)) => kept.identity_doc().network_ids().to_vec(),
            Ok(None) | Err(_) => Vec::new(),
        }
    }

    /// Rows G3 and G4: keeps `held`, the grant G2 held and the receive-side R3
    /// confirmed. A caller outside the gate has no other way to store a grant:
    /// the only value it can pass is one the gate made.
    pub(in crate::profile) fn keep_grant(&self, held: HeldGrant) {
        let HeldGrant { grant, sender } = held;
        self.store_grant(&sender, &grant);
    }

    /// Stores `grant` under the address of `sender` once the gate let it
    /// through; the store's rules (row G10) judge it. Refused or not written:
    /// dropped, and nothing is logged. Private to the gate, so no unchecked
    /// grant is stored from another module.
    fn store_grant(&self, sender: &RemoteDevice, grant: &ReceivedWriteGrant) {
        let address = sender_address(sender.account_id(), sender.key());
        let _ = received_grants::store(&self.database, &self.root_key, &address, grant);
    }
}

/// Whether `network` is among the `listed` networks of an `IdentityDoc`: the one
/// listed-network predicate of every grant path (rows G1, G2, G5 and W10 by
/// `network_refusal`; the G8 carriers, N2, A8, the activation check and the
/// carried-grant plan call it directly). It takes the slice, never an `Option`, so no caller reads
/// "no list" as "every network": an empty `listed` lists nothing and refuses
/// every network (fail closed). It does not ask for a mailbox of this device;
/// that half is `network_refusal`'s alone.
pub(crate) fn network_listed(listed: &[NetworkId], network: &NetworkId) -> bool {
    listed.contains(network)
}

/// The network checks every grant row shares, in order: the network is among
/// `listed` when the networks of the peer are known, and among the `own`
/// networks this device has a mailbox in. The one implementation of both.
fn network_refusal(
    own: &[NetworkId],
    listed: Option<&[NetworkId]>,
    network: &NetworkId,
) -> Option<GrantRefusal> {
    if listed.is_some_and(|networks| !network_listed(networks, network)) {
        return Some(GrantRefusal::NetworkNotListed);
    }
    (!own.contains(network)).then_some(GrantRefusal::NoOwnMailbox)
}

/// A read of the profile that failed reads as no (the receive rows drop the
/// grant); the send row propagates the error instead.
fn read_as_no(checked: Result<Result<(), GrantRefusal>, StoreError>) -> Result<(), GrantDrop> {
    match checked {
        Ok(Ok(())) => Ok(()),
        Ok(Err(refusal)) => Err(GrantDrop::Refused(refusal)),
        Err(_) => Err(GrantDrop::Unreadable),
    }
}

/// Nothing runs before a keep in a product build.
#[cfg(not(test))]
const fn before_keep() {}

#[cfg(test)]
use self::support::before_keep;
#[cfg(test)]
pub(in crate::profile) use self::support::{BeforeKeep, set_before_own_grant_keep};

#[cfg(test)]
pub(crate) use self::support::{before_seal_commit, delete_session_row, session_row};
#[cfg(test)]
mod support;
#[cfg(test)]
mod tests;
