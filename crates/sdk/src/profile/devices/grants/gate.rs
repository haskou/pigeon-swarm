// SPDX-License-Identifier: AGPL-3.0-only
//! The grant gate of the profile: it loads the facts of a write grant (a
//! received message, a sibling's batch or an outgoing grant), asks the verdict
//! of `pigeon_core::grants::gate` and acts on it (spec section 3.2.1, rows G1,
//! G2, G5, G6, G7 and W10; spec section 4.5.5; ADR 0021 section 2.5). A drop
//! stores nothing and logs nothing; a load that fails reads as a drop on the
//! receive rows and propagates on W10. The listed-network check is the one
//! function [`network_listed`], which every path calls, the gate and the
//! linking carriers (G8) alike; the carriers and the overflow batch (G9) do not
//! pass through the gate. The row map and the store steps are in ADR 0021
//! section 2.15 ("The grant gate of the profile"). Every grant that passes is
//! judged by the store's own rules (row G10, `pigeon_store::received_grants`).

use pigeon_core::{
    grants::gate::{
        EntryNames, GrantFacts, GrantRefusal, GrantVerdict, NetworkFacts, SendFacts, SiblingEntry,
        gate, network_refusal, send_refusal,
    },
    payload::{OwnGrantBatch, OwnGrantEntry},
};
use pigeon_crypto::{
    account::AccountId,
    identity_records::{device_list::RemoteDevice, identity_doc::VerifiedIdentityDoc},
    session::provenance::SessionProvenance,
    write_grant::ReceivedWriteGrant,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{correspondents, error::StoreError, own_mailboxes};

use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{Profile, directory::address::sender_address},
};

mod answer;
mod held;
mod source;

pub(crate) use self::answer::AnswerNode;
pub(crate) use self::held::{Held, HeldGrant, HeldOwnGrant, IntroAnswer};
pub(in crate::profile) use self::source::GrantSource;
pub(crate) use pigeon_core::grants::gate::network_listed;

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

    /// Row G1: stores `grant` when the verdict keeps it, drops it otherwise.
    pub(in crate::profile) fn keep_received_grant(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) {
        if is_kept(self.verdict_on_send_ready(source, grant)) {
            self.store_grant(source.sender, grant);
        }
    }

    /// Row G2: the grant, held for the receive-side R3 when the verdict keeps
    /// it; `None` (the grant is dropped) otherwise.
    pub(in crate::profile) fn hold_bound_record_grant(
        &self,
        source: &GrantSource<'_>,
        grant: ReceivedWriteGrant,
    ) -> Option<HeldGrant> {
        is_kept(self.verdict_on_bound_record(source, &grant)).then(|| HeldGrant {
            grant,
            sender: *source.sender,
        })
    }

    /// The verdict of row G1; `None` when a load failed.
    fn verdict_on_send_ready(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> Option<GrantVerdict> {
        let own_mailboxes = self.own_mailbox_networks().ok()?;
        Some(gate(&GrantFacts::SendReady {
            own_account: &self.account_id,
            sender: source.sender,
            held_holder: source.held_holder,
            networks: NetworkFacts {
                network: grant.network_id(),
                listed: source.sender_networks,
                own_mailboxes: &own_mailboxes,
            },
        }))
    }

    /// The verdict of row G2; `None` when a load failed.
    fn verdict_on_bound_record(
        &self,
        source: &GrantSource<'_>,
        grant: &ReceivedWriteGrant,
    ) -> Option<GrantVerdict> {
        let accepted_correspondent = self
            .is_accepted_correspondent(source.sender.account_id())
            .ok()?;
        let own_mailboxes = self.own_mailbox_networks().ok()?;
        Some(gate(&GrantFacts::BoundRecord {
            own_account: &self.account_id,
            sender: source.sender,
            accepted_correspondent,
            networks: NetworkFacts {
                network: grant.network_id(),
                listed: source.sender_networks,
                own_mailboxes: &own_mailboxes,
            },
        }))
    }

    /// Row G5: the grant of `batch` held for the receiver, or `None` when the
    /// verdict drops it or a load failed. The batch is wiped either way.
    pub(in crate::profile) fn hold_own_grant(
        &self,
        batch: OwnGrantBatch,
        sender: &RemoteDevice,
    ) -> Option<Held> {
        // Availability only: exactly one entry is the one-entry batch a
        // sibling's own send carries (spec section 3.8.11). The overflow batches
        // of a linking carry many entries; the overflow receive of the new device
        // must not drop them under this rule, it builds its own.
        let entries = <[OwnGrantEntry; 1]>::try_from(batch.into_entries());
        let one = entries.as_ref().ok().map(|[entry]| entry);
        if !is_kept(self.verdict_on_sibling_batch(one, sender)) {
            return None;
        }
        let Ok([entry]) = entries else {
            return None;
        };
        Some(Held::Own(HeldOwnGrant {
            grant: entry.into_grant(),
            sender: *sender,
        }))
    }

    /// The verdict of row G5 on `entry`, the batch's only one or `None`; `None`
    /// when a load failed.
    fn verdict_on_sibling_batch(
        &self,
        entry: Option<&OwnGrantEntry>,
        sender: &RemoteDevice,
    ) -> Option<GrantVerdict> {
        let Some(entry) = entry else {
            return Some(gate(&GrantFacts::SiblingBatch {
                own_account: &self.account_id,
                sender,
                entry: None,
            }));
        };
        let own_listed = self.own_listed_networks();
        let own_mailboxes = self.own_mailbox_networks().ok()?;
        Some(gate(&GrantFacts::SiblingBatch {
            own_account: &self.account_id,
            sender,
            entry: Some(SiblingEntry {
                names: EntryNames::of(entry),
                networks: NetworkFacts {
                    network: entry.grant().network_id(),
                    listed: &own_listed,
                    own_mailboxes: &own_mailboxes,
                },
            }),
        }))
    }

    /// Rows G6 and G7: keeps `held` when, inside one transaction, the verdict
    /// on its sender is that it is still the active holder of its id in the held
    /// own list and the observed set does not hold its key as revoked, else
    /// drops it. Nothing is returned and nothing is logged: a grant that is not
    /// kept is gone.
    pub(crate) fn keep_own_grant(&self, held: HeldOwnGrant) {
        let HeldOwnGrant { grant, sender } = held;
        let address = sender_address(&self.account_id, sender.key());
        before_keep();
        // Refused or not written: dropped, as at the receive gate.
        let _ = self.transact_with::<_, StoreError>(|transaction| {
            if !is_kept(self.verdict_on_own_sender(&sender)) {
                return Ok(());
            }
            self.vault
                .store_received_grant_in(transaction, &address, &grant)
                .map(drop)
        });
    }

    /// Whether a list a node served was observed in this open: the condition of
    /// row G6, which the receiver reads before it fetches.
    pub(crate) fn own_list_served(&self) -> bool {
        self.lists_fetched.served()
    }

    /// The verdict of rows G6 and G7, with the holder read through the
    /// connection of the profile so a call inside a transaction sees its
    /// writes; `None` when the read failed.
    fn verdict_on_own_sender(&self, sender: &RemoteDevice) -> Option<GrantVerdict> {
        let own_holder = self.own_holder(sender.device_id()).ok()?;
        Some(gate(&GrantFacts::SiblingKeep {
            sender,
            own_holder: own_holder.as_ref(),
        }))
    }

    /// Row W10 at the seal: `Ok(Ok(()))` when a grant for `network` may go to
    /// `peer`, whose verified `IdentityDoc` the profile holds as `peer_doc`,
    /// else why none may. Signs nothing and builds no grant; the own mailbox record is opened
    /// only to read its registration version. Errors: [`SdkError::Store`].
    pub(in crate::profile) fn seal_refusal(
        &self,
        peer: &AccountId,
        peer_doc: &VerifiedIdentityDoc,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        let accepted_correspondent = self.is_accepted_correspondent(peer)?;
        let own_mailboxes = self.own_mailbox_networks()?;
        let mailbox_nodes = self.mailbox_node_networks(network)?;
        Ok(send_refusal(&SendFacts::Seal {
            accepted_correspondent,
            networks: NetworkFacts {
                network,
                listed: peer_doc.network_ids(),
                own_mailboxes: &own_mailboxes,
            },
            mailbox_nodes: &mailbox_nodes,
        }))
    }

    /// Row W10 on the contact the profile holds for `peer` now: asked before
    /// any request about `peer`, so a peer no grant may go to causes no fetch.
    /// With no contact held only the networks stay unchecked (the seal asks
    /// them). Errors: `SdkError::PeerRecord` for a stored record that no longer
    /// verifies, `Store`.
    pub(crate) fn held_contact_grant_refusal(
        &self,
        peer: &AccountId,
        network: &NetworkId,
    ) -> Result<Result<(), GrantRefusal>, SdkError> {
        let held = self.read_contact(peer)?;
        let listed = held
            .as_ref()
            .map(|read| read.contact.identity_doc_crypto().network_ids());
        let accepted_correspondent = self.is_accepted_correspondent(peer)?;
        let own_mailboxes = self.own_mailbox_networks()?;
        let mailbox_nodes = self.mailbox_node_networks(network)?;
        Ok(send_refusal(&SendFacts::BeforeRequest {
            accepted_correspondent,
            network,
            own_mailboxes: &own_mailboxes,
            mailbox_nodes: &mailbox_nodes,
            listed,
        }))
    }

    /// The networks a grant of this device may go to for a peer whose verified
    /// `IdentityDoc` lists `listed`: those this device has a mailbox in and the
    /// peer lists (the network checks of row W10). Errors: [`StoreError`] on
    /// the mailboxes.
    pub(in crate::profile) fn grantable_networks(
        &self,
        listed: &[NetworkId],
    ) -> Result<Vec<NetworkId>, StoreError> {
        let own = self.own_mailbox_networks()?;
        Ok(own
            .iter()
            .filter(|network| network_refusal(&own, Some(listed), network).is_none())
            .cloned()
            .collect())
    }

    /// Whether `peer` is an accepted correspondent: the one reading of the
    /// set for every row (`pigeon_store::correspondents`).
    pub(in crate::profile) fn is_accepted_correspondent(
        &self,
        peer: &AccountId,
    ) -> Result<bool, StoreError> {
        correspondents::contains(&self.database, peer)
    }

    /// The networks this device has a mailbox in: the one reading for every row.
    fn own_mailbox_networks(&self) -> Result<Vec<NetworkId>, StoreError> {
        own_mailboxes::networks(&self.database)
    }

    /// The networks the own `IdentityDoc` of the kept records lists. A record
    /// that cannot be read or verified lists nothing.
    fn own_listed_networks(&self) -> Vec<NetworkId> {
        match self.published_records_crypto(&self.account_id) {
            Ok(Some(kept)) => kept.identity_doc_crypto().network_ids().to_vec(),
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

    /// Row G1 for `held`, whose record became `0x02` while it waited: judged by the
    /// `contact` that is held now, as a grant that arrives now.
    pub(in crate::profile) fn keep_held_on_send_ready(
        &self,
        contact: &StoredContact,
        held: HeldGrant,
    ) {
        let HeldGrant { grant, sender } = held;
        let holder = contact
            .device_list_crypto()
            .active_device(sender.device_id());
        let source = GrantSource::of(holder.as_ref(), &sender, contact);
        self.keep_received_grant(&source, &grant);
    }

    /// Stores `grant` under the address of `sender` once the gate let it
    /// through; the store's rules (row G10) judge it. Refused or not written:
    /// dropped, and nothing is logged. Private to the gate, so no unchecked
    /// grant is stored from another module.
    fn store_grant(&self, sender: &RemoteDevice, grant: &ReceivedWriteGrant) {
        let address = sender_address(sender.account_id(), sender.key());
        let _ = self
            .vault
            .store_received_grant(&self.database, &address, grant);
    }
}

/// Whether the verdict keeps the grant; a failed load (`None`) and a drop are
/// the same: the grant is gone.
const fn is_kept(verdict: Option<GrantVerdict>) -> bool {
    match verdict {
        Some(GrantVerdict::Keep) => true,
        Some(GrantVerdict::Drop(_)) | None => false,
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
pub(crate) use self::support::{delete_session_row, session_row};
#[cfg(test)]
mod support;
#[cfg(test)]
mod tests;
