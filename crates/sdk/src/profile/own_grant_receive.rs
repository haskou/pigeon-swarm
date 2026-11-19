// SPDX-License-Identifier: AGPL-3.0-only
//! Keeping the grant a sibling device sends to this device (spec section 4.5.5,
//! "own-device" paragraph; spec section 3.8.11; card PS-1310, holder
//! SL-HOLD-PS810 item 3).
//!
//! A sibling's message opens on a bound record (`0x01` or `0x02`), never on a
//! contact row, and carries one own-device grant batch. The keep rule has six
//! steps, in this order; the first failure drops the grant, stores nothing,
//! logs nothing and leaves the outcome of the message as it is:
//!
//! 1. the batch has exactly one entry ([`Profile::hold_own_grant`]; a batch with
//!    several entries is dropped whole, which costs availability only);
//! 2. the entry names the sending device: its account is the own account and its
//!    key hash is the one computed from the bound sender key, two separate
//!    compares, never the hash parsed from text;
//! 3. the grant network is listed by the own `IdentityDoc` of the kept records;
//! 4. this device has a mailbox in that network.
//!
//! A grant that passes leaves the open as a [`HeldOwnGrant`], in memory, until
//! the receiver has a node:
//!
//! 5. a `DeviceList` a node served in this profile open was observed (the
//!    served-this-open flag), else the receiver makes the one learning fetch of
//!    the open (the same tried flag as the refusal of a sibling message), and
//!    with no directory connection or a fetch that does not verify the grant is
//!    dropped;
//! 6. in one transaction, [`Profile::keep_own_grant`] asks again whether the
//!    sender key is the active holder of its id in the held own list and not
//!    revoked in the observed set, and only then stores the grant with the rules
//!    1 to 5 of `received_grants` unchanged.
//!
//! The record the message came on is never promoted, and the holder is the one
//! of the held own list, never of a list the message attached.

use pigeon_core::payload::{OwnGrantBatch, OwnGrantEntry};
use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::StoreError,
    own_mailboxes,
    received_grants::{self, SenderDeviceAddress},
};

use super::{Profile, grant_receive::HeldGrant};
use crate::linking::GrantSender;

/// What an open of the own mailbox held for the receiver, taken out once: the
/// slot of the receive path holds one of two kinds of grant, and each kind has
/// its own gate.
pub(crate) enum Held {
    /// A grant on a `0x01` record from an accepted correspondent: kept after the
    /// receive-side R3 (`device_send/grant_confirm.rs`).
    Correspondent(HeldGrant),
    /// A grant from a sibling device: kept by [`Profile::keep_own_grant`].
    Own(HeldOwnGrant),
}

/// A grant a sibling device sent that passed the local steps 1 to 4 of the
/// module documentation, held in memory for one receive.
///
/// Only [`Profile::hold_own_grant`] makes one (the fields are private). No
/// `Debug`, `Display`, `Clone` or `Serialize`: it holds a write key, which wipes
/// itself on drop through the type of its field (`ReceivedWriteGrant`).
pub(crate) struct HeldOwnGrant {
    grant: ReceivedWriteGrant,
    /// The sibling device the message was opened on.
    sender: RemoteDevice,
}

impl Profile {
    /// Steps 1 to 4 of the keep rule (module documentation) for the batch a
    /// message of the sibling `sender` carried. `None` when there was no batch
    /// or any step fails; the batch is wiped either way.
    pub(super) fn hold_own_grant(
        &self,
        batch: Option<OwnGrantBatch>,
        sender: &RemoteDevice,
    ) -> Option<Held> {
        // Step 1. Availability only: exactly one entry is the one-entry batch a
        // sibling's own send carries (spec section 3.8.11). The overflow batches
        // of a linking carry many entries; the overflow receive of the new device
        // (card PS-721) must not drop them under this rule, it builds its own.
        let [entry] = <[OwnGrantEntry; 1]>::try_from(batch?.into_entries()).ok()?;
        // Step 2, both halves: the account, and the hash of the typed bound key.
        let names_sender = entry.account_id() == self.account_id.as_bytes()
            && *entry.device_key_hash() == sender.key().device_address_hash();
        let network = entry.grant().network_id();
        let passes = names_sender
            && self.own_identity_doc_lists(network)
            && own_mailboxes::networks(&self.database).is_ok_and(|own| own.contains(network));
        passes.then(|| {
            Held::Own(HeldOwnGrant {
                grant: entry.into_grant(),
                sender: *sender,
            })
        })
    }

    /// Whether the own `IdentityDoc` of the kept records lists `network`. A
    /// record that cannot be read or verified lists nothing.
    fn own_identity_doc_lists(&self, network: &NetworkId) -> bool {
        matches!(
            self.published_records(&self.account_id),
            Ok(Some(kept)) if kept.identity_doc().network_ids().contains(network)
        )
    }

    /// Whether a list a node served was observed in this open (step 5, the
    /// flag the receiver reads before it fetches).
    pub(crate) fn own_list_served(&self) -> bool {
        self.lists_fetched.served()
    }

    /// Step 6: keeps `held` when, inside one transaction, its sender is still
    /// the active holder of its id in the held own list and the observed set does
    /// not hold its key as revoked, else drops it. Nothing is returned, nothing
    /// is logged: a grant that is not kept is gone.
    pub(crate) fn keep_own_grant(&self, held: HeldOwnGrant) {
        let HeldOwnGrant { grant, sender } = held;
        let device = GrantSender::of_device(&self.account_id, sender.key());
        let Ok(device) = SenderDeviceAddress::parse(&device.to_address()) else {
            return;
        };
        #[cfg(test)]
        run_before_keep();
        // Refused or not written: dropped, as at the receive gate.
        let _ = self.transact_with::<_, StoreError>(|transaction| {
            if !self.is_active_holder_not_revoked(&sender) {
                return Ok(());
            }
            received_grants::store_in(transaction, &self.root_key, &device, &grant).map(drop)
        });
    }

    /// The sender key is the active holder of its id in the held own list and
    /// the observed set does not hold it as revoked: the two halves of the
    /// check, read through the connection of the profile, so a call inside a
    /// transaction sees its writes. An error reads as no.
    fn is_active_holder_not_revoked(&self, sender: &RemoteDevice) -> bool {
        let held_list_names_it = matches!(
            self.published_records(&self.account_id),
            Ok(Some(kept)) if kept.device_list().active_device(sender.device_id()).as_ref() == Some(sender)
        );
        held_list_names_it && matches!(self.own_key_revoked(sender.key()), Ok(false))
    }
}

#[cfg(test)]
impl HeldOwnGrant {
    /// A held grant sent by this device itself, and that device, for the
    /// receiver tests, which have no sibling to open a message from: the keep
    /// reads the holder of this device from the held own list, as it does for a
    /// sibling.
    pub(crate) fn of_this_device_for_a_test(
        profile: &Profile,
        grant: ReceivedWriteGrant,
    ) -> (Self, RemoteDevice) {
        let sender = profile
            .own_holder(profile.device_id)
            .unwrap()
            .expect("this device holds its id in the held own list");
        (Self { grant, sender }, sender)
    }
}

#[cfg(test)]
thread_local! {
    /// What runs right before the transaction of a keep: a test commits a
    /// revocation there, the way another handle could between the decision and
    /// the store.
    static BEFORE_KEEP: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Clears the hook of [`set_before_own_grant_keep`] when dropped.
#[cfg(test)]
#[must_use = "the hook is cleared as soon as the guard is dropped"]
pub(in crate::profile) struct BeforeKeep;

#[cfg(test)]
impl Drop for BeforeKeep {
    fn drop(&mut self) {
        BEFORE_KEEP.set(None);
    }
}

/// Sets the hook that runs before every keep of this test thread until the
/// returned guard is dropped.
#[cfg(test)]
pub(in crate::profile) fn set_before_own_grant_keep(hook: impl FnMut() + 'static) -> BeforeKeep {
    BEFORE_KEEP.set(Some(Box::new(hook)));
    BeforeKeep
}

#[cfg(test)]
fn run_before_keep() {
    let Some(mut hook) = BEFORE_KEEP.take() else {
        return;
    };
    hook();
    BEFORE_KEEP.with_borrow_mut(|slot| {
        if slot.is_none() {
            *slot = Some(hook);
        }
    });
}

#[cfg(test)]
mod tests;
