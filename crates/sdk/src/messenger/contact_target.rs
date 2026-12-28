// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging target of a contact this profile holds (ADR 0021 section 2.16): what a front end
//! sends to when it holds a contact but no card the contact issued, such as a contact added by its
//! username, or one whose card is no longer at hand after a restart.
//!
//! The target names the nodes kept with the contact, the ones of its card that the add kept,
//! or, for a contact with none, the directory node of this device: never both, and always as intro
//! nodes. A node that is not the custodian of the contact's devices gives no ticket for them. That
//! is "not now" and no refusal for good (ADR 0021 section 2.6.2, rule 9), so a copy that no node of
//! the target serves waits, and ends at its age limit. The node of a contact's
//! mailbox is the one its held grant names (ADR 0021 section 2.16.1), so a send to this target is a
//! `Put` at that node when a grant is held and goes through the intro queue otherwise; the nodes of
//! the target are never sent the mailbox id (ADR 0021 section 2.13).

use super::Messenger;
use crate::{
    error::SdkError,
    identifiers::AccountId as SdkAccountId,
    mailbox_vault::MailboxVault as _,
    messaging_target::MessagingTarget,
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
};

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The target of the contact `account` this profile holds, for the send family
    /// ([`Messenger::send`], [`Messenger::accept`], [`Messenger::resend_queued`],
    /// [`Messenger::confirm_senders`], [`Messenger::fetch_contact_profile`]). It names the nodes
    /// kept with the contact, without the one that takes class U alone in `roles`; when none is
    /// kept or left, it names the directory node of `roles` (`roles.named()`). A send to it `Put`s
    /// only at the node that a held grant of the contact names; with no grant held it reaches the
    /// contact only through the intro queue at a node of the target, and only if that node is the
    /// custodian of the contact's devices. The account of the target is the stored id, never the
    /// argument. Reads the store only; dials nothing.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::ProfileNotAContact`] when
    /// this profile holds no contact for `account`; [`SdkError::Contact`] for a `roles.named()`
    /// a card cannot carry; [`SdkError::Store`] when the profile cannot read its records, also with
    /// `KeptNodesMalformed` for kept nodes that do not read back (never the own node instead).
    pub fn target_of_contact(
        &self,
        account: &SdkAccountId,
        roles: &NodeRoles,
    ) -> Result<MessagingTarget, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let held = self
            .profile
            .held_account_of_claim_crypto(account.as_crypto().as_bytes())?
            .ok_or(SdkError::ProfileNotAContact)?;
        let kept = self
            .profile
            .kept_nodes_of_contact(&held)?
            .and_then(|card| card.without_nodes(|node| roles.takes_class_u_only(node)));
        match kept {
            Some(card) => Ok(MessagingTarget::at_kept_nodes(card)),
            None => MessagingTarget::synthesized(&held, roles.named()),
        }
    }
}
