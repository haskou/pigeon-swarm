// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging target of a contact this profile holds (ADR 0021 section 2.16): what a front end
//! sends to when it holds a contact but no card the contact issued, such as a contact added by its
//! username.
//!
//! The target names the directory node of this device and no mailbox node. A held grant names no
//! node, so the one proof of the node of a contact's mailbox is a card the contact issued; with
//! none, a `Put` would name the contact's mailbox at a node that may not hold it, and that node
//! could tie the mailbox to the account (ADR 0021 section 2.13). A send to this target therefore
//! goes through the intro queue only.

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
    /// [`Messenger::confirm_senders`], [`Messenger::fetch_contact_profile`]). It names the
    /// directory node of `roles` (`roles.named()`) and no mailbox node, so a send to it never
    /// `Put`s: it reaches the contact only through the intro queue at that node, and only if that
    /// node is the custodian of the contact's devices. Adding the contact proved the account
    /// there (the node served its `IdentityDoc`), not the custody. The account of the target is
    /// the stored id, never the argument. Reads the store only; dials nothing.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::ProfileNotAContact`] when
    /// this profile holds no contact for `account`; [`SdkError::Contact`] for a `roles.named()`
    /// a card cannot carry; [`SdkError::Store`] when the profile cannot read its records.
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
        MessagingTarget::synthesized(&held, roles.named())
    }
}
