// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from its card (spec section 3.2, "Verification", and section
//! 3.6.6; ADR 0021 section 2.5; flow F09).
//!
//! The card is a **claim**: its account id is never trusted because the card
//! states it. The add asks every intro node of the card that answers (rule C1 of
//! SL-DEC-G12, at most four) for the `IdentityDoc` of the claimed account and for
//! its `DeviceList`, and:
//!
//! 1. per node, the two keys of the `IdentityDoc` it serves must name the claimed
//!    account (`resolve_claimed_account`: the `AccountId` of both keys, one
//!    SHA-256 of the PQ key and one of the 86-byte input, before any signature,
//!    spec section 3.13.7); a node that serves another account's document, a
//!    record that does not decode or a node that does not answer is one refused
//!    answer, and the add goes on with the others. The list of the own account is
//!    never read as a contact's;
//! 2. every answer goes to the contact rules together (`Profile::add_contact_from_answers`,
//!    ADR 0011 section 2.6, merge list, point 6.1): the full verification of both
//!    records, signatures included, and a revocation that only one node serves is
//!    kept;
//! 3. the contact and the correspondent record (ADR 0021 section 2.5) are stored in
//!    one transaction, and only when the fold reports no refusal (an equivocation,
//!    or a refused `IdentityDoc` beside a list that taught); an answer refused
//!    outright beside an accepted one is one refused answer and does not stop the
//!    add;
//! 4. only after that commit is the safety number computed, from the verified
//!    keys of the stored contact and the own keys of the seed (both `AccountId`s),
//!    never from a byte of the card. It costs about a million bytes of SHA-512,
//!    so it is computed on this user action only, never per received record.
//!
//! The contact is **unverified** when it is new to the profile. A contact the
//! profile already holds keeps the trust state it has (verified, marked changed):
//! the add reports it in [`AddedContact::trust`] and never writes it. Only the
//! verify and reconfirm of [`Profile`](crate::Profile) change it (spec section
//! 3.2, "Verification"; flow F09).
//! The add sends nothing: it fetches no bundle (no one-time prekey is spent), puts
//! nothing, reserves no intro ticket and sends no grant (the grant goes with the
//! next send). A removed device connects to no node. No log line and no error
//! carries a byte of the card, an address or an account id.

use pigeon_crypto::{account::AccountId, safety_number::SafetyNumber};

use super::{Messenger, send::resolve_claimed_account};
use crate::{
    contact_card::{CardNodes, ContactCard},
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    mailbox_vault::MailboxVault as _,
    port::{DirectoryConnector, NodeConnector},
    profile::ContactTrust,
};

#[cfg(test)]
mod tests;

/// A contact that was added from a card. A new contact is stored unverified: the
/// user compares the [`safety number`](Self::safety_number) with the other party
/// out of band, and verifying it is the verify command of flow F09. A contact
/// the profile already held keeps its [`trust`](Self::trust) state.
#[derive(Debug, Clone)]
pub struct AddedContact {
    account_id: AccountId,
    safety_number: SafetyNumber,
    trust: ContactTrust,
}

impl AddedContact {
    /// The account of the contact, proven by its served `IdentityDoc`.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The safety number of this account and the contact (60 digits, the same
    /// from both sides), to compare out of band.
    #[must_use]
    pub const fn safety_number(&self) -> &SafetyNumber {
        &self.safety_number
    }

    /// The trust state the profile stores for the contact after the add: what
    /// a caller shows, so a contact that is verified or marked changed is never
    /// reported as unverified.
    #[must_use]
    pub const fn trust(&self) -> ContactTrust {
        self.trust
    }
}

/// What one card node served for the claimed account.
struct Answer {
    account_id: AccountId,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Adds the account `card` names as a contact (see the module documentation):
    /// the contact is stored **unverified** (a held one keeps its trust state),
    /// is an accepted correspondent in the same transaction, and the returned
    /// [`AddedContact`] carries the safety number to compare out of band and the
    /// trust state. Adding a contact the profile already holds
    /// (a stranger whose first message stored it) keeps its records and its
    /// post-quantum pin, and adding the same account again changes nothing.
    /// Nothing is sent to any node but the two directory fetches of each card
    /// node.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::Transport`] when no intro node of the card answers;
    /// [`SdkError::PeerRecord`] and [`SdkError::PeerEquivocation`] when the served
    /// records do not verify, belong to another account or are older than the
    /// held ones (nothing is stored, except what a refused record still taught a
    /// held contact, which leaves no correspondent and no number);
    /// [`SdkError::OwnListAsContactList`] for a card of this account;
    /// [`SdkError::Store`] when the profile cannot write or its trust record of
    /// the contact is malformed; [`SdkError::Crypto`]
    /// when the number cannot be derived.
    pub async fn add_contact(&self, card: &ContactCard) -> Result<AddedContact, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        let addresses: Vec<&str> = card.node_addresses().collect();
        let nodes = CardNodes::of(&addresses)?;
        let (account_id, answers) = self.answers_of_intro_nodes(card, &nodes).await?;
        let served: Vec<(&[u8], &[u8])> = answers
            .iter()
            .map(|answer| {
                (
                    answer.identity_doc.as_slice(),
                    answer.device_list.as_slice(),
                )
            })
            .collect();
        let contact = self
            .profile
            .add_contact_from_answers(&account_id, &served)?;
        // A call of the safety number of this crate (the other is the verify of
        // `Profile::verify_contact`): after the commit, from the stored (verified)
        // keys of the contact and the own keys of the seed.
        let own_keys = self.account.account().keys()?;
        let safety_number = SafetyNumber::between(own_keys, contact.identity_doc().keys())?;
        let trust = self.profile.contact_trust(&account_id)?;
        Ok(AddedContact {
            account_id,
            safety_number,
            trust,
        })
    }

    /// The answers of the intro nodes of `nodes` that answered, in card order,
    /// with the account they prove (the claim of the card: every answer hashed to
    /// it). At least one answer.
    ///
    /// # Errors
    /// [`SdkError::OwnListAsContactList`] as soon as a node is asked for the own
    /// list (every node would be); otherwise, when no node gave an answer, the
    /// first refusal of a served record, or else the first transport error.
    async fn answers_of_intro_nodes(
        &self,
        card: &ContactCard,
        nodes: &CardNodes<'_>,
    ) -> Result<(AccountId, Vec<Answer>), SdkError> {
        let mut answers = Vec::with_capacity(nodes.intro.len());
        let mut first_refusal: Option<SdkError> = None;
        let mut first_transport: Option<SdkError> = None;
        for address in nodes.intro {
            match self.answer_of(address, card).await {
                Ok(answer) => answers.push(answer),
                Err(SdkError::OwnListAsContactList) => return Err(SdkError::OwnListAsContactList),
                Err(failed @ SdkError::Transport(_)) => {
                    first_transport.get_or_insert(failed);
                }
                Err(refused) => {
                    first_refusal.get_or_insert(refused);
                }
            }
        }
        let Some(account_id) = answers.first().map(|answer| answer.account_id) else {
            return Err(first_refusal
                .or(first_transport)
                .unwrap_or(SdkError::NoNodeAddress));
        };
        Ok((account_id, answers))
    }

    /// What the node at `address` serves for the claimed account: the
    /// `IdentityDoc`, whose two keys name the claim, and then the `DeviceList`.
    async fn answer_of(&self, address: &str, card: &ContactCard) -> Result<Answer, SdkError> {
        let node = self.connector.connect_directory(address).await?;
        let mut directory = DirectoryClient::new(node);
        let (account_id, identity_doc) =
            resolve_claimed_account(&mut directory, *card.account_bytes()).await?;
        let device_list = directory
            .fetch_device_list(*account_id.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self.profile))?;
        Ok(Answer {
            account_id,
            identity_doc,
            device_list,
        })
    }
}
