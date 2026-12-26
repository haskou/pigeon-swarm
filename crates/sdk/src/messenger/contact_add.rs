// SPDX-License-Identifier: AGPL-3.0-only
//! Adding a contact from its card (ADR 0025 section 10, "Verification"; ADR 0021 section 2.5;
//! flow F09).
//!
//! The card is a claim: its account id is never trusted because the card states it. The add asks
//! every intro node of the card that answers for the `IdentityDoc` and `DeviceList` of the claimed
//! account. Per node the two keys of the `IdentityDoc` must name that account
//! (`resolve_claimed_account`, before any signature, spec section 3.13.7); a wrong document or
//! silence is one refused answer. All answers go to the contact rules together
//! (`Profile::add_contact_from_card_answers`, ADR 0011 section 2.6, point 6.1), which store the
//! contact and what the answers taught of it. Then one transaction makes it an accepted
//! correspondent, only when the fold reported no refusal and its identity is not marked changed:
//! an account marked changed that was never accepted is refused
//! ([`SdkError::ChangedIdentityNotAccepted`]), before any node is asked when the mark is stored
//! already. The safety number comes from the verified keys, never from the card. The transaction
//! of the acceptance keeps the addresses of the nodes that served the records that the contact
//! holds after the add (ADR 0021 section 2.16.1, item 4), so the contact is still reached after a
//! restart; an add from an entry removes them.
//!
//! A contact is also added from an entry a username lookup found ([`Messenger::add_contact_from_entry`]): the
//! entry names an account and no node, so the one node of the directory role of the caller is
//! asked, and the same answer path and the same checks decide: the entry is a claim, as a card is.
//! The name of the entry is kept with the contact as a label (`StoredContact::username`): the
//! contact is the account the answers prove, never the name.
//!
//! A new contact is unverified; a held one keeps its trust state, which only verify and reconfirm
//! change ([`AddedContact::trust`]). No log line or error carries a card byte, address or account
//! id. Further reasoning: ADR 0021 section 2.15.

use pigeon_crypto::{account::AccountId, handle::name::HandleName};

use super::{Messenger, send::resolve_claimed_account};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    contact_card::{CardNodes, ContactCard},
    directory::OwnAccount,
    error::SdkError,
    identifiers::{NetworkId, SafetyNumber},
    mailbox_vault::MailboxVault as _,
    messaging_target::KeptNodesChange,
    node_roles::NodeRoles,
    own_recheck::side_by_side,
    port::{DirectoryConnector, NodeConnector},
    profile::{ContactTrust, username::AccountHandle},
};

#[cfg(test)]
mod tests;

/// A contact that was added from a card or from an entry of a username lookup. A new contact is stored unverified: the
/// user compares the [`safety number`](Self::safety_number) with the other party
/// out of band, and verifying it is the verify command of flow F09. A contact
/// the profile already held keeps its [`trust`](Self::trust) state.
#[derive(Debug, Clone)]
pub struct AddedContact {
    account_id: AccountId,
    safety_number: SafetyNumber,
    trust: ContactTrust,
    kept_nodes: KeptNodesChange,
    request_texts_deleted: usize,
}

impl AddedContact {
    /// The account of the contact, proven by its served `IdentityDoc`.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.account_id)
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

    /// What the add did to the nodes kept with the contact: what a caller shows, so a second card
    /// of a contact never replaces its nodes unseen and an add by username never deletes them
    /// unseen.
    #[must_use]
    pub const fn kept_nodes(&self) -> KeptNodesChange {
        self.kept_nodes
    }

    /// How many texts of the message request of this account the add deleted
    /// ([`SendReport::request_texts_deleted`](crate::messenger::SendReport::request_texts_deleted)).
    /// The other texts of the request are in the chat history.
    #[must_use]
    pub const fn request_texts_deleted(&self) -> usize {
        self.request_texts_deleted
    }
}

/// What one node of a card, or the directory node of an entry, served for the claimed account.
struct Answer {
    /// The address the node was asked at.
    address: String,
    account_id: AccountId,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Adds the account `card` names as a contact, asked in `network` and in no other one (see
    /// the module documentation):
    /// the contact is stored **unverified** (a held one keeps its trust state),
    /// becomes an accepted correspondent, and the returned
    /// [`AddedContact`] carries the safety number to compare out of band and the
    /// trust state. Adding a contact the profile already holds
    /// (a stranger whose first message stored it) keeps its records and its
    /// post-quantum pin, and adding the same account again changes no record of it. The nodes of
    /// the card that served the records the contact holds after the add are kept with it in place of
    /// the ones kept before ([`AddedContact::kept_nodes`]); a refused add leaves those.
    /// Nothing is sent to any node but the two directory fetches of each card
    /// node.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::Transport`] when no intro node of the card answers;
    /// [`SdkError::PeerRecord`] and [`SdkError::PeerEquivocation`] when the served
    /// records do not verify, belong to another account or are older than the
    /// held ones. Such an add accepts nobody and gives no number, but the contact can stay stored
    /// with what was learned: a refused record can still teach a held contact, and of a card with
    /// several nodes one answer can make a new contact that another answer then refuses;
    /// [`SdkError::ChangedIdentityNotAccepted`] for an account whose identity is marked changed
    /// and that is no accepted correspondent yet, also when another handle stored the mark while
    /// the nodes were asked: the contact and its mark stay, and nothing else is stored. The
    /// comparison of the number is the way on, and
    /// [`Handle::held_account_of_claim`](crate::Handle::held_account_of_claim) gives the account
    /// it is made for, from the bytes of the card;
    /// [`SdkError::OwnListAsContactList`] for a card of this account;
    /// [`SdkError::HistoryWrite`] when the chat history has no room for the texts of the message
    /// request of the account (no node is asked, and the request is as it was);
    /// [`SdkError::Store`] when the profile cannot write, which accepts nobody, or when the trust
    /// record of the contact cannot be read; [`SdkError::Crypto`] when the number cannot be
    /// derived. The number and the trust state are read after the account was accepted, so either
    /// of those two can leave it an accepted correspondent.
    pub async fn add_contact(
        &self,
        network: &NetworkId,
        card: &ContactCard,
    ) -> Result<AddedContact, SdkError> {
        let addresses: Vec<&str> = card.node_addresses().collect();
        self.add_claimed(network, card.account_bytes(), &addresses, None)
            .await
    }

    /// Adds the account `entry` names in `network` as a contact, as [`add_contact`](Self::add_contact) adds
    /// the account of a card: an entry of a username lookup is a claim too, so the `IdentityDoc`
    /// of the account is fetched at the directory node of `roles` (class N, ADR 0021 section
    /// 2.13) and its two keys must hash to the account of the entry before anything else of it is
    /// used. Same results and same refusals, which can leave a contact stored and not accepted in
    /// the same cases.
    ///
    /// # Errors
    /// The errors of [`add_contact`](Self::add_contact), [`SdkError::ChangedIdentityNotAccepted`]
    /// with its way on included; a document whose keys do not name the
    /// account of the entry is [`SdkError::PeerRecord`] with `WrongAccount`.
    pub async fn add_contact_from_entry(
        &self,
        network: &NetworkId,
        entry: &AccountHandle,
        roles: &NodeRoles,
    ) -> Result<AddedContact, SdkError> {
        self.add_claimed(
            network,
            &entry.account_id,
            &[roles.named()],
            Some(&entry.name),
        )
        .await
    }

    /// The add of the account `claimed`, asked of the nodes at `addresses` in card order: the one
    /// path of a card and of an entry. `username` is the name of the entry, kept with the contact
    /// as a label; a card has none.
    async fn add_claimed(
        &self,
        network: &NetworkId,
        claimed: &[u8; 32],
        addresses: &[&str],
        username: Option<&HandleName>,
    ) -> Result<AddedContact, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        self.profile.refuse_stored_change(claimed)?;
        self.profile.check_history_room(claimed, None)?;
        let nodes = CardNodes::of(addresses)?;
        let (account_id, answers) = self
            .answers_of_intro_nodes(network, claimed, &nodes)
            .await?;
        let served: Vec<(&[u8], &[u8])> = answers
            .iter()
            .map(|answer| {
                (
                    answer.identity_doc.as_slice(),
                    answer.device_list.as_slice(),
                )
            })
            .collect();
        let (accepted, kept_nodes) = if let Some(username) = username {
            let (accepted, removed) =
                self.profile
                    .add_contact_from_entry_answers(&account_id, &served, username)?;
            let kept_nodes = if removed {
                KeptNodesChange::Removed
            } else {
                KeptNodesChange::None
            };
            (accepted, kept_nodes)
        } else {
            let answered: Vec<String> = answers
                .iter()
                .map(|answer| answer.address.clone())
                .collect();
            let (accepted, written) =
                self.profile
                    .add_contact_from_card_answers(&account_id, &served, &answered)?;
            (accepted, written.into())
        };
        let contact = accepted.contact;
        // A call of the safety number of this crate (the other is the verify of
        // `Profile::verify_contact`): after the commit, from the stored (verified)
        // keys of the contact and the own keys of the seed.
        let own_keys = self.account.account().keys()?;
        let safety_number = SafetyNumber::between(own_keys, contact.identity_doc_crypto().keys())?;
        let trust = self.profile.contact_trust_crypto(&account_id)?;
        Ok(AddedContact {
            account_id,
            safety_number,
            trust,
            kept_nodes,
            request_texts_deleted: accepted.ended_request.unwrap_or_default(),
        })
    }

    /// The answers of the intro nodes of `nodes` that answered, in card order,
    /// with the account they prove (the claim `claimed` of a card or of an entry: every
    /// answer hashed to it). At least one answer.
    ///
    /// All the nodes are asked at the same time and each request runs to its end, whatever
    /// another node answered. Asked one after another, two nodes of the author of the card would
    /// show, by the time between their requests, whether a third one of the card is the node of the
    /// person (threat model section 2.1). A card names at most `MAX_CARD_NODES` nodes and the first
    /// one is no intro node, so an add opens at most three connections at once.
    ///
    /// # Errors
    /// Decided when every node has been asked: [`SdkError::OwnListAsContactList`] when one was
    /// asked for the own list (every node would be); otherwise, when no node gave an answer, the
    /// first refusal of a served record in card order, or else the first transport error.
    async fn answers_of_intro_nodes(
        &self,
        network: &NetworkId,
        claimed: &[u8; 32],
        nodes: &CardNodes<'_>,
    ) -> Result<(AccountId, Vec<Answer>), SdkError> {
        let asked = nodes
            .intro
            .iter()
            .map(|address| self.answer_of(network, address, claimed))
            .collect();
        let mut answers = Vec::with_capacity(nodes.intro.len());
        let mut first_refusal: Option<SdkError> = None;
        let mut first_transport: Option<SdkError> = None;
        for outcome in side_by_side(asked).await {
            match outcome {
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
    async fn answer_of(
        &self,
        network: &NetworkId,
        address: &str,
        claimed: &[u8; 32],
    ) -> Result<Answer, SdkError> {
        let mut directory = self.directory_in(network.as_proto(), address).await?;
        let (account_id, identity_doc) = resolve_claimed_account(&mut directory, *claimed).await?;
        let device_list = directory
            .fetch_device_list(*account_id.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self.profile))?;
        Ok(Answer {
            address: address.to_owned(),
            account_id,
            identity_doc,
            device_list,
        })
    }
}
