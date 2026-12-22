// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of a contact: one test per fault row, and the memory the
//! runtime lets go of. A store failure cannot be built outside the library, so
//! its row is proven by the arm that names it and the generic row beside it.

use std::time::Duration;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    ContactCard, HandleError, InboxOutcome, NetworkId, NetworkNodes, NodeRoles, RecheckSettings,
};

use super::{delete_fault, forget};
use crate::backend::chat::account::Account;
use crate::backend::chat::adding::card_of_text;
use crate::backend::chat::adding::tests::CARD_TEXT;
use crate::backend::chat::session::{ChatSession, SendTrack};
use crate::port::chat::{AccountKey, ContactName, DeleteFault, Delivery, SendRef};

#[test]
fn a_closed_account_is_closed() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(delete_fault(&error), DeleteFault::Closed);
    }
}

#[test]
fn a_contact_the_library_does_not_hold_is_not_a_contact() {
    assert_eq!(
        delete_fault(&HandleError::Sdk(SdkError::UnknownContact)),
        DeleteFault::NotAContact
    );
}

#[test]
fn any_other_error_is_unclassified() {
    assert_eq!(
        delete_fault(&HandleError::Sdk(SdkError::NothingReceived)),
        DeleteFault::Unclassified
    );
    assert_eq!(
        delete_fault(&HandleError::HistoryDamaged),
        DeleteFault::Unclassified
    );
}

/// An account that answers every call with nothing: `forget` makes none.
#[derive(Clone)]
struct Idle;

#[expect(
    clippy::unused_async_trait_impl,
    reason = "a double: every call of the trait answers at once"
)]
impl Account for Idle {
    type Inbox = u8;

    async fn start_own_list_recheck(
        &self,
        _networks: Vec<NetworkNodes>,
        _settings: RecheckSettings,
    ) -> Result<(), HandleError> {
        Ok(())
    }

    async fn stop_own_list_recheck(&self) -> Result<(), HandleError> {
        Ok(())
    }

    async fn run_due_rotations(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> Result<(), HandleError> {
        Ok(())
    }

    async fn publish_inbox(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> Result<u8, HandleError> {
        Ok(0)
    }

    async fn receive(
        &self,
        _inbox: u8,
        _window: Duration,
        _interval: Duration,
    ) -> Result<InboxOutcome, HandleError> {
        Err(HandleError::Closed)
    }

    async fn confirm_delivered(&self, _inbox: u8) -> Result<(), HandleError> {
        Ok(())
    }

    async fn close(&self) -> Result<(), HandleError> {
        Ok(())
    }
}

/// The key of the contact `byte`.
fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
}

/// The text form of a card of account `[2; 32]` naming one node.
const CARD_TEXT_2: &str = "PIGEON://CARD/081040G2081040G2081040G2081040G2081040G2081040G2081040806420M0000430Z8D50CK00908049200G2081040G2081040G2081040G2081040G2081040G2081040G2";

/// A card of the account 1 or 2, read the way a pasted card is read.
fn card_of(byte: u8) -> ContactCard {
    let text = match byte {
        1 => CARD_TEXT,
        2 => CARD_TEXT_2,
        other => panic!("no card text for the account {other}"),
    };
    card_of_text(text).expect("a card of one node")
}

/// A session that holds `contact` in every map a deletion lets go of.
fn hold(session: &mut ChatSession<Idle>, contact: u8) {
    let key = key(contact);
    session
        .usernames
        .insert(key, ContactName::chosen(format!("contact-{contact}")));
    session.cards.insert(key, card_of(contact));
    session.ends.insert(key, 5);
    session.resend_due.insert(key);
    session.sends.insert(
        SendRef::new(u64::from(contact)),
        SendTrack {
            account: key,
            copies: Vec::new(),
            folded: Delivery::Waiting,
            settled: false,
        },
    );
}

#[test]
fn a_deleted_contact_leaves_no_trace_in_memory_and_the_others_stay() {
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), key(9));
    hold(&mut session, 1);
    hold(&mut session, 2);
    session.last_card = Some(card_of(1));
    forget(&mut session, key(1));
    assert_eq!(session.usernames.keys().collect::<Vec<_>>(), [&key(2)]);
    assert_eq!(session.cards.keys().collect::<Vec<_>>(), [&key(2)]);
    assert_eq!(session.ends.keys().collect::<Vec<_>>(), [&key(2)]);
    assert_eq!(session.resend_due.iter().collect::<Vec<_>>(), [&key(2)]);
    assert_eq!(
        session
            .sends
            .values()
            .map(|track| track.account)
            .collect::<Vec<_>>(),
        [key(2)]
    );
    assert!(session.last_card.is_none());
}

#[test]
fn the_card_read_last_of_another_contact_stays() {
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), key(9));
    hold(&mut session, 1);
    session.last_card = Some(card_of(2));
    forget(&mut session, key(1));
    let kept = session.last_card.as_ref().map(|card| *card.account_bytes());
    assert_eq!(kept, Some([2; 32]));
}
