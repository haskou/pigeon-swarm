// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of a contact: one test per fault row, and the memory the
//! runtime lets go of. A store failure cannot be built outside the library, so
//! its row is proven by the arm that names it and the generic row beside it.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::error::SdkError;
use pigeon_sdk::{
    AccountId, ContactCard, HandleError, HistoryRowId, InboxOutcome, NetworkId, NetworkNodes,
    NodeRoles, OutgoingText, RecheckSettings,
};

use super::{delete_fault, forget};
use crate::backend::account_at::NodeSays;
use crate::backend::chat::account::Account;
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::adding::card_of_text;
use crate::backend::chat::adding::tests::CARD_TEXT;
use crate::backend::chat::calls::{Confirm, confirm_in_turn};
use crate::backend::chat::delivery::Seen;
use crate::backend::chat::own_node::NotItself;
use crate::backend::chat::session::{ChatSession, LastRenewal, Shared, key_of};
use crate::backend::chat::username::Renewal;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{AccountKey, DeleteFault, Delivery};
use crate::port::devices::RemovalWait;
use crate::port::doubles::chat::row;
use crate::port::first_run::{NodeRefusal, SavedNode};
use crate::port::username::{OwnName, UsernameWrite};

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
pub(in crate::backend::chat) struct Idle;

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

    async fn run_due_rotations(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
    ) -> Result<(), HandleError> {
        Ok(())
    }

    async fn removal_waits(&self) -> Result<Vec<RemovalWait>, HandleError> {
        Ok(Vec::new())
    }

    async fn renew_username(&self, _network: &NetworkId, _roles: &NodeRoles) -> Renewal {
        Renewal::NotDue
    }

    async fn change_username(
        &self,
        _network: &NetworkId,
        _roles: &NodeRoles,
        _write: &UsernameWrite,
    ) -> Result<(), HandleError> {
        Ok(())
    }

    async fn own_username(
        &self,
        _network: &NetworkId,
        _last: LastRenewal,
    ) -> Result<Option<OwnName>, HandleError> {
        Ok(None)
    }

    async fn node_answers(&self, _node: &str) -> Result<(), NotItself> {
        Ok(())
    }

    async fn kept_node(&self) -> Result<Option<SavedNode>, NodeRefusal> {
        Ok(None)
    }

    async fn says_of_account(&self, _node: &str, _own: AccountKey) -> NodeSays {
        NodeSays::NoAnswer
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

    fn store_unsent(
        &self,
        _account: &AccountId,
        _network: &NetworkId,
        _text: OutgoingText,
        _replaces: Option<HistoryRowId>,
    ) -> impl Future<Output = Result<HistoryRowId, HandleError>> + 'static + use<> {
        std::future::ready(Err(HandleError::Closed))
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

/// Makes `session` hold `contact` in every map a deletion lets go of.
pub(in crate::backend::chat) fn hold(session: &mut ChatSession<Idle>, contact: u8) {
    let key = key(contact);
    session.accounts.hold(key, account(contact));
    session.fetched.insert(key);
    session.due.mark(account(contact));
    let waits = Seen::State {
        state: Delivery::Waiting,
        open: true,
    };
    let row = row(u64::from(contact));
    session.follow.take(&mut 0, key, row, waits);
}

#[test]
fn a_deleted_contact_leaves_no_trace_in_memory_and_the_others_stay() {
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
    hold(&mut session, 1);
    hold(&mut session, 2);
    session.last_card = Some(card_of(1));
    forget(&mut session, key(1));
    assert_eq!(session.accounts.listed(), [(key(2), account(2))]);
    assert_eq!(session.fetched.iter().collect::<Vec<_>>(), [&key(2)]);
    assert_eq!(session.follow.all(), [(key(2), row(2))]);
    assert!(session.last_card.is_none());
    // The library makes its account ids, so these are other keys.
    let [first, second] = [1, 2].map(|contact| key_of(&account(contact)));
    forget(&mut session, first);
    assert_eq!(session.due.keys(), [second]);
}

#[test]
fn a_confirm_that_waited_behind_a_deletion_asks_nothing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime for the test");
    for (deleted, came_to) in [
        (key(1), Confirm::NoTarget),
        // The control: the deletion of another contact stops nothing.
        (key(2), Confirm::Done),
    ] {
        let library = LibrarySettings::defaults().expect("the defaults are taken");
        let (events, _read) = tokio::sync::mpsc::unbounded_channel();
        let shared = Shared::<Idle>::new(events, library);
        let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
        hold(&mut session, 1);
        hold(&mut session, 2);
        let gate = Rc::clone(&session.loop_gate);
        shared.borrow_mut().session = Some(session);
        let asked = Cell::new(false);
        let outcome = runtime.block_on(async {
            // The deletion has its turn, and the confirm waits behind it.
            let held = gate.lock().await;
            let confirm = confirm_in_turn(&shared, key(1), async |contact| {
                assert_eq!(contact.account, account(1));
                asked.set(true);
                Confirm::Done
            });
            let deletion = async {
                tokio::task::yield_now().await;
                if let Some(session) = shared.borrow_mut().session.as_mut() {
                    forget(session, deleted);
                }
                drop(held);
            };
            let (outcome, ()) = tokio::join!(confirm, deletion);
            outcome
        });
        assert_eq!(outcome, came_to);
        assert_eq!(asked.get(), came_to == Confirm::Done);
    }
}

#[test]
fn the_card_read_last_of_another_contact_stays() {
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
    hold(&mut session, 1);
    session.last_card = Some(card_of(2));
    forget(&mut session, key(1));
    let kept = session.last_card.as_ref().map(|card| *card.account_bytes());
    assert_eq!(kept, Some([2; 32]));
}
