// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the message requests: the order of an accept, what the port
//! says with no account open, and one test per row of the mappings. A store
//! failure and the id of an account cannot be built outside the library: the
//! first is proven by the generic row beside it, and the calls on a real
//! request are in `tests/chat_backend.rs`.

use std::cell::RefCell;

use pigeon_sdk::error::{DeleteRequestError, SdkError, TransportError, TrustError};
use pigeon_sdk::profile::HistoryWriteError;
use pigeon_sdk::{ContactTrustState, HandleError};
use tokio::sync::{mpsc, oneshot};
use tokio::task::LocalSet;

use super::{
    accept_checked, accept_fault, accept_one, accept_roles, came_to, delete, delete_checked,
    delete_fault, delete_many, is_replaced, listed_trust, milliseconds, name_of, refuses_strangers,
    requests, set_refuse_strangers, strangers_fault, texts, texts_fault,
};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::session::{Shared, SharedState};
use crate::backend::chat::thread::{RequestsCommand, serve_requests};
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, ContactName, ListFault, RequestDeleteFault, RequestKey,
    RequestSet, RequestTrust, RequestsDeleted, StrangersFault, TextsFault,
};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::request;

/// What the accept of these tests comes to: told as it is.
const DONE: Accepted = Accepted {
    no_reply: true,
    removed: 2,
    texts: 3,
    not_kept: false,
};

/// Runs an accept whose target is `target`, whose request was replaced as
/// `replaced` says and whose sender reads back as `trust`; gives its answer and
/// the steps it took.
fn accepted_after(
    target: Result<u8, AcceptFault>,
    replaced: Result<bool, AcceptFault>,
    trust: Result<RequestTrust, AcceptFault>,
) -> (Result<Accepted, AcceptFault>, Vec<&'static str>) {
    let steps = RefCell::new(Vec::new());
    let answer = block_on(accept_checked(
        async || {
            steps.borrow_mut().push("target");
            target
        },
        async || {
            steps.borrow_mut().push("replaced");
            replaced
        },
        async || {
            steps.borrow_mut().push("trust");
            trust
        },
        async |made| {
            assert_eq!(made, 7);
            steps.borrow_mut().push("accept");
            Ok(DONE)
        },
    ));
    (answer, steps.into_inner())
}

/// [`accepted_after`] for a request that is still the one of the list.
fn accepted(
    target: Result<u8, AcceptFault>,
    trust: Result<RequestTrust, AcceptFault>,
) -> (Result<Accepted, AcceptFault>, Vec<&'static str>) {
    accepted_after(target, Ok(false), trust)
}

#[test]
fn a_request_marked_changed_after_the_list_was_read_is_not_accepted() {
    // The list showed a sender with no mark; the library marks the keys before the accept.
    let (answer, steps) = accepted(Ok(7), Ok(RequestTrust::KeysChanged));
    assert_eq!(answer, Err(AcceptFault::KeysChanged));
    assert_eq!(steps, ["target", "replaced", "trust"]);
    // The control: not marked, it is accepted, and the trust is read right before.
    for trust in [RequestTrust::NotCompared, RequestTrust::Compared] {
        let (answer, steps) = accepted(Ok(7), Ok(trust));
        assert_eq!(answer, Ok(DONE), "{trust:?}");
        assert_eq!(
            steps,
            ["target", "replaced", "trust", "accept"],
            "{trust:?}"
        );
    }
}

#[test]
fn a_trust_or_a_target_that_cannot_be_read_accepts_nothing() {
    let (answer, steps) = accepted(Ok(7), Err(AcceptFault::Gone));
    assert_eq!(answer, Err(AcceptFault::Gone));
    assert_eq!(steps, ["target", "replaced", "trust"]);
    let (answer, steps) = accepted(Err(AcceptFault::Unclassified), Ok(RequestTrust::Compared));
    assert_eq!(answer, Err(AcceptFault::Unclassified));
    assert_eq!(steps, ["target"]);
}

#[test]
fn a_request_whose_place_a_newer_one_took_is_not_accepted_and_not_deleted() {
    for (replaced, answer) in [
        (Ok(true), Err(AcceptFault::Gone)),
        (Err(AcceptFault::Closed), Err(AcceptFault::Closed)),
    ] {
        let (said, steps) = accepted_after(Ok(7), replaced, Ok(RequestTrust::NotCompared));
        assert_eq!(said, answer);
        assert_eq!(steps, ["target", "replaced"]);
    }
    let not_a_request = Err(RequestDeleteFault::NotARequest);
    let store = Err(RequestDeleteFault::Store);
    // The control is the last row: still the same request, it is deleted.
    for (replaced, answer, calls) in [
        (Ok(true), not_a_request, 0),
        (Err(RequestDeleteFault::Store), store, 0),
        (Ok(false), Ok(()), 1),
    ] {
        let deletions = RefCell::new(0);
        let said = block_on(delete_checked(
            async || replaced,
            async || {
                *deletions.borrow_mut() += 1;
                Ok(())
            },
        ));
        assert_eq!(said, answer);
        assert_eq!(deletions.into_inner(), calls);
    }
}

#[test]
fn only_another_request_of_the_same_account_takes_the_place_of_one() {
    let asked = request(1, None, 5000).key();
    let taken = |lines: &[_]| is_replaced(lines.iter(), asked);
    assert!(taken(&[request(2, None, 9000), request(1, None, 6000)]));
    assert!(!taken(&[request(2, None, 9000), request(1, None, 5000)]));
    // No request of the account is left: the library says why.
    assert!(!taken(&[request(2, None, 9000)]));
}

/// A request that no list holds.
const ASKED: RequestKey = RequestKey {
    account: AccountKey::new([1; 32]),
    first_seen_ms: 0,
};

#[test]
fn a_removed_device_has_no_node_and_accepts_nothing() {
    assert_eq!(accept_roles(None).err(), Some(AcceptFault::DeviceRemoved));
    // The control: with a node the accept goes on.
    assert!(accept_roles(Some("/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test")).is_ok());
}

/// Serves the command `make` builds, and checks that it counts as a command of
/// the person from the moment it is taken until its answer.
async fn counted<T>(make: impl FnOnce(oneshot::Sender<T>) -> RequestsCommand) {
    let (events, _kept) = mpsc::unbounded_channel();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let shared: SharedState = Shared::new(events, library);
    let commands = shared.borrow().commands.clone();
    let (reply, answer) = oneshot::channel();
    assert!(!commands.any_runs());
    serve_requests(&shared, make(reply));
    assert!(commands.any_runs());
    assert!(answer.await.is_ok(), "the command gave no answer");
    assert!(!commands.any_runs());
}

#[test]
fn every_call_on_the_requests_ends_a_quiet_read_of_the_inbox() {
    // The inbox loop ends its read while a command is counted (`commands`).
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        counted(RequestsCommand::List).await;
        counted(|reply| RequestsCommand::Accept(ASKED, reply)).await;
        counted(|reply| RequestsCommand::Delete(ASKED, reply)).await;
        let asked = RequestSet::Listed(vec![ASKED]);
        counted(|reply| RequestsCommand::DeleteMany(asked, reply)).await;
        counted(|reply| RequestsCommand::Texts(ASKED, reply)).await;
        counted(RequestsCommand::RefusesStrangers).await;
        counted(|reply| RequestsCommand::SetRefuseStrangers(true, reply)).await;
    });
}

#[test]
fn with_no_account_open_every_call_is_closed() {
    let (events, _kept) = mpsc::unbounded_channel();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let shared: SharedState = Shared::new(events, library);
    assert_eq!(block_on(requests(&shared)), Err(ListFault::Closed));
    assert_eq!(
        block_on(accept_one(&shared, ASKED)),
        Err(AcceptFault::Closed)
    );
    assert_eq!(
        block_on(delete(&shared, ASKED)),
        Err(RequestDeleteFault::Closed)
    );
    assert_eq!(
        block_on(delete_many(&shared, RequestSet::Listed(vec![ASKED]))),
        Err(RequestDeleteFault::Closed)
    );
    assert_eq!(block_on(texts(&shared, ASKED)), Err(TextsFault::Closed));
    // Closed is no value: nothing says that strangers are let in.
    assert_eq!(
        block_on(refuses_strangers(&shared)),
        Err(StrangersFault::Closed)
    );
    assert_eq!(
        block_on(set_refuse_strangers(&shared, true)),
        Err(StrangersFault::Closed)
    );
}

#[test]
fn every_failed_read_of_the_texts_and_of_the_setting_has_its_fault() {
    let store = || HandleError::Sdk(SdkError::NothingReceived);
    for (error, fault) in [
        (HandleError::Closed, TextsFault::Closed),
        (HandleError::ActorPanicked, TextsFault::Closed),
        (HandleError::NoMessageRequest, TextsFault::Gone),
        (HandleError::MessageRequestDamaged, TextsFault::Unreadable),
        (store(), TextsFault::Unclassified),
    ] {
        assert_eq!(texts_fault(&error), fault, "{error:?}");
    }
    for (error, fault) in [
        (HandleError::Closed, StrangersFault::Closed),
        (HandleError::ActorPanicked, StrangersFault::Closed),
        (HandleError::StrangerSettingDamaged, StrangersFault::Damaged),
        (store(), StrangersFault::Unclassified),
    ] {
        assert_eq!(strangers_fault(&error), fault, "{error:?}");
    }
}

#[test]
fn every_refusal_of_an_accept_has_its_fault() {
    let transport = |error| HandleError::Sdk(SdkError::Transport(error));
    for (error, fault) in [
        (
            HandleError::Trust(TrustError::NotAContact),
            AcceptFault::Gone,
        ),
        (HandleError::NoMessageRequest, AcceptFault::Gone),
        (HandleError::Closed, AcceptFault::Closed),
        (HandleError::ActorPanicked, AcceptFault::Closed),
        (HandleError::Busy, AcceptFault::Busy),
        (
            transport(TransportError::TimedOut),
            AcceptFault::Unreachable,
        ),
        (
            transport(TransportError::UnexpectedResponse),
            AcceptFault::Refused,
        ),
        (
            HandleError::Sdk(SdkError::OwnDeviceRemoved),
            AcceptFault::DeviceRemoved,
        ),
        (
            HandleError::Sdk(SdkError::VerifiedIdentityChanged),
            AcceptFault::KeysChanged,
        ),
        (
            HandleError::Sdk(SdkError::ChangedIdentityNotAccepted),
            AcceptFault::KeysChanged,
        ),
        (HandleError::MessageRequestDamaged, AcceptFault::Unreadable),
        (
            HandleError::Sdk(SdkError::IntroNodeLacksKeys),
            AcceptFault::RecordsDidNotCheck,
        ),
        (
            HandleError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ConversationFull)),
            AcceptFault::HistoryFull,
        ),
        // The control of the rows above: an error with no row of its own.
        (HandleError::ReceiverLimit, AcceptFault::Unclassified),
    ] {
        assert_eq!(accept_fault(&error), fault, "{error}");
    }
}

#[test]
fn every_refusal_of_a_deletion_has_its_fault() {
    for (error, fault) in [
        (HandleError::Closed, RequestDeleteFault::Closed),
        (HandleError::ActorPanicked, RequestDeleteFault::Closed),
        (
            HandleError::DeleteRequest(DeleteRequestError::NotARequest),
            RequestDeleteFault::NotARequest,
        ),
        (
            HandleError::DeleteRequest(DeleteRequestError::Accepted),
            RequestDeleteFault::Accepted,
        ),
        (
            HandleError::DeleteRequest(DeleteRequestError::Unreadable),
            RequestDeleteFault::Unreadable,
        ),
        (
            HandleError::DeleteRequest(DeleteRequestError::HistoryUnreadable),
            RequestDeleteFault::HistoryUnreadable,
        ),
        (
            HandleError::DeleteRequest(DeleteRequestError::Sdk(SdkError::NothingReceived)),
            RequestDeleteFault::Unclassified,
        ),
        (HandleError::Busy, RequestDeleteFault::Unclassified),
    ] {
        assert_eq!(delete_fault(&error), fault, "{error}");
    }
}

#[test]
fn what_was_neither_deleted_nor_left_of_the_requests_asked_for_is_gone() {
    for (deleted, unreadable, gone) in [(3, 0, 0), (1, 1, 1), (0, 0, 3), (0, 2, 1)] {
        let done = RequestsDeleted {
            deleted,
            unreadable,
            gone,
        };
        assert_eq!(came_to(3, deleted, unreadable), done);
    }
}

#[test]
fn a_row_shows_the_trust_the_library_lists() {
    for (state, trust) in [
        (ContactTrustState::Verified, RequestTrust::Compared),
        (ContactTrustState::NotVerified, RequestTrust::NotCompared),
        (ContactTrustState::KeysChanged, RequestTrust::KeysChanged),
    ] {
        assert_eq!(listed_trust(state), trust);
    }
}

/// The name of a request of the account 1 that gives `name`.
fn read_name(name: Option<&str>) -> Option<ContactName> {
    name_of(name, &account(1), &own(9).reserved)
}

#[test]
fn a_request_that_names_itself_like_the_app_is_marked_as_it_is_read() {
    let name = read_name(Some("Pige0n Swarm")).expect("a name");
    assert!(name.imitates());
    assert!(!read_name(Some("Marta")).expect("a name").imitates());
}

#[test]
fn a_name_that_draws_nothing_is_no_name() {
    for blank in [None, Some(""), Some(" \u{200b}"), Some("\u{202e}\u{2069}")] {
        assert_eq!(read_name(blank), None, "{blank:?}");
    }
    assert_eq!(
        read_name(Some("Marta")),
        Some(ContactName::chosen("Marta".to_owned()))
    );
}

#[test]
fn a_request_never_shows_a_signed_account_number_as_the_name() {
    // The second is drawn cut, as the number and an ellipsis.
    for name in ["JV6E HKKS AQK6 QR9H", "Account no: JV6E HKKS AQK6 QR9HZZ"] {
        assert_eq!(read_name(Some(name)), None, "{name}");
    }
}

#[test]
fn the_time_of_a_request_is_in_milliseconds_and_never_wraps() {
    assert_eq!(milliseconds(1_700_000_000), 1_700_000_000_000);
    assert_eq!(milliseconds(u64::MAX), u64::MAX);
}
