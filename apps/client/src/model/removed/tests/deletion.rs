// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the account data: which press asks, which answer keeps the
//! account, and that nothing of it is held once it is closed.

use std::sync::Arc;

use super::{moved, reading, refused, two};
use crate::model::first_run::strings::{Notice, unlock};
use crate::model::removed::strings::{Said, end, is_a_fault_of_the_field, refused as words};
use crate::model::removed::{
    Deletion, DeletionEvent, Question, Removed, RemovedEffect, RemovedEvent,
};
use crate::model::shell::{MessageKey, Refusal};
use crate::port::chat::{ChatPage, StoredRequests};
use crate::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal, LeftBehind};
use crate::port::doubles::chat::{key, row};
use crate::port::first_run::{MemorySize, OpenStop, UnlockFault};
use crate::text::removed::delete;

/// Every answer that leaves the account open.
const REFUSALS: [DeletionRefusal; 10] = [
    DeletionRefusal::Sending,
    DeletionRefusal::Password(UnlockFault::WrongPasswordOrFactor),
    DeletionRefusal::Password(SHORT),
    DeletionRefusal::Password(UnlockFault::AllocFailed),
    DeletionRefusal::Password(UnlockFault::KeyStoreTemporary),
    DeletionRefusal::Password(UnlockFault::AnotherKeyStore),
    DeletionRefusal::Password(UnlockFault::KeyStoreAdapterFault),
    DeletionRefusal::Password(UnlockFault::KeyOfAnotherBuild),
    DeletionRefusal::Password(UnlockFault::Stopped(OpenStop::Files)),
    DeletionRefusal::Password(UnlockFault::Unclassified),
];

/// Two amounts of memory.
const SHORT: UnlockFault = UnlockFault::MemoryShort {
    needed: MemorySize::bytes(1_500_000_000),
    available: MemorySize::bytes(250_000_000),
};

/// The refusal after which no password can be checked.
const LOST: DeletionRefusal = DeletionRefusal::Password(UnlockFault::KeyLost);

/// Every answer that closed the account and did not delete all of it.
const ENDS: [DeletionEnd; 6] = [
    DeletionEnd::KeyStoreAway,
    DeletionEnd::NotStarted,
    DeletionEnd::NotFinished,
    DeletionEnd::Left(LeftBehind::KeyStoreEntry),
    DeletionEnd::Left(LeftBehind::KeyStoreNote),
    DeletionEnd::Left(LeftBehind::DamagedNote),
];

/// The event `event` of the deletion.
const fn on(event: DeletionEvent) -> RemovedEvent {
    RemovedEvent::Deletion(event)
}

/// The submit of the form with the password.
const TYPED: RemovedEvent = on(DeletionEvent::Confirmed { typed: true });

/// The answer `fault` of the deletion.
const fn answered(fault: DeletionFault) -> RemovedEvent {
    on(DeletionEvent::Answered(Err(fault)))
}

/// The notice, after the chats were read, with the question just opened.
fn asked() -> Removed {
    let mut app = reading(Ok(two(None)));
    moved(&mut app, RemovedEvent::BackPressed);
    assert_eq!(
        moved(&mut app, on(DeletionEvent::OfferPressed)),
        RemovedEffect::None
    );
    app
}

/// The same once the question takes a password.
fn ready() -> Removed {
    let mut app = asked();
    moved(&mut app, on(DeletionEvent::WaitOver));
    app
}

/// The same while the deletion runs.
fn running() -> Removed {
    let mut app = ready();
    assert_eq!(moved(&mut app, TYPED), RemovedEffect::DeleteProfile);
    app
}

/// The presses of the pages that lie under the question.
fn presses() -> [RemovedEvent; 7] {
    [
        RemovedEvent::ReadPressed,
        RemovedEvent::BackPressed,
        RemovedEvent::LockPressed,
        RemovedEvent::ChatPressed(key(1)),
        RemovedEvent::OlderPressed,
        RemovedEvent::MorePressed,
        RemovedEvent::MoreTextPressed(MessageKey::Stored(row(0))),
    ]
}

#[test]
fn the_offer_opens_a_question_and_deletes_nothing() {
    let app = asked();
    let question = Question {
        waiting: true,
        revealed: false,
        refused: None,
        attempt: 0,
    };
    assert_eq!(app.deletion, Deletion::Asking(question));
    // Only the notice has the offer.
    let mut reading = reading(Ok(two(None)));
    assert_eq!(
        refused(&mut reading, on(DeletionEvent::OfferPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_second_press_on_the_offer_and_an_early_answer_delete_nothing() {
    let mut app = asked();
    assert_eq!(
        refused(&mut app, on(DeletionEvent::OfferPressed)),
        Refusal::Unexpected
    );
    assert_eq!(refused(&mut app, TYPED), Refusal::Busy);
    // "Keep it" and Escape are heard in the wait too.
    assert_eq!(
        moved(&mut app, on(DeletionEvent::KeepPressed)),
        RemovedEffect::None
    );
    assert_eq!(app.deletion, Deletion::Idle);
    // The wait of a question that is gone ends nothing.
    assert_eq!(
        refused(&mut app, on(DeletionEvent::WaitOver)),
        Refusal::Unexpected
    );
}

#[test]
fn an_empty_password_starts_no_deletion() {
    let mut app = ready();
    let empty = on(DeletionEvent::Confirmed { typed: false });
    assert_eq!(refused(&mut app, empty), Refusal::Unexpected);
}

#[test]
fn a_press_elsewhere_is_not_taken_while_the_question_is_open_or_the_deletion_runs() {
    for mut app in [asked(), ready(), running()] {
        for press in presses() {
            assert_eq!(refused(&mut app, press), Refusal::Busy);
        }
    }
}

#[test]
fn a_deletion_that_runs_takes_no_second_submit_and_no_way_back() {
    let mut app = running();
    for event in [
        TYPED,
        on(DeletionEvent::KeepPressed),
        on(DeletionEvent::OfferPressed),
        on(DeletionEvent::AgainPressed),
        on(DeletionEvent::ClosePressed),
    ] {
        assert_eq!(refused(&mut app, event), Refusal::Busy);
    }
}

#[test]
fn a_refusal_keeps_the_question_and_what_was_read() {
    for refusal in REFUSALS {
        let before = running();
        let mut app = before.clone();
        assert_eq!(
            moved(&mut app, answered(DeletionFault::Refused(refusal))),
            RemovedEffect::None
        );
        let question = Question {
            waiting: false,
            revealed: false,
            refused: Some(refusal),
            // A new form: what was typed is gone.
            attempt: 1,
        };
        assert_eq!(
            app,
            Removed {
                deletion: Deletion::Asking(question),
                ..before
            }
        );
        // Another password is taken at once.
        assert_eq!(moved(&mut app, TYPED), RemovedEffect::DeleteProfile);
    }
}

#[test]
fn with_the_key_of_the_device_gone_no_password_is_taken_and_keep_is_the_way_on() {
    let mut app = running();
    moved(&mut app, answered(DeletionFault::Refused(LOST)));
    let question = app.deletion.question().expect("the question is open");
    assert!(!question.takes_a_password());
    assert_eq!(refused(&mut app, TYPED), Refusal::Unexpected);
    moved(&mut app, on(DeletionEvent::KeepPressed));
    assert_eq!(app.deletion, Deletion::Idle);
}

#[test]
fn a_finished_deletion_leads_to_the_start_and_leaves_nothing_of_the_account_in_memory() {
    let mut app = running();
    assert!(app.me.is_some() && !app.contacts.rows.is_empty());
    assert_eq!(
        moved(&mut app, on(DeletionEvent::Answered(Ok(())))),
        RemovedEffect::ReturnToStart
    );
    assert_eq!(app, Removed::new());
}

#[test]
fn an_end_that_closed_the_account_holds_only_the_end_and_no_late_read_brings_it_back() {
    for end in ENDS {
        let mut app = running();
        assert_eq!(
            moved(&mut app, answered(DeletionFault::Ended(end))),
            RemovedEffect::AccountClosed
        );
        let closed = Removed {
            deletion: Deletion::Ended(end),
            ..Removed::new()
        };
        assert_eq!(app, closed);
        let late = [
            RemovedEvent::Opened {
                me: None,
                names: Arc::default(),
                requests: StoredRequests::Perhaps,
                chats: Ok(ChatPage::default()),
                contacts: Ok(two(None)),
            },
            RemovedEvent::ContactsLoaded(Ok(two(None))),
        ];
        for event in late.into_iter().chain(presses()) {
            assert_eq!(refused(&mut app, event), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_read_that_ends_under_the_question_is_taken() {
    let mut app = Removed::new();
    moved(&mut app, RemovedEvent::ReadPressed);
    moved(&mut app, RemovedEvent::BackPressed);
    moved(&mut app, on(DeletionEvent::OfferPressed));
    let opened = RemovedEvent::Opened {
        me: None,
        names: Arc::default(),
        requests: StoredRequests::None,
        chats: Ok(ChatPage::default()),
        contacts: Ok(two(None)),
    };
    moved(&mut app, opened);
    assert!(app.listed && app.deletion.question().is_some());
}

#[test]
fn each_end_has_its_own_ways_on() {
    for end in ENDS {
        let app = Removed {
            deletion: Deletion::Ended(end),
            ..Removed::new()
        };
        // Only a deletion that did not finish can be tried again. What another
        // one left is named, and no try of the app removes it.
        let goes_on = match end {
            DeletionEnd::NotFinished => false,
            DeletionEnd::Left(_) | DeletionEnd::KeyStoreAway | DeletionEnd::NotStarted => true,
        };
        for (event, offered, effect) in [
            (
                DeletionEvent::ContinuePressed,
                goes_on,
                RemovedEffect::ReadFolderAgain,
            ),
            (
                DeletionEvent::AgainPressed,
                !goes_on,
                RemovedEffect::ReadFolderAgain,
            ),
            (
                DeletionEvent::ClosePressed,
                !goes_on,
                RemovedEffect::CloseApp,
            ),
        ] {
            let mut app = app.clone();
            if offered {
                assert_eq!(moved(&mut app, on(event)), effect, "{end:?}");
            } else {
                assert_eq!(refused(&mut app, on(event)), Refusal::Unexpected);
            }
        }
    }
}

#[test]
fn only_the_ends_that_changed_nothing_say_that_nothing_was_deleted() {
    for case in ENDS {
        let nothing = matches!(case, DeletionEnd::KeyStoreAway | DeletionEnd::NotStarted);
        assert_eq!(
            end(case).title == delete::REFUSED_TITLE,
            nothing,
            "{case:?}"
        );
    }
    assert_eq!(end(DeletionEnd::NotFinished).title, delete::PARTIAL_TITLE);
}

#[test]
fn each_refusal_says_its_own_cause() {
    let cause = |notice: Notice| Said::Cause(Notice::warn(notice.title, notice.text));
    let unconfirmed = Said::Whole(Notice::danger(
        delete::REFUSED_TITLE,
        delete::WRONG_PASSWORD,
    ));
    for (fault, said) in [
        (UnlockFault::WrongPasswordOrFactor, unconfirmed),
        (UnlockFault::Stopped(OpenStop::Files), unconfirmed),
        (UnlockFault::Unclassified, unconfirmed),
        (UnlockFault::AllocFailed, cause(unlock::ALLOC_FAILED)),
        (UnlockFault::KeyStoreTemporary, cause(unlock::TEMPORARY)),
        (UnlockFault::AnotherKeyStore, cause(unlock::ANOTHER_STORE)),
        (
            UnlockFault::KeyStoreAdapterFault,
            cause(unlock::ADAPTER_FAULT),
        ),
        (UnlockFault::KeyOfAnotherBuild, cause(unlock::ANOTHER_BUILD)),
    ] {
        assert_eq!(words(DeletionRefusal::Password(fault)), said, "{fault:?}");
    }
    assert!(matches!(
        words(DeletionRefusal::Password(SHORT)),
        Said::Memory(_)
    ));
    assert!(matches!(words(LOST), Said::ByHand(_)));
    assert_eq!(
        words(DeletionRefusal::Sending),
        Said::Whole(Notice::warn(delete::REFUSED_TITLE, delete::LINKING_TEXT))
    );
    // Only a password that was not confirmed is a fault of the field.
    for refusal in REFUSALS {
        let of_the_field = matches!(
            refusal,
            DeletionRefusal::Password(
                UnlockFault::WrongPasswordOrFactor
                    | UnlockFault::Stopped(_)
                    | UnlockFault::Unclassified
            )
        );
        assert_eq!(
            is_a_fault_of_the_field(refusal),
            of_the_field,
            "{refusal:?}"
        );
    }
}
