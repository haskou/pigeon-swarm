// SPDX-License-Identifier: AGPL-3.0-only
//! Locking the app: the press, the refusals while the account closes, and the
//! shell that is left when it is closed.

use std::sync::Arc;

use super::{moved, refused, report, user};
use crate::model::first_run::PasswordDoubt;
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Composer, ComposerPhase, Conversation, EndPlace, Excess, FieldWord,
    Full, Kept, Main, Op, OwnCard, Page, Pending, PortAnswer, Refusal, RequestAsk, SendTicket,
    Shell, ShellEffect, ShellEvent, TextOf, Unsaved, UserEvent, Way,
};
use crate::port::chat::{
    CardText, ChatEvent, ChatPage, ContactName, ContactPage, Findable, HistoryFault, LinkState,
    ListFault, Me, MessageText, NotSavedWhy, RowKey, SearchText, SendFault, StartFault, StoreFault,
};
use crate::port::doubles::chat::{account_number, at, contact, found, key, me, request, row};
use crate::port::username::TypedName;

/// A shell that holds what an unlocked account shows: the person, a contact,
/// the own card, a message nobody could name, one that found no room, and a
/// draft of a message.
fn unlocked() -> Shell {
    let mut shell = Shell::new();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Started(Ok(report()))),
    );
    moved(&mut shell, user(UserEvent::AddPressed));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned())))),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Unnamed {
            text: MessageText::new("a secret that was written".to_owned()),
        }),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::ChatFull,
            text: MessageText::new("a message with no room".to_owned()),
        }),
    );
    shell.composers.insert(
        contact(1, "Ada").account,
        crate::model::shell::Composer::default(),
    );
    shell
}

#[test]
fn the_press_asks_the_port_to_lock_and_marks_the_shell_as_locking() {
    let mut shell = unlocked();
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    assert!(shell.locking);
}

/// The own display name of [`unlocked`], as it is kept for the unlock screen.
fn sam() -> ContactName {
    ContactName::chosen("Sam Rivera".to_owned())
}

#[test]
fn a_press_keeps_the_own_display_name_and_nothing_else_of_the_account() {
    let mut shell = unlocked();
    assert_eq!(shell.own_name, None);
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(shell.own_name, Some(sam()));
    let kept = Shell {
        locking: true,
        own_name: Some(sam()),
        ..Shell::new()
    };
    assert_eq!(shell, kept);
    let told = moved(&mut shell, ShellEvent::Port(PortAnswer::Locked));
    let ShellEffect::ReturnToUnlock { own_name, .. } = told else {
        panic!("no way back in {told:?}");
    };
    assert_eq!(own_name, Some(sam()));
    assert_eq!(shell, Shell::new());
}

#[test]
fn a_long_name_or_one_with_direction_controls_is_kept_cut_and_plain() {
    for (name, kept) in [
        ("a".repeat(200), format!("{}…", "a".repeat(31))),
        (
            "Sam\u{202e} Ri\u{2069}vera".to_owned(),
            "Sam Rivera".to_owned(),
        ),
    ] {
        let mut shell = unlocked();
        shell.me = Some(me(&name, "sam"));
        moved(&mut shell, user(UserEvent::LockPressed));
        assert_eq!(shell.own_name, Some(ContactName::chosen(kept)));
    }
}

#[test]
fn an_account_without_a_display_name_keeps_none_and_its_username_does_not_take_the_place() {
    let named = |name: &str| Some(me(name, "sam"));
    let nameless = Me {
        name: None,
        ..me("", "sam")
    };
    assert!(nameless.username.is_some());
    for (case, person) in [
        ("not read", None),
        ("no name", Some(nameless)),
        ("a blank name", named(" \u{200b}\u{2060}")),
        ("the form of a number", named("3MY6 0AH1 K2P9 ZZ7Q")),
    ] {
        let mut shell = unlocked();
        shell.me = person;
        moved(&mut shell, user(UserEvent::LockPressed));
        assert_eq!(shell.own_name, None, "{case}");
    }
}

#[test]
fn a_removal_keeps_no_name() {
    // The removal that locks an open account.
    let mut starts = unlocked();
    let link = ShellEvent::Runtime(ChatEvent::Link(LinkState::DeviceRemoved));
    assert_eq!(moved(&mut starts, link), ShellEffect::Lock);
    let mut removed = vec![starts];
    // Each way a removal is told while the account closes.
    for removal in removals() {
        let mut during = unlocked();
        moved(&mut during, user(UserEvent::LockPressed));
        assert_eq!(during.own_name, Some(sam()));
        assert_eq!(moved(&mut during, removal), ShellEffect::None);
        removed.push(during);
    }
    for mut shell in removed {
        assert!(shell.removed);
        assert_eq!(shell.own_name, None);
        let told = moved(&mut shell, ShellEvent::Port(PortAnswer::Locked));
        assert!(
            matches!(told, ShellEffect::ReturnToUnlock { own_name: None, .. }),
            "{told:?}"
        );
    }
}

#[test]
fn a_kept_name_is_in_no_debug_output() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::LockPressed));
    let closing = format!("{shell:?}");
    let effect = moved(&mut shell, ShellEvent::Port(PortAnswer::Locked));
    for printed in [closing, format!("{effect:?}")] {
        assert!(printed.contains("own_name: Some("), "{printed}");
        for part in ["Sam", "Rivera"] {
            assert!(!printed.contains(part), "{printed}");
        }
    }
}

#[test]
fn the_press_leaves_nothing_of_the_account_in_the_shell() {
    let mut shell = unlocked().with_account_number(Some(account_number(1)));
    assert!(shell.me.is_some() && !shell.contacts.rows.is_empty());
    assert!(matches!(shell.card, OwnCard::Shown { .. }));
    assert!(!shell.unnamed.is_empty() && !shell.composers.is_empty());
    assert_ne!(shell.unsaved, Unsaved::none());
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(
        Shell {
            locking: false,
            // The one field that a lock keeps.
            own_name: None,
            ..shell
        },
        Shell::new()
    );
}

#[test]
fn a_late_answer_or_event_changes_nothing_while_the_account_closes() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::LockPressed));
    let locking = shell.clone();
    let text = || MessageText::new("a late message".to_owned());
    for event in [
        ShellEvent::Port(PortAnswer::StoredRead(Box::new(Kept {
            me: Some(report().me),
            names: Arc::default(),
            contacts: Ok(ContactPage::default()),
            chats: Ok(ChatPage::default()),
            requests: Err(ListFault::Closed),
        }))),
        ShellEvent::Port(PortAnswer::NodeIdCopied {
            op: Op::new(0),
            answer: Ok(()),
        }),
        ShellEvent::Runtime(ChatEvent::Opened(Ok(()))),
        ShellEvent::End {
            place: EndPlace {
                with: key(1),
                opening: 0,
                at: at(0),
                press: 0,
                release: 0,
            },
            in_view: true,
        },
        ShellEvent::Field {
            with: key(1),
            form: 0,
            empty: false,
        },
        ShellEvent::Port(PortAnswer::Started(Ok(report()))),
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            ..ContactPage::default()
        }))),
        ShellEvent::Port(PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned())))),
        ShellEvent::Port(PortAnswer::Sent {
            to: key(1),
            ticket: SendTicket::new(0),
            answer: Err(SendFault::Closed),
        }),
        ShellEvent::Runtime(ChatEvent::Unnamed { text: text() }),
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: text(),
        }),
        ShellEvent::Runtime(ChatEvent::RequestsChanged { from: None }),
        ShellEvent::Runtime(ChatEvent::ContactsChanged),
        ShellEvent::Runtime(ChatEvent::Link(LinkState::Connected)),
    ] {
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
        assert_eq!(shell, locking);
    }
}

#[test]
fn every_press_is_refused_while_the_account_closes() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::LockPressed));
    for event in [
        UserEvent::LockPressed,
        UserEvent::HomePressed,
        UserEvent::AddPressed,
        UserEvent::SettingsPressed,
        UserEvent::SearchSubmitted(SearchText::new("ana".to_owned())),
        UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("one more".to_owned()),
        },
    ] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Busy);
    }
}

#[test]
fn the_answer_of_the_lock_leaves_the_shell_of_a_first_draw_and_goes_back_to_unlock() {
    let mut shell = unlocked();
    assert!(shell.me.is_some() && !shell.contacts.rows.is_empty());
    assert!(matches!(shell.card, OwnCard::Shown { .. }));
    assert!(!shell.unnamed.is_empty() && !shell.composers.is_empty());
    assert_ne!(shell.unsaved, Unsaved::none());
    moved(&mut shell, user(UserEvent::LockPressed));
    assert_eq!(
        moved(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: false,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
    assert_eq!(shell, Shell::new());
}

/// What the unlock screen is told when `shell` is locked, after a late answer
/// that says that a send was refused.
fn told_after_a_lock(mut shell: Shell) -> ShellEffect {
    moved(&mut shell, user(UserEvent::LockPressed));
    let late = PortAnswer::Sent {
        to: key(1),
        ticket: SendTicket::new(1),
        answer: Err(SendFault::Closed),
    };
    refused(&mut shell, ShellEvent::Port(late));
    moved(&mut shell, ShellEvent::Port(PortAnswer::Locked))
}

/// An unlocked shell with one own message to Ada for each of `sends`: why it
/// was not sent, or `None` while its answer has not come.
fn with_sends(sends: &[Option<SendFault>]) -> Shell {
    let mut shell = unlocked();
    let pending = sends.iter().map(|&failed| pending(failed, None));
    shell.pending.insert(key(1), pending.collect());
    shell
}

/// An own message to Ada, or "Try again" of the stored message `source`: why it
/// was not sent, or `None` while its answer has not come.
fn pending(failed: Option<SendFault>, source: Option<RowKey>) -> Pending {
    let of = source.map_or(TextOf::Unsent(row(9)), TextOf::Message);
    Pending {
        ticket: SendTicket::new(1),
        of,
        text: MessageText::new("hello".to_owned()),
        after: None,
        known: false,
        failed,
        doubt: false,
    }
}

/// A shell with a text put back in the composer of Ada after a full history, whose
/// copy in the profile was deleted since.
fn with_a_refilled_composer() -> Shell {
    let mut shell = unlocked();
    shell.composers.insert(
        contact(1, "Ada").account,
        Composer {
            refill: Some(MessageText::new("not sent".to_owned())),
            ..Composer::default()
        },
    );
    shell
}

/// A shell with a text in the composer of Ada that could not be stored.
fn not_stored() -> Shell {
    let mut shell = with_a_refilled_composer();
    for composer in shell.composers.values_mut() {
        composer.phase = ComposerPhase::NotStored(StoreFault::Full);
    }
    shell
}

#[test]
fn of_a_chat_that_is_not_open_only_a_text_with_no_copy_in_the_profile_is_a_draft() {
    let mut stored = with_a_refilled_composer();
    for composer in stored.composers.values_mut() {
        composer.unsent = Some(row(3));
    }
    for (shell, draft_dropped) in [(not_stored(), true), (stored, false)] {
        assert_eq!(
            told_after_a_lock(shell),
            ShellEffect::ReturnToUnlock {
                draft_dropped,
                send_unanswered: false,
                removed: false,
                password: PasswordDoubt::Settled,
                own_name: Some(sam()),
            }
        );
    }
}

/// The chat with Ada, open with `composer`, whose page said of the form drawn
/// now that it is `filled`, or said nothing yet.
fn in_the_chat(composer: Composer, filled: Option<bool>) -> Shell {
    let mut shell = unlocked();
    shell.add = None;
    let form = composer.form;
    shell.main = Main::Conversation(Conversation::new(key(1)));
    shell.composers.insert(key(1), composer);
    if let Some(filled) = filled {
        let word = ShellEvent::Field {
            with: key(1),
            form,
            empty: !filled,
        };
        moved(&mut shell, word);
    }
    shell
}

/// Where a composer is, whether a text was put back into its box and whether
/// that text is in the profile; then whether a lock tells of a text that was not
/// kept after the page said "filled", "empty" and nothing; then whether it tells
/// of a send without an answer.
type BoxRow = (ComposerPhase, bool, bool, [bool; 3], bool);

/// Every phase of the box of the open chat.
fn boxes() -> Vec<BoxRow> {
    let long = MessageText::new("a".repeat(crate::port::chat::MAX_MESSAGE_BYTES + 1));
    let too_long = ComposerPhase::TooLong(Excess::of(&long).expect("a text that is too long"));
    let unknown = StoreFault::Refused(SendFault::Closed);
    vec![
        // Typed by hand, never sent.
        (
            ComposerPhase::Ready,
            false,
            false,
            [true, false, false],
            false,
        ),
        (too_long, false, false, [true, false, false], false),
        // Put back: the copy in the profile is still there, or gone.
        (
            ComposerPhase::Full(Full::Chat),
            true,
            true,
            [true, false, false],
            false,
        ),
        (
            ComposerPhase::Full(Full::Chat),
            true,
            false,
            [true, false, true],
            false,
        ),
        (
            ComposerPhase::Ready,
            true,
            true,
            [true, false, false],
            false,
        ),
        (
            ComposerPhase::Ready,
            true,
            false,
            [true, false, true],
            false,
        ),
        (too_long, true, true, [true, false, false], false),
        // Not stored, and not known whether it was.
        (
            ComposerPhase::NotStored(StoreFault::Full),
            true,
            false,
            [true, false, true],
            false,
        ),
        (
            ComposerPhase::NotStored(unknown),
            true,
            false,
            [true, false, false],
            true,
        ),
        // Being stored: a send without an answer, never a draft.
        (
            ComposerPhase::Storing(SendTicket::new(1)),
            true,
            false,
            [false; 3],
            true,
        ),
    ]
}

/// What the unlock screen is told after a lock that nothing else is said of.
fn told(draft_dropped: bool, send_unanswered: bool) -> ShellEffect {
    ShellEffect::ReturnToUnlock {
        draft_dropped,
        send_unanswered,
        removed: false,
        password: PasswordDoubt::Settled,
        own_name: Some(sam()),
    }
}

#[test]
fn a_lock_tells_of_the_text_in_the_box_of_the_open_chat_as_the_page_said() {
    for (phase, put_back, stored, drafts, unanswered) in boxes() {
        let composer = Composer {
            phase,
            form: 4,
            refill: put_back.then(|| MessageText::new("not sent".to_owned())),
            unsent: stored.then(|| row(3)),
        };
        for (filled, draft) in [Some(true), Some(false), None].into_iter().zip(drafts) {
            assert_eq!(
                told_after_a_lock(in_the_chat(composer.clone(), filled)),
                told(draft, unanswered),
                "{phase:?}, put back {put_back}, stored {stored}, filled {filled:?}"
            );
        }
    }
}

#[test]
fn the_word_about_a_form_that_is_gone_or_a_chat_that_was_left_tells_nothing() {
    // The text was sent: the page draws a new form, of which it said nothing.
    let mut sent = in_the_chat(Composer::new(), Some(true));
    let press = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("hola".to_owned()),
    };
    let ShellEffect::Send { ticket, .. } = moved(&mut sent, user(press)) else {
        panic!("a send");
    };
    let stored = PortAnswer::TextStored {
        to: key(1),
        ticket,
        answer: Ok(row(3)),
    };
    moved(&mut sent, ShellEvent::Port(stored));
    assert_eq!(told_after_a_lock(sent), told(false, true));
    // The text went with the chat that was left, at that moment.
    let mut left = in_the_chat(Composer::new(), Some(true));
    moved(&mut left, user(UserEvent::HomePressed));
    assert_eq!(told_after_a_lock(left), told(false, false));
}

#[test]
fn a_text_held_for_a_chat_that_is_not_open_is_told_whatever_the_open_box_says() {
    for filled in [Some(false), None] {
        let mut shell = in_the_chat(Composer::new(), filled);
        shell.composers.insert(
            key(2),
            Composer {
                refill: Some(MessageText::new("not sent".to_owned())),
                ..Composer::default()
            },
        );
        assert_eq!(told_after_a_lock(shell), told(true, false), "{filled:?}");
    }
}

#[test]
fn a_refused_message_in_the_profile_tells_nothing_while_the_box_is_empty() {
    for (filled, draft) in [(Some(false), false), (None, false), (Some(true), true)] {
        let mut shell = in_the_chat(Composer::new(), filled);
        let refused = pending(Some(SendFault::OutboxFull), None);
        shell.pending.insert(key(1), vec![refused]);
        assert_eq!(told_after_a_lock(shell), told(draft, false), "{filled:?}");
    }
}

#[test]
fn a_removal_tells_of_the_text_in_the_box_too() {
    let mut shell = in_the_chat(Composer::new(), Some(true));
    assert_eq!(
        shell.chat().map(|chat| chat.field),
        Some(FieldWord::Filled(0))
    );
    let [removal, ..] = removals();
    assert_eq!(moved(&mut shell, removal), ShellEffect::Lock);
    assert!(shell.dropped.draft);
}

#[test]
fn a_text_that_is_being_stored_at_the_press_is_a_send_without_an_answer() {
    let mut shell = with_a_refilled_composer();
    for composer in shell.composers.values_mut() {
        composer.phase = ComposerPhase::Storing(SendTicket::new(1));
    }
    assert_eq!(
        told_after_a_lock(shell),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: true,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn a_text_put_back_in_a_composer_is_a_draft_that_the_lock_drops() {
    assert_eq!(
        told_after_a_lock(with_a_refilled_composer()),
        ShellEffect::ReturnToUnlock {
            draft_dropped: true,
            send_unanswered: false,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn a_refused_message_that_is_stored_is_no_draft() {
    assert_eq!(
        told_after_a_lock(with_sends(&[Some(SendFault::OutboxFull)])),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: false,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn a_send_without_an_answer_at_the_press_is_no_draft_whatever_comes_later() {
    assert_eq!(
        told_after_a_lock(with_sends(&[None])),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: true,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn an_answer_that_does_not_say_whether_the_message_went_out_is_no_draft() {
    for fault in [SendFault::Closed, SendFault::NotSaved] {
        assert_eq!(
            told_after_a_lock(with_sends(&[Some(fault)])),
            ShellEffect::ReturnToUnlock {
                draft_dropped: false,
                send_unanswered: true,
                removed: false,
                password: PasswordDoubt::Settled,
                own_name: Some(sam()),
            },
            "{fault:?}"
        );
    }
}

#[test]
fn a_refused_try_again_of_a_stored_message_drops_nothing() {
    let mut shell = unlocked();
    let again = pending(Some(SendFault::OutboxFull), Some(row(3)));
    shell.pending.insert(key(1), vec![again]);
    assert_eq!(
        told_after_a_lock(shell),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: false,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn a_text_that_was_not_stored_and_a_send_without_an_answer_are_both_told() {
    let mut shell = with_sends(&[Some(SendFault::OutboxFull), None]);
    shell.composers = not_stored().composers;
    assert_eq!(
        told_after_a_lock(shell),
        ShellEffect::ReturnToUnlock {
            draft_dropped: true,
            send_unanswered: true,
            removed: false,
            password: PasswordDoubt::Settled,
            own_name: Some(sam()),
        }
    );
}

#[test]
fn an_answer_of_the_lock_that_nobody_asked_for_is_refused() {
    let mut shell = unlocked();
    assert_eq!(
        refused(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_of_the_old_account_after_the_lock_is_refused() {
    let mut shell = unlocked();
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    let ShellEffect::LoadPage(read) = moved(&mut shell, user(UserEvent::ChatPressed(key(1))))
    else {
        panic!("no page is read");
    };
    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, ShellEvent::Port(PortAnswer::Locked));
    for answer in [
        PortAnswer::CardLoaded(Ok(CardText::new("02ab".to_owned()))),
        PortAnswer::PageLoaded {
            read,
            answer: Err(HistoryFault::Closed),
        },
        PortAnswer::Locked,
    ] {
        assert_eq!(
            refused(&mut shell, ShellEvent::Port(answer)),
            Refusal::Unexpected
        );
    }
}

/// The three ways the shell is told that this device was removed: by the inbox
/// loop, by the open the app tries by itself and by the start.
fn removals() -> [ShellEvent; 3] {
    let found = StartFault::DeviceRemoved;
    [
        ShellEvent::Runtime(ChatEvent::Link(LinkState::DeviceRemoved)),
        ShellEvent::Runtime(ChatEvent::Opened(Err(found))),
        ShellEvent::Port(PortAnswer::Started(Err(found))),
    ]
}

/// The shell of an account whose node did not answer the start.
fn node_away() -> Shell {
    let mut shell = Shell::new();
    let unreachable = PortAnswer::Started(Err(StartFault::Unreachable));
    moved(&mut shell, ShellEvent::Port(unreachable));
    shell
}

/// `shell` holds nothing of the account: it only closes it, and keeps what the
/// unlock screen says, with the own display name unless the device was removed.
#[track_caller]
fn assert_only_closing(shell: &Shell) {
    assert!(!shell.removed || shell.own_name.is_none());
    let kept = Shell {
        locking: true,
        dropped: shell.dropped,
        removed: shell.removed,
        own_name: shell.own_name.clone(),
        ..Shell::new()
    };
    assert_eq!(*shell, kept);
}

#[test]
fn a_removal_while_open_locks_at_once_over_a_dialog_and_a_running_send() {
    let mut shell = with_sends(&[None]);
    assert!(shell.dialog_open());
    assert!(shell.app_retries(&contact(1, "Ada")));
    let [removal, ..] = removals();
    assert_eq!(moved(&mut shell, removal.clone()), ShellEffect::Lock);
    assert!(shell.removed);
    assert_only_closing(&shell);
    // Nothing says any more that the app sends a waiting message again.
    assert!(!shell.app_retries(&contact(1, "Ada")));
    // Nothing the person presses comes before the lock, a second report locks
    // nothing twice, and the answer of the send the close cut is not taken.
    let locking = shell.clone();
    let more = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("one more".to_owned()),
    };
    assert_eq!(refused(&mut shell, user(more)), Refusal::Busy);
    let cut = PortAnswer::Sent {
        to: key(1),
        ticket: SendTicket::new(1),
        answer: Err(SendFault::Closed),
    };
    for late in [removal, ShellEvent::Port(cut)] {
        assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
    }
    assert_eq!(shell, locking);
    assert_eq!(
        moved(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
        ShellEffect::ReturnToUnlock {
            draft_dropped: false,
            send_unanswered: true,
            removed: true,
            password: PasswordDoubt::Settled,
            own_name: None,
        }
    );
    assert_eq!(shell, Shell::new());
}

#[test]
fn a_removal_locks_whatever_the_open_of_the_account_came_to() {
    // With the node away the app sends waiting messages again by itself, until
    // the removal.
    assert!(node_away().app_retries(&contact(1, "Ada")));
    let [by_the_inbox, by_the_open, by_the_start] = removals();
    let opening: fn() -> Shell = Shell::new;
    let cases = [
        (opening, by_the_inbox.clone()),
        (node_away, by_the_inbox),
        (opening, by_the_open.clone()),
        (node_away, by_the_open),
        (opening, by_the_start),
    ];
    for (start, found) in cases {
        let mut shell = start();
        assert_eq!(moved(&mut shell, found.clone()), ShellEffect::Lock);
        assert!(shell.removed);
        assert_only_closing(&shell);
        assert!(!shell.app_retries(&contact(1, "Ada")));
        // What the runtime still says of the link and of its tries changes
        // nothing, and a removal found again locks nothing twice.
        let link = ShellEvent::Runtime(ChatEvent::Link(LinkState::Connected));
        let opened = ShellEvent::Runtime(ChatEvent::Opened(Ok(())));
        for late in removals().into_iter().chain([link, opened]) {
            assert_eq!(refused(&mut shell, late), Refusal::Unexpected, "{found:?}");
        }
        assert_eq!(
            moved(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
            ShellEffect::ReturnToUnlock {
                draft_dropped: false,
                send_unanswered: false,
                removed: true,
                password: PasswordDoubt::Settled,
                own_name: None,
            }
        );
    }
}

#[test]
fn a_removal_during_a_lock_the_person_asked_for_locks_once_and_is_said() {
    for removal in removals() {
        let mut shell = with_a_refilled_composer();
        assert_eq!(
            moved(&mut shell, user(UserEvent::LockPressed)),
            ShellEffect::Lock
        );
        let pressed = shell.clone();
        assert_eq!(moved(&mut shell, removal), ShellEffect::None);
        let told = Shell {
            removed: true,
            own_name: None,
            ..pressed
        };
        assert_eq!(shell, told);
        for again in removals() {
            assert_eq!(refused(&mut shell, again), Refusal::Unexpected);
        }
        assert_eq!(shell, told);
        assert_eq!(
            moved(&mut shell, ShellEvent::Port(PortAnswer::Locked)),
            ShellEffect::ReturnToUnlock {
                draft_dropped: true,
                send_unanswered: false,
                removed: true,
                password: PasswordDoubt::Settled,
                own_name: None,
            }
        );
        assert_eq!(shell, Shell::new());
    }
}

/// The shell while the account that a search for "ana" found is being added.
fn adding() -> Shell {
    let mut shell = unlocked();
    shell.add = Some(AddFlow {
        way: Way::Username,
        phase: AddPhase::Chosen {
            typed: SearchText::new("ana".to_owned()),
            found: vec![found(6, "ana")],
            chosen: found(6, "ana"),
            step: AddStep::Adding(Op::new(1)),
        },
        compared: false,
    });
    shell
}

/// The shell while a request is being accepted.
fn accepting() -> Shell {
    let mut shell = unlocked();
    shell.add = None;
    shell.request_ask = Some(RequestAsk::Accepting {
        line: request(11, Some("Eve"), 0),
        op: Op::new(1),
    });
    shell
}

#[test]
fn the_press_locks_over_an_add_or_an_accept_that_cannot_be_closed() {
    for (start, close) in [
        (adding(), UserEvent::CloseAddPressed),
        (accepting(), UserEvent::RequestCancelled),
    ] {
        let mut shell = start;
        assert_eq!(refused(&mut shell, user(close)), Refusal::Busy);
        assert!(shell.dialog_open());
        assert_eq!(
            moved(&mut shell, user(UserEvent::LockPressed)),
            ShellEffect::Lock
        );
        assert_only_closing(&shell);
    }
}

#[test]
fn the_press_locks_over_the_settings_and_drops_what_was_typed_there() {
    let mut shell = unlocked();
    shell.add = None;
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let privacy = shell.clone();
    let account = UserEvent::SettingsPagePressed(Page::Account);
    moved(&mut shell, user(account));
    let effect = moved(&mut shell, user(UserEvent::UsernamePressed));
    let ShellEffect::LoadUsername { op } = effect else {
        panic!("no read of the username in {effect:?}");
    };
    let answer = Ok(None);
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::UsernameLoaded { op, answer }),
    );
    let form = UserEvent::UsernameSubmitted {
        typed: TypedName::new("kim".to_owned()),
        findable: Some(Findable::ByName),
    };
    moved(&mut shell, user(form));
    for mut shell in [privacy, shell] {
        assert!(shell.settings.is_some());
        assert_eq!(
            moved(&mut shell, user(UserEvent::LockPressed)),
            ShellEffect::Lock
        );
        assert_only_closing(&shell);
    }
}
