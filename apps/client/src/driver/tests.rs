// SPDX-License-Identifier: AGPL-3.0-only
//! The driver on a double: each effect is one call of the port, a chain runs
//! to its end, and a secret reaches the port once or not at all.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::{Debug, Display};
use std::rc::Rc;

use super::{Carried, copy_node_id, reveal, run, run_sync};
use crate::model::first_run::{
    CameFrom, CheckEvent, Effect, Event, ExistingEvent, Finishing, FinishingEvent, FirstRun,
    FolderEvent, NamesEvent, NodeCopyEvent, NodeEvent, NodeFormEvent, NodeSite, Outcome,
    ProtectEvent, ReadyEvent, Refusal, Restore, RestoreEvent, SeedGateEvent, SeedShownEvent, Stage,
    UnlockEvent, WelcomeEvent,
};
use crate::model::shell::Op;
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::chat::Findable;
use crate::port::deletion::{RemainsEnd, RemainsFault};
use crate::port::doubles::chat::own_name;
use crate::port::doubles::pasteboard::PasteboardDouble;
use crate::port::doubles::{
    Call, RecordingBackend, Script, ScriptedBackend, account_number, block_on, group, node_address,
    reached_node, saved_node,
};
use crate::port::first_run::{
    AfterPublish, CreateFault, DisplayName, FindFault, FirstRunBackend, GiveUpCause, GiveUpFault,
    GroupCheck, Leftover, Lookup, LowerTierChoice, NodeEntry, NodeId, NodeRefusal, OpenAppFault,
    ProfileStart, ProtectRefusal, PublishFailure, PublishFault, RemovedBecause, RestoreEnd,
    RestoreFailure, RestoreFault, RestoreLeft, SeedFault, SendAgainFault, SessionFault, Tier,
    Unfinished, UnlockAnswer, UnlockFault, UnlockPolicy, Unlocked, Unsendable, UsernameText,
};
use crate::port::public_copy::PublicCopy;
use crate::secret::{AnswerShape, PasswordVerdict, SecretText};
use crate::test_probes::implements;

const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test";

fn secret(text: &str) -> SecretText {
    SecretText::from_field(text.to_owned())
}

/// An `apply` that takes every event, answers with nothing to do, and keeps
/// what it saw.
fn collect(seen: &RefCell<Vec<Event>>) -> impl FnMut(Event) -> Outcome + '_ {
    |event| {
        seen.borrow_mut().push(event);
        Outcome::Moved(Effect::None)
    }
}

/// Runs one effect on `backend` and gives the events the model was handed.
fn events_of(backend: &Rc<ScriptedBackend>, effect: Effect, carried: Carried) -> Vec<Event> {
    let seen = RefCell::new(Vec::new());
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    block_on(run(collect(&seen), port, effect, carried));
    seen.into_inner()
}

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    assert!(implements!(Effect: Debug));
    assert!(implements!(Effect: Clone));
    assert!(implements!(String: Display));
}

#[test]
fn what_carries_a_secret_cannot_be_printed_or_copied() {
    assert!(!implements!(Carried: Debug));
    assert!(!implements!(Carried: Display));
    assert!(!implements!(Carried: Clone));
}

#[test]
fn check_start_asks_what_the_folder_holds() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::CheckStart, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::ProfileStart]);
    assert_eq!(
        events,
        [Event::Welcome(WelcomeEvent::StartChecked(
            crate::port::first_run::ProfileStart::Fresh
        ))]
    );
}

#[test]
fn check_folder_asks_the_same_before_a_restore() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::CheckFolder, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::ProfileStart]);
    assert_eq!(
        events,
        [Event::Existing(ExistingEvent::FolderChecked(
            crate::port::first_run::ProfileStart::Fresh
        ))]
    );
}

#[test]
fn check_node_hands_the_typed_text_to_the_port_and_the_node_to_the_node_step() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let entry = NodeEntry::typed(NODE.to_owned());
    let events = events_of(
        &backend,
        Effect::CheckNode(NodeSite::Step, entry),
        Carried::Nothing,
    );
    assert_eq!(backend.calls(), [Call::ReachNode(NODE.to_owned())]);
    assert_eq!(
        events,
        [Event::Node(NodeEvent::Form(NodeFormEvent::Reached(Ok(
            reached_node(NODE)
        ))))]
    );
}

#[test]
fn a_refused_node_reaches_the_node_step_as_its_refusal() {
    let backend = Rc::new(ScriptedBackend::all_good());
    backend.rewrite(|script| script.node = Some(NodeRefusal::Malformed));
    let entry = NodeEntry::typed("not an address".to_owned());
    let events = events_of(
        &backend,
        Effect::CheckNode(NodeSite::Step, entry),
        Carried::Nothing,
    );
    assert_eq!(
        events,
        [Event::Node(NodeEvent::Form(NodeFormEvent::Reached(Err(
            NodeRefusal::Malformed
        ))))]
    );
}

#[test]
fn check_node_on_the_retry_hands_the_node_to_the_finishing_stage() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let entry = NodeEntry::typed(NODE.to_owned());
    let events = events_of(
        &backend,
        Effect::CheckNode(NodeSite::Retry, entry),
        Carried::Nothing,
    );
    assert_eq!(backend.calls(), [Call::ReachNode(NODE.to_owned())]);
    assert_eq!(
        events,
        [Event::Finishing(FinishingEvent::Node(
            NodeFormEvent::Reached(Ok(reached_node(NODE)))
        ))]
    );
}

#[test]
fn save_node_saves_the_node_that_was_shown_and_hands_the_answer_to_its_step() {
    for (site, expected) in [
        (
            NodeSite::Step,
            Event::Node(NodeEvent::Form(NodeFormEvent::Saved(Ok(())))),
        ),
        (
            NodeSite::Retry,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Saved(Ok(())))),
        ),
    ] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let events = events_of(
            &backend,
            Effect::SaveNode(site, reached_node(NODE)),
            Carried::Nothing,
        );
        assert_eq!(backend.calls(), [Call::SaveNode(NODE.to_owned())]);
        assert_eq!(events, [expected]);
    }
}

#[test]
fn a_node_is_asked_for_the_account_and_nothing_is_saved_by_the_ask() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let answer = AccountAt::NotHeld(Elsewhere::Serves);
    backend.rewrite(|script| script.account_at = Some(answer));
    let events = events_of(
        &backend,
        Effect::AskAccount(reached_node(NODE)),
        Carried::Nothing,
    );
    assert_eq!(backend.calls(), [Call::AccountAt(NODE.to_owned())]);
    assert_eq!(events, [Event::Node(NodeEvent::AccountAsked(answer))]);
}

#[test]
fn a_node_that_was_not_saved_reaches_its_step_as_a_refusal() {
    let backend = Rc::new(ScriptedBackend::all_good());
    backend.rewrite(|script| script.node_save = Some(NodeRefusal::NotSaved));
    let events = events_of(
        &backend,
        Effect::SaveNode(NodeSite::Step, reached_node(NODE)),
        Carried::Nothing,
    );
    assert_eq!(
        events,
        [Event::Node(NodeEvent::Form(NodeFormEvent::Saved(Err(
            NodeRefusal::NotSaved
        ))))]
    );
}

#[test]
fn read_offer_asks_the_port_and_hands_the_answer_to_the_protect_step() {
    let backend = Rc::new(ScriptedBackend::all_good());
    backend.rewrite(|script| script.offer = Ok(Tier::SystemLogin));
    let events = events_of(&backend, Effect::ReadOffer, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::ProtectionOffer]);
    assert_eq!(
        events,
        [Event::Protect(ProtectEvent::OfferRead(Ok(
            Tier::SystemLogin
        )))]
    );
}

#[test]
fn a_refused_offer_reaches_the_protect_step_as_its_refusal() {
    let backend = Rc::new(ScriptedBackend::all_good());
    backend.rewrite(|script| script.offer = Err(ProtectRefusal::KeyStoreTemporary));
    let events = events_of(&backend, Effect::ReadOffer, Carried::Nothing);
    assert_eq!(
        events,
        [Event::Protect(ProtectEvent::OfferRead(Err(
            ProtectRefusal::KeyStoreTemporary
        )))]
    );
}

#[test]
fn set_password_moves_the_carried_password_into_the_port_once() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(
        &backend,
        Effect::SetPassword(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer),
        Carried::Password(secret("planted-password")),
    );
    assert_eq!(
        backend.calls(),
        [Call::SetPassword(
            "planted-password".to_owned(),
            LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
        )]
    );
    assert_eq!(events, [Event::Protect(ProtectEvent::PasswordSet(Ok(())))]);
}

#[test]
fn set_password_without_a_password_calls_nothing() {
    for carried in [Carried::Nothing, Carried::Answer(secret("abcd"))] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let events = events_of(
            &backend,
            Effect::SetPassword(LowerTierChoice::FollowSelection),
            carried,
        );
        assert_eq!(backend.calls(), []);
        assert_eq!(events, []);
    }
}

#[test]
fn confirm_group_moves_the_carried_answer_into_the_port_once() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(
        &backend,
        Effect::ConfirmGroup,
        Carried::Answer(secret("zq9x")),
    );
    assert_eq!(backend.calls(), [Call::ConfirmGroup("zq9x".to_owned())]);
    assert_eq!(
        events,
        [Event::Check(CheckEvent::Checked(Ok(GroupCheck::Matched)))]
    );
}

#[test]
fn confirm_group_without_an_answer_calls_nothing() {
    for carried in [Carried::Nothing, Carried::Password(secret("a password"))] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let events = events_of(&backend, Effect::ConfirmGroup, carried);
        assert_eq!(backend.calls(), []);
        assert_eq!(events, []);
    }
}

#[test]
fn the_seed_travels_once_and_a_call_without_it_does_nothing() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(
        &backend,
        Effect::ReadSeed,
        Carried::Seed(secret("planted-seed-text")),
    );
    assert_eq!(
        backend.calls(),
        [Call::ReadSeed("planted-seed-text".to_owned())]
    );
    assert_eq!(
        events,
        [Event::Restore(RestoreEvent::SeedRead(Ok(account_number(
            "0000 0000 0000 0000"
        ))))]
    );
    for carried in [
        Carried::Nothing,
        Carried::Password(secret("a password")),
        Carried::Answer(secret("abcd")),
    ] {
        let backend = Rc::new(ScriptedBackend::all_good());
        assert_eq!(events_of(&backend, Effect::ReadSeed, carried), []);
        assert_eq!(backend.calls(), []);
    }
}

#[test]
fn find_account_asks_the_port_with_the_node_and_the_choice() {
    for answer in [
        Ok(Lookup::Found),
        Ok(Lookup::NoAccount),
        Err(FindFault::Unreachable),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            find: answer,
            ..Script::all_good()
        }));
        let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
        let events = events_of(
            &backend,
            Effect::FindAccount(node_address(NODE), choice),
            Carried::Nothing,
        );
        assert_eq!(
            backend.calls(),
            [Call::FindAccount(NODE.to_owned(), choice)]
        );
        assert_eq!(events, [Event::Restore(RestoreEvent::Looked(answer))]);
    }
}

#[test]
fn restore_asks_the_port_once_and_tells_the_model_how_it_ended() {
    for answer in [
        Ok(RestoreEnd::Restored(Tier::SystemLogin)),
        Ok(RestoreEnd::Removed(RemovedBecause::KeyRevoked)),
        Err(RestoreFailure {
            fault: RestoreFault::ListNotTaken,
            left: RestoreLeft::Kept,
        }),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            restore: answer.clone(),
            ..Script::all_good()
        }));
        let events = events_of(&backend, Effect::Restore, Carried::Nothing);
        assert_eq!(backend.calls(), [Call::Restore]);
        assert_eq!(events, [Event::Restore(RestoreEvent::Ended(answer))]);
    }
}

#[test]
fn the_look_at_a_restore_that_is_given_up_ends_as_the_restore_does() {
    let answer = Err(RestoreFailure {
        fault: RestoreFault::DeviceNotListed,
        left: RestoreLeft::Kept,
    });
    let backend = Rc::new(ScriptedBackend::new(Script {
        can_give_up: answer.clone(),
        ..Script::all_good()
    }));
    let events = events_of(
        &backend,
        Effect::AskToGiveUp(GiveUpCause::DeviceRemoved),
        Carried::Nothing,
    );
    assert_eq!(
        backend.calls(),
        [Call::AskToGiveUp(GiveUpCause::DeviceRemoved)]
    );
    assert_eq!(events, [Event::Restore(RestoreEvent::Ended(answer))]);
}

#[test]
fn a_restore_is_given_up_with_the_typed_password_and_never_without_one() {
    for answer in [
        Ok(RestoreEnd::Removed(RemovedBecause::Deleted)),
        Err(GiveUpFault::Refused(UnlockFault::WrongPasswordOrFactor)),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            give_up: answer.clone(),
            ..Script::all_good()
        }));
        let password = Carried::Password(secret("a password"));
        let events = events_of(&backend, Effect::GiveUp, password);
        assert_eq!(backend.calls(), [Call::GiveUp("a password".to_owned())]);
        assert_eq!(events, [Event::Restore(RestoreEvent::GaveUp(answer))]);
    }
    for carried in [
        Carried::Nothing,
        Carried::Answer(secret("abcd")),
        Carried::Seed(secret("a seed")),
    ] {
        let backend = Rc::new(ScriptedBackend::all_good());
        assert_eq!(events_of(&backend, Effect::GiveUp, carried), []);
        assert_eq!(backend.calls(), []);
    }
}

#[test]
fn a_restored_account_is_opened_by_the_call_of_a_new_one() {
    for answer in [
        Ok(account_number("0000 0000 0000 0000")),
        Err(SessionFault::Unclassified),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            open: answer.clone(),
            ..Script::all_good()
        }));
        let events = events_of(&backend, Effect::OpenRestored, Carried::Nothing);
        assert_eq!(backend.calls(), [Call::OpenSession]);
        assert_eq!(
            events,
            [Event::Restore(RestoreEvent::SessionOpened(answer))]
        );
    }
}

#[test]
fn an_unlock_that_finds_a_stopped_restore_is_no_fault() {
    for listed in [None, Some(saved_node("node.test:4001"))] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            unlock: Ok(UnlockAnswer::RestoreStopped {
                listed: listed.clone(),
            }),
            ..Script::all_good()
        }));
        let events = events_of(
            &backend,
            Effect::Unlock(UnlockPolicy::Checked),
            Carried::Password(secret("a password")),
        );
        assert_eq!(
            events,
            [Event::Unlock(UnlockEvent::FoundStoppedRestore(listed))]
        );
    }
}

#[test]
fn discard_restore_seed_tells_the_port_and_has_no_event() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::DiscardRestoreSeed, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::DiscardRestoreSeed]);
    assert_eq!(events, []);
}

#[test]
fn discard_seed_tells_the_port_and_has_no_event() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::DiscardSeed, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::DiscardSeed]);
    assert_eq!(events, []);
}

#[test]
fn cancel_setup_tells_the_port_and_has_no_event() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::CancelSetup, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::Cancel]);
    assert_eq!(events, []);
}

#[test]
fn create_profile_asks_the_port_with_the_choice() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(
        &backend,
        Effect::CreateProfile(LowerTierChoice::FollowSelection),
        Carried::Nothing,
    );
    assert_eq!(
        backend.calls(),
        [Call::CreateProfile(LowerTierChoice::FollowSelection)]
    );
    assert_eq!(
        events,
        [Event::Finishing(FinishingEvent::ProfileCreated(Ok(
            Tier::PasswordOnly
        )))]
    );
}

#[test]
fn publish_asks_the_port_with_the_node() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let failure = PublishFailure {
        fault: PublishFault::Unreachable,
        left: AfterPublish::Unfinished(Unfinished::NeverSigned),
    };
    backend.rewrite(|script| script.publish = Err(failure.clone()));
    let events = events_of(
        &backend,
        Effect::Publish(node_address(NODE)),
        Carried::Nothing,
    );
    assert_eq!(backend.calls(), [Call::Publish(NODE.to_owned())]);
    assert_eq!(
        events,
        [Event::Finishing(FinishingEvent::Published(Err(failure)))]
    );
}

#[test]
fn a_second_send_asks_the_port_with_the_address_and_tells_the_model_its_answer() {
    for answer in [
        Ok(Tier::SystemLogin),
        Err(SendAgainFault::NotConfirmed(PublishFault::Refused)),
        Err(SendAgainFault::Unsendable(Unsendable::DeviceRemoved)),
        Err(SendAgainFault::NeverSigned),
        Err(SendAgainFault::Closed),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            send_again: answer,
            ..Script::all_good()
        }));
        let events = events_of(
            &backend,
            Effect::SendAgain(node_address(NODE)),
            Carried::Nothing,
        );
        assert_eq!(backend.calls(), [Call::SendAgain(NODE.to_owned())]);
        assert_eq!(
            events,
            [Event::Finishing(FinishingEvent::SentAgain(answer))]
        );
    }
}

#[test]
fn a_removal_asks_the_port_once_and_tells_the_model_what_is_left() {
    for answer in [Ok(()), Err(Leftover::Account), Err(Leftover::NotRead)] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            remove_unfinished: answer,
            ..Script::all_good()
        }));
        let events = events_of(&backend, Effect::RemoveUnfinished, Carried::Nothing);
        assert_eq!(backend.calls(), [Call::RemoveUnfinished]);
        assert_eq!(events, [Event::Finishing(FinishingEvent::Removed(answer))]);
    }
}

#[test]
fn a_deletion_of_what_was_left_asks_the_port_once_and_tells_the_model_its_answer() {
    for answer in [
        Ok(()),
        Err(RemainsFault::NotAlone),
        Err(RemainsFault::Ended(RemainsEnd::NotFinished)),
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            delete_remains: answer,
            ..Script::all_good()
        }));
        let events = events_of(&backend, Effect::DeleteRemains, Carried::Nothing);
        assert_eq!(backend.calls(), [Call::DeleteRemains]);
        let told = WelcomeEvent::Folder(FolderEvent::Deleted(answer));
        assert_eq!(events, [Event::Welcome(told)]);
    }
}

/// The account the double opens when every call is good.
fn good_unlock() -> Unlocked {
    let Ok(UnlockAnswer::Opened(unlocked)) = Script::all_good().unlock else {
        panic!("the good double opens the account")
    };
    unlocked
}

#[test]
fn an_unlock_that_finds_an_account_that_is_not_finished_is_no_fault() {
    for found in [
        Unfinished::NeverSigned,
        Unfinished::NotConfirmed {
            node: node_address(NODE),
        },
    ] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            unlock: Ok(UnlockAnswer::Unfinished {
                found: found.clone(),
                tier: Tier::PasswordOnly,
            }),
            ..Script::all_good()
        }));
        let events = events_of(
            &backend,
            Effect::Unlock(UnlockPolicy::Checked),
            Carried::Password(secret("a password")),
        );
        assert_eq!(
            events,
            [Event::Unlock(UnlockEvent::FoundUnfinished(
                found,
                Tier::PasswordOnly
            ))]
        );
    }
}

#[test]
fn open_session_gives_the_account_number_of_the_port() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::OpenSession, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::OpenSession]);
    assert_eq!(
        events,
        [Event::Finishing(FinishingEvent::SessionOpened(Ok(
            account_number("0000 0000 0000 0000")
        )))]
    );
}

#[test]
fn the_display_name_goes_to_the_port_as_typed() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let name = DisplayName::typed("Sam Rivera".to_owned());
    let events = events_of(&backend, Effect::PublishDisplayName(name), Carried::Nothing);
    assert_eq!(
        backend.calls(),
        [Call::PublishDisplayName("Sam Rivera".to_owned())]
    );
    assert_eq!(
        events,
        [Event::Names(NamesEvent::DisplayNamePublished(Ok(())))]
    );
}

#[test]
fn the_username_goes_to_the_port_with_the_choice() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let name = UsernameText::typed("sam".to_owned());
    let events = events_of(
        &backend,
        Effect::PublishUsername(name, Findable::FullUsernameOnly),
        Carried::Nothing,
    );
    assert_eq!(
        backend.calls(),
        [Call::PublishUsername(
            "sam".to_owned(),
            Findable::FullUsernameOnly
        )]
    );
    assert_eq!(
        events,
        [Event::Names(NamesEvent::UsernamePublished(Ok(Some(
            own_name("sam", Findable::FullUsernameOnly)
        ))))]
    );
}

#[test]
fn open_app_hands_the_account_over_and_tells_the_model() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::OpenApp, Carried::Nothing);
    assert_eq!(backend.calls(), [Call::OpenApp]);
    assert_eq!(events, [Event::Ready(ReadyEvent::AppOpened(Ok(())))]);
}

#[test]
fn an_open_app_that_failed_tells_the_model_why() {
    for fault in [OpenAppFault::NotOpen, OpenAppFault::Unclassified] {
        let backend = Rc::new(ScriptedBackend::new(Script {
            open_app: Err(fault),
            ..Script::all_good()
        }));
        let events = events_of(&backend, Effect::OpenApp, Carried::Nothing);
        assert_eq!(backend.calls(), [Call::OpenApp]);
        assert_eq!(events, [Event::Ready(ReadyEvent::AppOpened(Err(fault)))]);
    }
}

#[test]
fn an_unlock_that_raises_tells_the_model_before_its_answer() {
    let backend = Rc::new(ScriptedBackend::new(Script {
        raises: true,
        ..Script::all_good()
    }));
    let events = events_of(
        &backend,
        Effect::Unlock(UnlockPolicy::Checked),
        Carried::Password(secret("a password")),
    );
    assert_eq!(
        events,
        [
            Event::Unlock(UnlockEvent::RaiseStarted),
            Event::Unlock(UnlockEvent::Answered(Ok(good_unlock()))),
        ]
    );
}

#[test]
fn an_unlock_that_raises_nothing_tells_only_its_answer() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(
        &backend,
        Effect::Unlock(UnlockPolicy::TryAnyway),
        Carried::Password(secret("a password")),
    );
    assert_eq!(
        events,
        [Event::Unlock(UnlockEvent::Answered(Ok(good_unlock())))]
    );
    assert_eq!(
        backend.calls(),
        [Call::Unlock(
            "a password".to_owned(),
            UnlockPolicy::TryAnyway
        )]
    );
}

#[test]
fn nothing_to_do_calls_nothing() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::None, Carried::Nothing);
    assert_eq!(backend.calls(), []);
    assert_eq!(events, []);
}

#[test]
fn a_seed_is_not_revealed_by_the_running_driver() {
    // Only `reveal` shows a seed: it is called by the handler that holds the
    // place the seed goes to.
    let backend = Rc::new(ScriptedBackend::all_good());
    let events = events_of(&backend, Effect::RevealSeed, Carried::Nothing);
    assert_eq!(backend.calls(), []);
    assert_eq!(events, []);
    let mut apply = |_event: Event| Outcome::Moved(Effect::None);
    let (effect, _carried) = run_sync(
        &mut apply,
        backend.as_ref(),
        Effect::RevealSeed,
        Carried::Nothing,
    );
    assert_eq!(effect, Effect::RevealSeed);
    assert_eq!(backend.calls(), []);
}

#[test]
fn reveal_calls_the_port_once_and_gives_the_group_it_answered() {
    let backend = RecordingBackend::all_good();
    let mut shown = 0;
    let event = reveal(&backend, &mut |_sheet| shown += 1);
    assert_eq!(shown, 1);
    assert_eq!(backend.calls(), [Call::RevealSeed]);
    assert_eq!(
        event,
        Event::SeedGate(SeedGateEvent::Revealed(Ok(group(7))))
    );
}

#[test]
fn reveal_gives_the_fault_of_the_port_and_shows_nothing() {
    let backend = RecordingBackend::all_good();
    backend.rewrite(|script| script.reveal = Err(SeedFault::CouldNotMake));
    let mut shown = 0;
    let event = reveal(&backend, &mut |_sheet| shown += 1);
    assert_eq!(shown, 0);
    assert_eq!(
        event,
        Event::SeedGate(SeedGateEvent::Revealed(Err(SeedFault::CouldNotMake)))
    );
}

#[test]
fn run_sync_hands_back_the_first_effect_that_takes_time_with_its_secret() {
    let backend = RecordingBackend::all_good();
    let mut apply = |_event: Event| Outcome::Moved(Effect::None);
    let (effect, carried) = run_sync(
        &mut apply,
        &backend,
        Effect::SetPassword(LowerTierChoice::FollowSelection),
        Carried::Password(secret("planted-password")),
    );
    assert_eq!(
        effect,
        Effect::SetPassword(LowerTierChoice::FollowSelection)
    );
    assert!(matches!(carried, Carried::Password(_)));
    assert_eq!(backend.calls(), []);
}

#[test]
fn run_sync_goes_on_to_the_effect_the_model_answers_with() {
    let backend = RecordingBackend::all_good();
    let mut apply = |event: Event| match event {
        Event::Check(CheckEvent::Checked(Ok(GroupCheck::Matched))) => {
            Outcome::Moved(Effect::CreateProfile(LowerTierChoice::FollowSelection))
        }
        _ => Outcome::Refused(Refusal::Unexpected),
    };
    let (effect, carried) = run_sync(
        &mut apply,
        &backend,
        Effect::ConfirmGroup,
        Carried::Answer(secret("zq9x")),
    );
    assert_eq!(
        effect,
        Effect::CreateProfile(LowerTierChoice::FollowSelection)
    );
    assert!(matches!(carried, Carried::Nothing));
    assert_eq!(
        backend.count(|call| matches!(call, Call::ConfirmGroup(_))),
        1
    );
}

#[test]
fn a_refused_event_ends_the_chain() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let refuse = |_event: Event| Outcome::Refused(Refusal::WrongStage);
    block_on(run(
        refuse,
        port,
        Effect::CreateProfile(LowerTierChoice::FollowSelection),
        Carried::Nothing,
    ));
    assert_eq!(
        backend.calls(),
        [Call::CreateProfile(LowerTierChoice::FollowSelection)]
    );
}

/// The model at the check of the notes, after a walk through the real
/// transitions with a backend for which every call succeeds.
fn model_at_the_check(backend: &Rc<ScriptedBackend>) -> Rc<RefCell<FirstRun>> {
    let model = Rc::new(RefCell::new(FirstRun::new()));
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let press = |event: Event, carried: Carried| {
        let outcome = model.borrow_mut().apply(event);
        let Outcome::Moved(effect) = outcome else {
            panic!("the walk was refused: {outcome:?}");
        };
        let apply = |event: Event| model.borrow_mut().apply(event);
        block_on(run(apply, port.clone(), effect, carried));
    };
    press(
        Event::Welcome(WelcomeEvent::CreatePressed),
        Carried::Nothing,
    );
    press(
        Event::Node(NodeEvent::Form(NodeFormEvent::Submitted(NodeEntry::typed(
            NODE.to_owned(),
        )))),
        Carried::Nothing,
    );
    press(
        Event::Node(NodeEvent::Form(NodeFormEvent::UsePressed)),
        Carried::Nothing,
    );
    press(
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
        Carried::Password(secret("planted-password")),
    );
    let outcome = model
        .borrow_mut()
        .apply(Event::SeedGate(SeedGateEvent::ShowPressed));
    assert_eq!(outcome, Outcome::Moved(Effect::RevealSeed));
    let revealed = reveal(backend.as_ref(), &mut |_sheet| {});
    assert_eq!(
        model.borrow_mut().apply(revealed),
        Outcome::Moved(Effect::None)
    );
    press(
        Event::SeedShown(SeedShownEvent::ContinuePressed { acknowledged: true }),
        Carried::Nothing,
    );
    assert!(matches!(model.borrow().stage(), Stage::CheckNotes(_)));
    model
}

#[test]
fn a_matched_group_runs_the_whole_chain_to_the_names_in_one_call() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let model = model_at_the_check(&backend);
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let outcome = model
        .borrow_mut()
        .apply(Event::Check(CheckEvent::Submitted(AnswerShape::WholeGroup)));
    assert_eq!(outcome, Outcome::Moved(Effect::ConfirmGroup));
    let apply = |event: Event| model.borrow_mut().apply(event);
    block_on(run(
        apply,
        port,
        Effect::ConfirmGroup,
        Carried::Answer(secret("gggg")),
    ));
    assert!(matches!(model.borrow().stage(), Stage::Names(_)));
    assert_eq!(
        backend.calls(),
        [
            Call::ProfileStart,
            Call::ReachNode(NODE.to_owned()),
            Call::SaveNode(NODE.to_owned()),
            Call::ProtectionOffer,
            Call::SetPassword(
                "planted-password".to_owned(),
                LowerTierChoice::FollowSelection
            ),
            Call::RevealSeed,
            Call::ConfirmGroup("gggg".to_owned()),
            Call::CreateProfile(LowerTierChoice::FollowSelection),
            Call::Publish(NODE.to_owned()),
            Call::OpenSession,
        ]
    );
}

#[test]
fn a_creation_that_ends_the_setup_makes_the_backend_drop_the_password_at_once() {
    // The folder, the build or the key store has to change: the password the
    // backend kept can never be used again, so it goes with the fault and
    // not with the end of the program.
    for fault in [
        CreateFault::ProfileExists,
        CreateFault::TargetRefused,
        CreateFault::IncompleteCreation,
        CreateFault::KeyStoreLost,
    ] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let model = model_at_the_check(&backend);
        backend.rewrite(|script| script.create = Err(fault));
        let port: Rc<dyn FirstRunBackend> = backend.clone();
        let apply = |event: Event| model.borrow_mut().apply(event);
        block_on(run(
            apply,
            port,
            Effect::ConfirmGroup,
            Carried::Answer(secret("gggg")),
        ));
        assert_eq!(
            model.borrow().stage(),
            &Stage::Finishing(Finishing::CreateFailed {
                fault,
                dialog: false
            })
        );
        assert_eq!(backend.count(|call| *call == Call::Cancel), 1, "{fault:?}");
        assert_eq!(
            backend.calls().last(),
            Some(&Call::Cancel),
            "the cancel follows the failed creation"
        );
    }
}

#[test]
fn a_creation_that_a_new_seed_can_follow_keeps_the_password() {
    for fault in [
        CreateFault::NotConfirmed,
        CreateFault::ProfileOpenElsewhere,
        CreateFault::KeyStoreTemporary,
        CreateFault::Unclassified,
    ] {
        let backend = Rc::new(ScriptedBackend::all_good());
        let model = model_at_the_check(&backend);
        backend.rewrite(|script| script.create = Err(fault));
        let port: Rc<dyn FirstRunBackend> = backend.clone();
        let apply = |event: Event| model.borrow_mut().apply(event);
        block_on(run(
            apply,
            port,
            Effect::ConfirmGroup,
            Carried::Answer(secret("gggg")),
        ));
        assert_eq!(backend.count(|call| *call == Call::Cancel), 0, "{fault:?}");
    }
}

#[test]
fn a_group_that_does_not_match_never_reaches_the_creation() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let model = model_at_the_check(&backend);
    backend.rewrite(|script| script.confirm = Ok(GroupCheck::Mismatch));
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let outcome = model
        .borrow_mut()
        .apply(Event::Check(CheckEvent::Submitted(AnswerShape::WholeGroup)));
    assert_eq!(outcome, Outcome::Moved(Effect::ConfirmGroup));
    let apply = |event: Event| model.borrow_mut().apply(event);
    block_on(run(
        apply,
        port,
        Effect::ConfirmGroup,
        Carried::Answer(secret("zzzz")),
    ));
    assert!(matches!(model.borrow().stage(), Stage::Mismatch(_)));
    assert_eq!(
        backend.count(|call| matches!(call, Call::CreateProfile(_))),
        0
    );
}

#[test]
fn after_a_mismatch_the_next_seed_is_a_new_reveal_call() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let model = model_at_the_check(&backend);
    backend.rewrite(|script| script.confirm = Ok(GroupCheck::Mismatch));
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let apply = |event: Event| model.borrow_mut().apply(event);
    block_on(run(
        apply,
        port,
        Effect::ConfirmGroup,
        Carried::Answer(secret("zzzz")),
    ));
    let to_the_gate = model.borrow_mut().apply(Event::Mismatch(
        crate::model::first_run::MismatchEvent::ShowNewSeedPressed,
    ));
    assert_eq!(to_the_gate, Outcome::Moved(Effect::None));
    let show = model
        .borrow_mut()
        .apply(Event::SeedGate(SeedGateEvent::ShowPressed));
    assert_eq!(show, Outcome::Moved(Effect::RevealSeed));
    let _event = reveal(backend.as_ref(), &mut |_sheet| {});
    assert_eq!(backend.count(|call| *call == Call::RevealSeed), 2);
}

#[test]
fn after_start_again_the_seed_is_dropped_and_the_next_one_is_a_new_reveal_call() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let model = model_at_the_check(&backend);
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let outcome = model
        .borrow_mut()
        .apply(Event::Check(CheckEvent::StartAgainPressed));
    assert_eq!(outcome, Outcome::Moved(Effect::DiscardSeed));
    let apply = |event: Event| model.borrow_mut().apply(event);
    block_on(run(apply, port, Effect::DiscardSeed, Carried::Nothing));
    assert!(matches!(model.borrow().stage(), Stage::SeedGate(_)));
    assert_eq!(backend.count(|call| *call == Call::DiscardSeed), 1);
    let show = model
        .borrow_mut()
        .apply(Event::SeedGate(SeedGateEvent::ShowPressed));
    assert_eq!(show, Outcome::Moved(Effect::RevealSeed));
    let _event = reveal(backend.as_ref(), &mut |_sheet| {});
    assert_eq!(backend.count(|call| *call == Call::RevealSeed), 2);
}

#[test]
fn the_model_shows_the_group_the_port_answered_and_computes_none() {
    for asked in [1, 7, 16] {
        let backend = Rc::new(ScriptedBackend::all_good());
        backend.rewrite(|script| script.reveal = Ok(group(asked)));
        let model = model_at_the_check(&backend);
        let Stage::CheckNotes(check) = model.borrow().stage().clone() else {
            panic!("the walk ends at the check");
        };
        assert_eq!(check.group, group(asked));
    }
}

#[test]
fn the_state_of_the_flow_never_holds_what_was_typed_or_shown_as_a_secret() {
    let backend = Rc::new(ScriptedBackend::all_good());
    let model = model_at_the_check(&backend);
    let port: Rc<dyn FirstRunBackend> = backend.clone();
    let apply = |event: Event| model.borrow_mut().apply(event);
    block_on(run(
        apply,
        port,
        Effect::ConfirmGroup,
        Carried::Answer(secret("zq9x")),
    ));
    assert!(matches!(model.borrow().stage(), Stage::Names(_)));
    // The password and the typed group reached the backend ...
    assert_eq!(
        backend.count(
            |call| matches!(call, Call::SetPassword(password, _) if password == "planted-password")
        ),
        1
    );
    assert_eq!(
        backend.count(|call| *call == Call::ConfirmGroup("zq9x".to_owned())),
        1
    );
    // ... and nothing the flow can print holds them, or a group of the seed.
    let printed = format!("{:?}", model.borrow());
    assert!(!printed.contains("planted-password"), "{printed}");
    assert!(!printed.contains("zq9x"), "{printed}");
    for shown in ["aaaa", "gggg", "pppp"] {
        assert!(!printed.contains(shown), "{printed}");
    }
}

#[test]
fn a_node_id_is_copied_and_its_answer_keeps_its_number() {
    let pasteboard = PasteboardDouble::default();
    let seen = RefCell::new(Vec::new());
    let id = NodeId::new("12D3KooWOfATest".to_owned());
    let waits = copy_node_id(&pasteboard, Op::new(7), id.clone(), collect(&seen));
    assert_eq!(pasteboard.copied(), [PublicCopy::NodeId(id)]);
    pasteboard.answer(Ok(()));
    block_on(waits);
    assert_eq!(
        *seen.borrow(),
        [Event::NodeCopy(NodeCopyEvent::Answered {
            op: Op::new(7),
            answer: Ok(()),
        })]
    );
}

/// The flow after a restore was chosen in an empty folder, with its node
/// reached and "Use this node" pressed.
fn uses_the_node_of_a_restore(backend: &Rc<ScriptedBackend>) -> FirstRun {
    let model = RefCell::new(FirstRun::new());
    let press = |event: Event| {
        let Outcome::Moved(effect) = model.borrow_mut().apply(event) else {
            panic!("the model takes the press");
        };
        let port: Rc<dyn FirstRunBackend> = backend.clone();
        let apply = |event: Event| model.borrow_mut().apply(event);
        block_on(run(apply, port, effect, Carried::Nothing));
    };
    press(Event::Welcome(WelcomeEvent::ExistingPressed));
    press(Event::Existing(ExistingEvent::RestorePressed));
    let entry = NodeEntry::typed(NODE.to_owned());
    press(Event::Node(NodeEvent::Form(NodeFormEvent::Submitted(
        entry,
    ))));
    press(Event::Node(NodeEvent::Form(NodeFormEvent::UsePressed)));
    model.into_inner()
}

#[test]
fn the_node_of_a_restore_is_not_saved_in_a_folder_that_got_an_account_since() {
    let backend = Rc::new(ScriptedBackend::new(Script {
        first_starts: VecDeque::from([ProfileStart::Fresh]),
        start: ProfileStart::ProfileExists { tier: None },
        ..Script::all_good()
    }));
    let flow = uses_the_node_of_a_restore(&backend);
    assert_eq!(backend.count(|call| matches!(call, Call::SaveNode(_))), 0);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::NewFolder {
            from: CameFrom::ExistingAccount,
        })
    );
    // The same walk in a folder that stayed empty saves it.
    let backend = Rc::new(ScriptedBackend::all_good());
    let flow = uses_the_node_of_a_restore(&backend);
    assert_eq!(backend.count(|call| matches!(call, Call::SaveNode(_))), 1);
    assert!(matches!(flow.stage(), Stage::Protect(_)));
}
