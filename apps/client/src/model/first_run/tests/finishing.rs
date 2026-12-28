// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the creation, the publication and the open.

use super::{
    CREATE_FAULTS, MEMORY_FAULTS, NODE, NUMBER, OTHER_NODE, PUBLISH_FAULTS, SESSION_FAULTS, flow,
    flow_with, moved, node_form, refused, with_node,
};
use crate::model::first_run::unlock::Why;
use crate::model::first_run::{
    Effect, Event, Finishing, FinishingEvent, Names, NamesPhase, NodeFor, NodeForm, NodeFormEvent,
    NodePhase, NodeSite, NodeStep, Outcome, Protect, ProtectForm, Refusal, Reveal, SeedGate,
    SeedHistory, Session, Stage, Unlock, UnlockState, Welcome,
    finishing::{WayOn, can_start_again, way_on},
};
use crate::port::deletion::LeftBehind;
use crate::port::doubles::{PLANTED_NODE_ID, account_number, node_address, reached_node};
use crate::port::first_run::{
    AfterPublish, CreateFault, Leftover, LowerTierChoice, NodeEntry, NodeRefusal, PublishFailure,
    PublishFault, SendAgainFault, SessionFault, Tier, Unfinished, UnlockFault, Unsendable,
};

/// The finishing stage in `state`.
const fn at(state: Finishing) -> Stage {
    Stage::Finishing(state)
}

/// The creation that failed with `fault`.
const fn create_failed(fault: CreateFault, dialog: bool) -> Stage {
    at(Finishing::CreateFailed { fault, dialog })
}

/// The publication that failed, with `text` in the address field.
fn node_fault(fault: PublishFault, text: &str, problem: Option<NodeRefusal>) -> Stage {
    at(Finishing::NodeFault {
        fault,
        form: node_form(text, problem),
    })
}

/// The publication that ended in `fault` and left `left`.
const fn published_with(fault: PublishFault, left: AfterPublish) -> Event {
    Event::Finishing(FinishingEvent::Published(Err(PublishFailure {
        fault,
        left,
    })))
}

/// An account whose records are signed for [`NODE`] and not confirmed.
fn left_not_confirmed() -> Unfinished {
    Unfinished::NotConfirmed {
        node: node_address(NODE),
    }
}

/// The screen of [`left_not_confirmed`] after `fault`, with `form` open.
fn not_confirmed(fault: Option<PublishFault>, form: Option<NodeForm>) -> Stage {
    at(Finishing::NotConfirmed {
        fault,
        node: node_address(NODE),
        form,
    })
}

/// The state while the kept records go to `address`.
fn sending_to(address: &str) -> Stage {
    at(Finishing::SendingAgain {
        node: node_address(address),
    })
}

/// The answer of a send of the kept records.
const fn sent(answer: Result<Tier, SendAgainFault>) -> Event {
    Event::Finishing(FinishingEvent::SentAgain(answer))
}

/// An event of the open node form.
const fn on_form(event: NodeFormEvent) -> Event {
    Event::Finishing(FinishingEvent::Node(event))
}

/// The unlock gate in `state`, for an account protected by the system login.
const fn unlock_gate(state: UnlockState) -> Stage {
    Stage::Unlock(Unlock {
        tier: Some(Tier::SystemLogin),
        state,
        revealed: false,
    })
}

/// Every event a person can cause on the finishing stage.
fn person_events() -> Vec<FinishingEvent> {
    vec![
        FinishingEvent::NewSeedPressed,
        FinishingEvent::RetryPressed,
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
        FinishingEvent::BackToStartPressed,
        FinishingEvent::ClosePressed,
        FinishingEvent::SendAgainPressed,
        FinishingEvent::OtherAddressPressed,
        FinishingEvent::AddressBackPressed,
        FinishingEvent::NewAccountPressed,
        FinishingEvent::KeepPressed,
        FinishingEvent::RemovePressed,
        FinishingEvent::QuestionStood,
        FinishingEvent::ContinuePressed,
        FinishingEvent::Node(NodeFormEvent::Submitted(NodeEntry::typed(
            OTHER_NODE.to_owned(),
        ))),
    ]
}

/// Every answer of the backend the finishing stage can get.
fn answers() -> Vec<FinishingEvent> {
    vec![
        FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly)),
        FinishingEvent::ProfileCreated(Err(CreateFault::Unclassified)),
        FinishingEvent::Published(Ok(())),
        FinishingEvent::Published(Err(PublishFailure {
            fault: PublishFault::Unreachable,
            left: AfterPublish::CanPublish,
        })),
        FinishingEvent::SentAgain(Ok(Tier::PasswordOnly)),
        FinishingEvent::SentAgain(Err(SendAgainFault::NeverSigned)),
        FinishingEvent::Removed(Ok(())),
        FinishingEvent::Removed(Err(Leftover::Account)),
        FinishingEvent::SessionOpened(Ok(account_number(NUMBER))),
        FinishingEvent::SessionOpened(Err(SessionFault::Unclassified)),
        FinishingEvent::Node(NodeFormEvent::Reached(Ok(reached_node(OTHER_NODE)))),
        FinishingEvent::Node(NodeFormEvent::Reached(Err(NodeRefusal::Malformed))),
    ]
}

/// `true` when the busy state `state` waits for `event`.
const fn waits_for(state: &Finishing, event: &FinishingEvent) -> bool {
    matches!(
        (state, event),
        (Finishing::Creating, FinishingEvent::ProfileCreated(_))
            | (Finishing::Publishing, FinishingEvent::Published(_))
            | (
                Finishing::Opening | Finishing::OpeningSent,
                FinishingEvent::SessionOpened(_)
            )
            | (Finishing::SendingAgain { .. }, FinishingEvent::SentAgain(_))
            | (Finishing::Removing, FinishingEvent::Removed(_))
    )
}

#[test]
fn a_made_profile_keeps_its_protection_and_is_published_on_the_node() {
    for tier in [Tier::SystemLogin, Tier::PasswordOnly, Tier::Unrecognised] {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Ok(tier))),
        );
        assert_eq!(effect, Effect::Publish(node_address(NODE)));
        assert_eq!(flow.stage(), &at(Finishing::Publishing));
        assert_eq!(flow.session().tier(), Some(tier));
    }
}

#[test]
fn a_made_profile_without_a_node_asks_for_an_address_and_publishes_nowhere() {
    let mut flow = flow(at(Finishing::Creating));
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(PublishFault::AddressRefused, "", None)
    );
}

#[test]
fn every_fault_of_the_creation_is_its_own_state() {
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        // A fault no new seed gets past ends the setup: the backend drops
        // the password at once, not when the program ends.
        let expected = if can_start_again(fault) {
            Effect::None
        } else {
            Effect::CancelSetup
        };
        assert_eq!(effect, expected, "{fault:?}");
        assert_eq!(flow.stage(), &create_failed(fault, false));
        assert_eq!(flow.session().tier(), None);
    }
}

#[test]
fn a_creation_without_memory_goes_back_to_the_password_step_and_drops_the_password() {
    for (fault, notice) in MEMORY_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        // The backend drops the password at once: Retry asks for it again.
        assert_eq!(effect, Effect::CancelSetup, "{fault:?}");
        assert_eq!(
            flow.stage(),
            &Stage::Protect(Protect::Editing(ProtectForm {
                notice: Some(notice),
                reveal: Reveal {
                    password: false,
                    repeat: false,
                },
                dialog: false,
            })),
            "{fault:?}"
        );
        // The seed of the attempt is used up; the node stays; no tier was set.
        assert_eq!(
            flow.session(),
            &with_node().seed_history_set(SeedHistory::Discarded),
            "{fault:?}"
        );
    }
}

#[test]
fn the_password_is_kept_only_after_a_fault_that_a_new_seed_can_get_past() {
    let kept = [
        CreateFault::NotConfirmed,
        CreateFault::ProfileOpenElsewhere,
        CreateFault::KeyStoreTemporary,
        CreateFault::Unclassified,
    ];
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(at(Finishing::Creating), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::ProfileCreated(Err(fault))),
        );
        assert_eq!(effect == Effect::None, kept.contains(&fault), "{fault:?}");
        assert_eq!(
            effect == Effect::CancelSetup,
            !kept.contains(&fault),
            "{fault:?}"
        );
    }
}

#[test]
fn the_way_back_to_the_start_follows_only_a_fault_that_ends_the_setup() {
    for fault in CREATE_FAULTS {
        let chosen = with_node().lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer);
        let mut flow = flow_with(create_failed(fault, false), chosen);
        let event = Event::Finishing(FinishingEvent::BackToStartPressed);
        if can_start_again(fault) {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected, "{fault:?}");
        } else {
            // The stop of the setup: the backend drops what it holds, the
            // node stays, and the next gate says that the seed is gone.
            assert_eq!(moved(&mut flow, event), Effect::CancelSetup, "{fault:?}");
            assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
            assert_eq!(
                flow.session(),
                &with_node().seed_history_set(SeedHistory::Discarded)
            );
        }
    }
}

#[test]
fn every_failed_creation_has_a_way_on() {
    // No state of a failed creation is a dead end: a new seed, or the start.
    for fault in CREATE_FAULTS {
        let ways = [
            FinishingEvent::NewSeedPressed,
            FinishingEvent::BackToStartPressed,
        ]
        .into_iter()
        .filter(|way| {
            let mut flow = flow_with(create_failed(fault, false), with_node());
            matches!(
                flow.apply(Event::Finishing(way.clone())),
                crate::model::first_run::Outcome::Moved(_)
            )
        })
        .count();
        assert_eq!(ways, 1, "{fault:?}");
    }
}

#[test]
fn a_press_waits_while_the_backend_works() {
    for state in [
        Finishing::Creating,
        Finishing::Publishing,
        Finishing::Opening,
    ] {
        for press in person_events() {
            let mut flow = flow_with(at(state.clone()), with_node());
            assert_eq!(refused(&mut flow, Event::Finishing(press)), Refusal::Busy);
        }
    }
}

#[test]
fn a_busy_state_takes_only_the_answer_it_waits_for() {
    for state in [
        Finishing::Creating,
        Finishing::Publishing,
        Finishing::Opening,
    ] {
        for answer in answers() {
            if waits_for(&state, &answer) {
                continue;
            }
            let mut flow = flow_with(at(state.clone()), with_node());
            assert_eq!(
                refused(&mut flow, Event::Finishing(answer)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn a_published_account_is_opened() {
    let mut flow = flow_with(at(Finishing::Publishing), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Published(Ok(()))),
    );
    assert_eq!(effect, Effect::OpenSession);
    assert_eq!(flow.stage(), &at(Finishing::Opening));
}

#[test]
fn a_failed_publication_goes_on_from_what_the_disk_holds() {
    for fault in PUBLISH_FAULTS {
        let cases = [
            // The address that was used, to try again or to change.
            (
                AfterPublish::CanPublish,
                node_fault(fault, NODE, None),
                Effect::None,
            ),
            (
                AfterPublish::Unfinished(left_not_confirmed()),
                not_confirmed(Some(fault), None),
                Effect::None,
            ),
            (
                AfterPublish::Unfinished(Unfinished::NeverSigned),
                at(Finishing::NeverSigned),
                Effect::None,
            ),
            // The node had confirmed it: the account is opened.
            (
                AfterPublish::Confirmed,
                at(Finishing::OpeningSent),
                Effect::OpenSession,
            ),
            // Nobody knows: the gate reads the folder again.
            (
                AfterPublish::NotRead(UnlockFault::Damaged),
                unlock_gate(UnlockState::Damaged),
                Effect::None,
            ),
            (
                AfterPublish::NotRead(UnlockFault::Unclassified),
                unlock_gate(UnlockState::NotOpened(Why::NotKnown)),
                Effect::None,
            ),
        ];
        for (left, stage, expected) in cases {
            let mut flow = flow_with(
                at(Finishing::Publishing),
                with_node().tier_set(Tier::SystemLogin),
            );
            let effect = moved(&mut flow, published_with(fault, left.clone()));
            assert_eq!(effect, expected, "{fault:?} {left:?}");
            assert_eq!(flow.stage(), &stage, "{fault:?} {left:?}");
        }
    }
}

#[test]
fn the_kept_records_go_out_on_the_press_only() {
    // The press sends them to the address of the screen.
    let mut flow = flow(not_confirmed(None, None));
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::SendAgainPressed)
        ),
        Effect::SendAgain(node_address(NODE))
    );
    assert_eq!(flow.stage(), &sending_to(NODE));
    // No other event of that screen sends anything.
    for event in person_events().into_iter().chain(answers()) {
        if event == FinishingEvent::SendAgainPressed {
            continue;
        }
        let mut flow = flow_with(not_confirmed(None, None), with_node());
        match flow.apply(Event::Finishing(event.clone())) {
            crate::model::first_run::Outcome::Moved(effect) => {
                if event == FinishingEvent::ClosePressed {
                    assert_eq!(effect, Effect::CloseApp);
                    assert_eq!(flow.stage(), &not_confirmed(None, None));
                    continue;
                }
                assert_eq!(event, FinishingEvent::OtherAddressPressed);
                assert_eq!(effect, Effect::None);
            }
            crate::model::first_run::Outcome::Refused(refusal) => {
                assert_ne!(event, FinishingEvent::ClosePressed);
                assert_eq!(refusal, Refusal::Unexpected, "{event:?}");
            }
        }
    }
}

#[test]
fn a_send_the_node_did_not_confirm_offers_both_ways_again_with_its_cause() {
    for fault in PUBLISH_FAULTS {
        let mut flow = flow(sending_to(NODE));
        let effect = moved(&mut flow, sent(Err(SendAgainFault::NotConfirmed(fault))));
        assert_eq!(effect, Effect::None, "no send by itself: {fault:?}");
        assert_eq!(flow.stage(), &not_confirmed(Some(fault), None), "{fault:?}");
    }
}

/// Checks that `stage` takes no answer and one press: nothing is sent, and the
/// close ends the app and leaves the stage as it is.
#[track_caller]
fn assert_offers_no_send(stage: &Stage) {
    for event in person_events().into_iter().chain(answers()) {
        let mut flow = flow_with(stage.clone(), with_node());
        let expected = if event == FinishingEvent::ClosePressed {
            Outcome::Moved(Effect::CloseApp)
        } else {
            Outcome::Refused(Refusal::Unexpected)
        };
        assert_eq!(
            flow.apply(Event::Finishing(event.clone())),
            expected,
            "{stage:?} {event:?}"
        );
        assert_eq!(flow.stage(), stage, "{event:?}");
    }
}

/// Checks that the answer `why` of a send leads to a screen that offers none.
#[track_caller]
fn assert_a_send_ends_for_good(why: Unsendable) {
    let mut flow = flow(sending_to(NODE));
    let effect = moved(&mut flow, sent(Err(SendAgainFault::Unsendable(why))));
    assert_eq!(effect, Effect::None, "nothing is removed: {why:?}");
    let stage = at(Finishing::Unsendable {
        why,
        node: node_address(NODE),
    });
    assert_eq!(flow.stage(), &stage, "{why:?}");
    assert_offers_no_send(&stage);
}

#[test]
fn a_removed_device_offers_no_send() {
    assert_a_send_ends_for_good(Unsendable::DeviceRemoved);
}

#[test]
fn records_that_cannot_be_sent_any_more_offer_no_send() {
    assert_a_send_ends_for_good(Unsendable::RecordsDoNotMatch);
    assert_a_send_ends_for_good(Unsendable::Damaged);
}

#[test]
fn a_never_signed_account_offers_no_send() {
    let mut flow = flow(sending_to(NODE));
    assert_eq!(
        moved(&mut flow, sent(Err(SendAgainFault::NeverSigned))),
        Effect::None
    );
    assert_eq!(flow.stage(), &at(Finishing::NeverSigned));
    // One press asks a question and removes nothing; the other one closes.
    for event in person_events().into_iter().chain(answers()) {
        let mut flow = flow_with(at(Finishing::NeverSigned), with_node());
        let expected = if event == FinishingEvent::NewAccountPressed {
            Outcome::Moved(Effect::None)
        } else if event == FinishingEvent::ClosePressed {
            Outcome::Moved(Effect::CloseApp)
        } else {
            Outcome::Refused(Refusal::Unexpected)
        };
        assert_eq!(
            flow.apply(Event::Finishing(event.clone())),
            expected,
            "{event:?}"
        );
        if event == FinishingEvent::ClosePressed {
            assert_eq!(flow.stage(), &at(Finishing::NeverSigned));
        }
    }
}

/// Everything a removal can leave.
const LEFTOVERS: [Leftover; 6] = [
    Leftover::Account,
    Leftover::KeyFile,
    Leftover::KeyStore(LeftBehind::KeyStoreEntry),
    Leftover::KeyStore(LeftBehind::KeyStoreNote),
    Leftover::KeyStore(LeftBehind::DamagedNote),
    Leftover::NotRead,
];

#[test]
fn only_the_confirmed_answer_removes_the_account_that_was_never_signed() {
    let mut flow = flow_with(at(Finishing::NeverSigned), with_node());
    let ask = || Event::Finishing(FinishingEvent::NewAccountPressed);
    assert_eq!(moved(&mut flow, ask()), Effect::None);
    assert_eq!(flow.stage(), &asking(true));
    // "Keep it" shows the account again, as it was.
    assert_eq!(
        moved(&mut flow, Event::Finishing(FinishingEvent::KeepPressed)),
        Effect::None
    );
    assert_eq!(flow.stage(), &at(Finishing::NeverSigned));
    // The answer that removes does nothing until the question stood: the
    // second press of a double click on the offer can land on it.
    for waiting in [true, false] {
        for event in person_events().into_iter().chain(answers()) {
            let mut asked = flow_with(asking(waiting), with_node());
            let (expected, stage) = if event == FinishingEvent::KeepPressed {
                (Outcome::Moved(Effect::None), at(Finishing::NeverSigned))
            } else if waiting && event == FinishingEvent::QuestionStood {
                (Outcome::Moved(Effect::None), asking(false))
            } else if !waiting && event == FinishingEvent::RemovePressed {
                (
                    Outcome::Moved(Effect::RemoveUnfinished),
                    at(Finishing::Removing),
                )
            } else {
                (Outcome::Refused(Refusal::Unexpected), asking(waiting))
            };
            let outcome = asked.apply(Event::Finishing(event.clone()));
            assert_eq!(outcome, expected, "{waiting} {event:?}");
            assert_eq!(asked.stage(), &stage, "{waiting} {event:?}");
        }
    }
}

/// The question about the removal, just drawn or not.
fn asking(waiting: bool) -> Stage {
    at(Finishing::AskingToRemove { waiting })
}

#[test]
fn after_the_removal_a_new_account_starts_at_the_node_step_with_nothing_of_the_attempt() {
    let attempt = with_node()
        .tier_set(Tier::SystemLogin)
        .lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
        .seed_history_set(SeedHistory::Discarded);
    let mut flow = flow_with(at(Finishing::Removing), attempt);
    let effect = moved(&mut flow, Event::Finishing(FinishingEvent::Removed(Ok(()))));
    assert_eq!(effect, Effect::None);
    // The address stays in the field. No word is said about earlier notes.
    assert_eq!(flow.stage(), &first_step());
    assert_eq!(flow.session(), &with_node());
}

/// The first step of a new account, with the node of the session in its field.
fn first_step() -> Stage {
    Stage::Node(NodeStep {
        form: node_form(NODE, None),
        purpose: NodeFor::NewAccount,
    })
}

#[test]
fn what_the_folder_still_holds_decides_the_way_on() {
    for left in LEFTOVERS {
        let mut flow = flow_with(
            at(Finishing::Removing),
            with_node().tier_set(Tier::SystemLogin),
        );
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Removed(Err(left))),
        );
        assert_eq!(effect, Effect::None, "{left:?}");
        assert_eq!(flow.stage(), &at(Finishing::NotAllRemoved(left)));
        let go_on = Event::Finishing(FinishingEvent::ContinuePressed);
        let close = Event::Finishing(FinishingEvent::ClosePressed);
        // An account that is still there is opened with its password; one that
        // is gone makes room for a new one, unless what is left is in the way.
        let expected = match left {
            Leftover::Account => Some(unlock_gate(UnlockState::Form { problem: None })),
            Leftover::KeyStore(LeftBehind::KeyStoreEntry | LeftBehind::KeyStoreNote) => {
                Some(first_step())
            }
            Leftover::KeyFile | Leftover::KeyStore(LeftBehind::DamagedNote) | Leftover::NotRead => {
                None
            }
        };
        assert_eq!(way_on(left) == WayOn::Nowhere, expected.is_none());
        if let Some(stage) = expected {
            assert_eq!(refused(&mut flow, close), Refusal::Unexpected, "{left:?}");
            assert_eq!(moved(&mut flow, go_on), Effect::None, "{left:?}");
            assert_eq!(flow.stage(), &stage, "{left:?}");
            assert_eq!(flow.session().seed_history(), SeedHistory::First);
        } else {
            assert_eq!(refused(&mut flow, go_on), Refusal::Unexpected, "{left:?}");
            assert_eq!(moved(&mut flow, close), Effect::CloseApp, "{left:?}");
            assert_eq!(flow.stage(), &at(Finishing::NotAllRemoved(left)));
        }
    }
}

#[test]
fn an_account_the_backend_no_longer_holds_asks_for_the_password_again() {
    let mut flow = flow_with(sending_to(NODE), with_node().tier_set(Tier::SystemLogin));
    assert_eq!(
        moved(&mut flow, sent(Err(SendAgainFault::Closed))),
        Effect::None
    );
    assert_eq!(
        flow.stage(),
        &unlock_gate(UnlockState::Form { problem: None })
    );
    assert_eq!(flow.session().node(), None);
}

#[test]
fn a_confirmed_account_is_opened_and_keeps_the_node_it_was_sent_to() {
    // After a restart the session knows no node: the one that confirmed the
    // account is the one the names and the app use.
    let mut flow = flow(sending_to(OTHER_NODE));
    assert_eq!(
        moved(&mut flow, sent(Ok(Tier::SystemLogin))),
        Effect::OpenSession
    );
    assert_eq!(flow.stage(), &at(Finishing::OpeningSent));
    assert_eq!(flow.session().tier(), Some(Tier::SystemLogin));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
    moved(
        &mut flow,
        Event::Finishing(FinishingEvent::SessionOpened(Ok(account_number(NUMBER)))),
    );
    assert!(matches!(flow.stage(), Stage::Names(_)));
}

#[test]
fn a_confirmed_account_that_does_not_open_asks_for_the_password_and_says_why() {
    for fault in SESSION_FAULTS {
        let mut flow = flow_with(
            at(Finishing::OpeningSent),
            with_node().tier_set(Tier::SystemLogin),
        );
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::SessionOpened(Err(fault))),
        );
        assert_eq!(effect, Effect::None, "{fault:?}");
        assert_eq!(flow.stage(), &unlock_gate(UnlockState::FormAfterSend));
    }
}

#[test]
fn another_address_of_the_same_node_is_checked_shown_saved_and_then_sent_to() {
    // The node every test answer proves, at two addresses.
    let kept = format!("/ip4/127.0.0.1/tcp/1/p2p/{PLANTED_NODE_ID}");
    let moved_node = format!("/ip4/127.0.0.1/tcp/9/p2p/{PLANTED_NODE_ID}");
    let state = |form| {
        at(Finishing::NotConfirmed {
            fault: Some(PublishFault::Unreachable),
            node: node_address(&kept),
            form,
        })
    };
    let mut flow = flow(state(None));
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::OtherAddressPressed)
        ),
        Effect::None
    );
    // The field starts with the address of the kept records.
    assert_eq!(flow.stage(), &state(Some(node_form(&kept, None))));
    let typed = NodeEntry::typed(moved_node.clone());
    assert_eq!(
        moved(&mut flow, on_form(NodeFormEvent::Submitted(typed.clone()))),
        Effect::CheckNode(NodeSite::Retry, typed)
    );
    assert_eq!(
        moved(
            &mut flow,
            on_form(NodeFormEvent::Reached(Ok(reached_node(&moved_node))))
        ),
        Effect::None
    );
    assert_eq!(
        moved(&mut flow, on_form(NodeFormEvent::UsePressed)),
        Effect::SaveNode(NodeSite::Retry, reached_node(&moved_node))
    );
    assert_eq!(
        moved(&mut flow, on_form(NodeFormEvent::Saved(Ok(())))),
        Effect::SendAgain(node_address(&moved_node))
    );
    assert_eq!(flow.stage(), &sending_to(&moved_node));
}

#[test]
fn another_node_is_refused_on_the_form_before_anything_is_saved() {
    let checking = NodeForm {
        entry: NodeEntry::typed(OTHER_NODE.to_owned()),
        phase: NodePhase::Checking,
    };
    let mut flow = flow(not_confirmed(None, Some(checking)));
    assert_eq!(
        moved(
            &mut flow,
            on_form(NodeFormEvent::Reached(Ok(reached_node(OTHER_NODE))))
        ),
        Effect::None
    );
    let refused_form = node_form(OTHER_NODE, Some(NodeRefusal::IdChanged));
    assert_eq!(flow.stage(), &not_confirmed(None, Some(refused_form)));
    // There is no node on the form to use.
    assert_eq!(
        refused(&mut flow, on_form(NodeFormEvent::UsePressed)),
        Refusal::Unexpected
    );
}

#[test]
fn back_from_the_other_address_shows_the_account_again_and_waits_for_a_check() {
    let back = || Event::Finishing(FinishingEvent::AddressBackPressed);
    let form = |phase| NodeForm {
        entry: NodeEntry::typed(NODE.to_owned()),
        phase,
    };
    let fault = Some(PublishFault::Refused);
    for phase in [
        NodePhase::Typing { problem: None },
        NodePhase::Reached(reached_node(NODE)),
    ] {
        let mut flow = flow(not_confirmed(fault, Some(form(phase))));
        assert_eq!(moved(&mut flow, back()), Effect::None);
        assert_eq!(flow.stage(), &not_confirmed(fault, None));
    }
    for phase in [NodePhase::Checking, NodePhase::Saving(reached_node(NODE))] {
        let mut flow = flow(not_confirmed(fault, Some(form(phase))));
        assert_eq!(refused(&mut flow, back()), Refusal::Busy);
    }
}

#[test]
fn an_unreachable_node_before_signing_offers_this_node_and_another() {
    let mut flow = flow_with(at(Finishing::Publishing), with_node());
    let effect = moved(
        &mut flow,
        published_with(PublishFault::Unreachable, AfterPublish::CanPublish),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(PublishFault::Unreachable, NODE, None)
    );
    // This node again: the address the person was shown is checked first.
    let again = NodeEntry::typed(NODE.to_owned());
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                again.clone()
            )))
        ),
        Effect::CheckNode(NodeSite::Retry, again)
    );
    moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Reached(Ok(
            reached_node(NODE),
        )))),
    );
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::UsePressed))
        ),
        Effect::SaveNode(NodeSite::Retry, reached_node(NODE))
    );
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Saved(Ok(()))))
        ),
        Effect::Publish(node_address(NODE))
    );
    // Another node, from the stage the fault left.
    let mut flow = flow_with(
        node_fault(PublishFault::Unreachable, NODE, None),
        with_node(),
    );
    let other = NodeEntry::typed(OTHER_NODE.to_owned());
    assert_eq!(
        moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                other.clone()
            )))
        ),
        Effect::CheckNode(NodeSite::Retry, other)
    );
}

#[test]
fn an_opened_account_keeps_its_number_and_leads_to_the_names() {
    let mut flow = flow_with(at(Finishing::Opening), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::SessionOpened(Ok(account_number(NUMBER)))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Names(Names {
            phase: NamesPhase::Editing {
                fault: None,
                last: None,
            },
            published_name: None,
        })
    );
    assert_eq!(
        flow.session().account_number(),
        Some(&account_number(NUMBER))
    );
}

#[test]
fn every_fault_of_the_open_is_its_own_state() {
    for fault in SESSION_FAULTS {
        let mut flow = flow_with(at(Finishing::Opening), with_node());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::SessionOpened(Err(fault))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &at(Finishing::OpenFailed(fault)));
        assert_eq!(flow.session().account_number(), None);
    }
}

/// The unlock gate with its password form and no reason, as after a start.
fn password_form(tier: Option<Tier>) -> Stage {
    Stage::Unlock(Unlock::fresh(tier).at(UnlockState::Form { problem: None }))
}

#[test]
fn a_session_without_a_password_leads_to_the_unlock_and_never_to_try_again() {
    let session = with_node().tier_set(Tier::PasswordOnly);
    let gone = || {
        Event::Finishing(FinishingEvent::SessionOpened(Err(
            SessionFault::PasswordGone,
        )))
    };
    // Also after a send the gate does not say that the node confirmed the
    // account: the disk says that it is not finished.
    for waiting in [Finishing::Opening, Finishing::OpeningSent] {
        let mut flow = flow_with(at(waiting), session.clone());
        assert_eq!(moved(&mut flow, gone()), Effect::None);
        assert_eq!(flow.stage(), &password_form(Some(Tier::PasswordOnly)));
        assert_eq!(flow.session(), &Session::new());
    }
    // A key store that answers later is another matter: the password is kept.
    let mut flow = flow_with(at(Finishing::Opening), session);
    let fault = SessionFault::KeyStoreTemporary;
    let answer = Event::Finishing(FinishingEvent::SessionOpened(Err(fault)));
    assert_eq!(moved(&mut flow, answer), Effect::None);
    assert_eq!(flow.stage(), &at(Finishing::OpenFailed(fault)));
    let again = Event::Finishing(FinishingEvent::RetryPressed);
    assert_eq!(moved(&mut flow, again), Effect::OpenSession);
}

#[test]
fn a_new_seed_can_follow_only_a_fault_that_a_new_seed_can_get_past() {
    let can = [
        CreateFault::NotConfirmed,
        CreateFault::ProfileOpenElsewhere,
        CreateFault::KeyStoreTemporary,
        CreateFault::Unclassified,
    ];
    for fault in CREATE_FAULTS {
        assert_eq!(can_start_again(fault), can.contains(&fault));
        let mut flow = flow_with(create_failed(fault, false), with_node());
        let event = Event::Finishing(FinishingEvent::NewSeedPressed);
        if can_start_again(fault) {
            // The seed of the failed attempt is used up: the gate says so.
            assert_eq!(moved(&mut flow, event), Effect::DiscardSeed);
            assert_eq!(
                flow.stage(),
                &Stage::SeedGate(SeedGate::Idle { fault: None })
            );
            assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
        } else {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_failed_creation_is_never_tried_again_with_the_same_seed() {
    for fault in CREATE_FAULTS {
        for dialog in [false, true] {
            let mut flow = flow_with(create_failed(fault, dialog), with_node());
            assert_eq!(
                refused(&mut flow, Event::Finishing(FinishingEvent::RetryPressed)),
                Refusal::Unexpected
            );
        }
    }
}

#[test]
fn the_lower_level_is_offered_only_after_a_key_store_that_cannot_answer() {
    for fault in CREATE_FAULTS {
        let mut flow = flow_with(create_failed(fault, false), with_node());
        let event = Event::Finishing(FinishingEvent::LowerTierAsked);
        if fault == CreateFault::KeyStoreTemporary {
            assert_eq!(moved(&mut flow, event), Effect::None);
            assert_eq!(flow.stage(), &create_failed(fault, true));
        } else {
            assert_eq!(refused(&mut flow, event), Refusal::Unexpected);
        }
        assert_eq!(
            flow.session().lower_tier(),
            LowerTierChoice::FollowSelection
        );
    }
}

#[test]
fn the_question_takes_only_its_two_answers_and_only_while_open() {
    let fault = CreateFault::KeyStoreTemporary;
    for answer in [
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
    ] {
        let mut closed = flow_with(create_failed(fault, false), with_node());
        assert_eq!(
            refused(&mut closed, Event::Finishing(answer)),
            Refusal::Unexpected
        );
    }
    for other in [
        FinishingEvent::LowerTierAsked,
        FinishingEvent::NewSeedPressed,
        FinishingEvent::BackToStartPressed,
    ] {
        let mut open = flow_with(create_failed(fault, true), with_node());
        assert_eq!(
            refused(&mut open, Event::Finishing(other)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn cancelling_the_question_closes_it_and_chooses_nothing() {
    let fault = CreateFault::KeyStoreTemporary;
    let mut flow = flow_with(create_failed(fault, true), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::LowerTierCancelled),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &create_failed(fault, false));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
}

#[test]
fn confirming_the_question_chooses_the_lower_level_for_the_next_seed() {
    let fault = CreateFault::KeyStoreTemporary;
    let mut flow = flow_with(create_failed(fault, true), with_node());
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::LowerTierConfirmed),
    );
    // Nothing is created with the seed that is used up.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &create_failed(fault, false));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
    assert_eq!(
        moved(&mut flow, Event::Finishing(FinishingEvent::NewSeedPressed)),
        Effect::DiscardSeed
    );
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

/// The password alone, chosen after a creation that the key store stopped, is
/// what the next try gets: the level that was offered before is gone, also when
/// that try ends for the lack of memory and the password is asked for again.
#[test]
fn a_password_only_chosen_after_a_failed_creation_drops_the_level_offered_before() {
    let mut flow = flow_with(
        create_failed(CreateFault::KeyStoreTemporary, false),
        with_node().offered_tier_set(Tier::SystemLogin),
    );
    for event in [
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::NewSeedPressed,
    ] {
        moved(&mut flow, Event::Finishing(event));
    }
    // The new seed was written down; its creation ends for the lack of memory.
    let mut again = flow_with(at(Finishing::Creating), flow.session().clone());
    let refused = FinishingEvent::ProfileCreated(Err(CreateFault::AllocFailed));
    moved(&mut again, Event::Finishing(refused));
    assert!(matches!(again.stage(), Stage::Protect(_)));
    assert_eq!(again.session().offered_tier(), None);
}

#[test]
fn a_failed_creation_takes_no_answer_and_no_address() {
    let mut events = answers();
    events.push(FinishingEvent::Node(NodeFormEvent::Submitted(
        NodeEntry::typed(OTHER_NODE.to_owned()),
    )));
    for event in events {
        let mut flow = flow_with(create_failed(CreateFault::Unclassified, false), with_node());
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn an_address_typed_after_a_failed_publication_is_checked_first() {
    for fault in PUBLISH_FAULTS {
        let mut flow = flow_with(
            node_fault(fault, NODE, Some(NodeRefusal::Malformed)),
            with_node(),
        );
        let typed = NodeEntry::typed(OTHER_NODE.to_owned());
        let effect = moved(
            &mut flow,
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::Submitted(
                typed.clone(),
            ))),
        );
        assert_eq!(effect, Effect::CheckNode(NodeSite::Retry, typed));
        assert_eq!(
            flow.stage(),
            &at(Finishing::NodeFault {
                fault,
                form: NodeForm {
                    entry: NodeEntry::typed(OTHER_NODE.to_owned()),
                    phase: NodePhase::Checking,
                },
            })
        );
        // The session keeps the old node until the new one is accepted.
        assert_eq!(flow.session().node(), Some(&node_address(NODE)));
    }
}

#[test]
fn a_saved_node_replaces_the_node_and_the_account_is_published_there() {
    let mut flow = flow_with(
        at(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: NodeForm {
                entry: NodeEntry::typed(OTHER_NODE.to_owned()),
                phase: NodePhase::Saving(reached_node(OTHER_NODE)),
            },
        }),
        with_node(),
    );
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Saved(Ok(())))),
    );
    assert_eq!(effect, Effect::Publish(node_address(OTHER_NODE)));
    assert_eq!(flow.stage(), &at(Finishing::Publishing));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
}

#[test]
fn a_refused_address_stays_in_the_field_with_its_problem_and_the_fault() {
    let mut flow = flow_with(
        at(Finishing::NodeFault {
            fault: PublishFault::Refused,
            form: NodeForm {
                entry: NodeEntry::typed("not an address".to_owned()),
                phase: NodePhase::Checking,
            },
        }),
        with_node(),
    );
    let effect = moved(
        &mut flow,
        Event::Finishing(FinishingEvent::Node(NodeFormEvent::Reached(Err(
            NodeRefusal::Malformed,
        )))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &node_fault(
            PublishFault::Refused,
            "not an address",
            Some(NodeRefusal::Malformed)
        )
    );
    assert_eq!(flow.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_failed_publication_takes_only_an_address_and_its_check() {
    let events = [
        FinishingEvent::NewSeedPressed,
        FinishingEvent::RetryPressed,
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
        FinishingEvent::BackToStartPressed,
        FinishingEvent::ClosePressed,
        FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly)),
        FinishingEvent::Published(Ok(())),
        FinishingEvent::SessionOpened(Ok(account_number(NUMBER))),
    ];
    for event in events {
        let mut flow = flow_with(
            node_fault(PublishFault::Unreachable, NODE, None),
            with_node(),
        );
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn try_again_after_a_failed_open_opens_the_account_again() {
    for fault in SESSION_FAULTS {
        let mut flow = flow_with(at(Finishing::OpenFailed(fault)), with_node());
        let effect = moved(&mut flow, Event::Finishing(FinishingEvent::RetryPressed));
        assert_eq!(effect, Effect::OpenSession);
        assert_eq!(flow.stage(), &at(Finishing::Opening));
    }
}

#[test]
fn a_failed_open_takes_only_try_again() {
    let mut events = answers();
    events.extend(person_events());
    for event in events {
        if event == FinishingEvent::RetryPressed {
            continue;
        }
        let mut flow = flow_with(
            at(Finishing::OpenFailed(SessionFault::Unclassified)),
            with_node(),
        );
        assert_eq!(
            refused(&mut flow, Event::Finishing(event)),
            Refusal::Unexpected
        );
    }
}
