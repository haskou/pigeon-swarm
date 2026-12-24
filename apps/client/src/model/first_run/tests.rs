// SPDX-License-Identifier: AGPL-3.0-only
//! The state machine, transition by transition: one file per stage, then the
//! rules that hold for every stage and every event (`routing`), then the words
//! (`texts`).
//!
//! A test starts the flow at the state it names, hands it one event and reads
//! the stage, the session and the effect. Addresses, names and numbers here
//! are made by the tests; no test runs on a backend.

use super::{
    Effect, Event, FirstRun, NamesEntry, NodeEvent, NodeForm, NodeFormEvent, NodePhase, Outcome,
    ProtectForm, ProtectNotice, Refusal, Reveal, Session, Stage,
};
use crate::port::account_at::AccountAt;
use crate::port::chat::Findable;
use crate::port::doubles::{CHARACTER_SEVEN, account_number, node_address, reached_node};
use crate::port::first_run::{
    CreateFault, DisplayName, MemorySize, NamesFault, NodeEntry, NodeRefusal, ProfileStart,
    ProtectRefusal, PublishFault, SeedFault, SessionFault, Tier, UsernameText,
};
use crate::port::username::{NodeFault, UsernameFault};

mod check;
mod device_state;
mod finishing;
mod folder;
mod give_up;
mod names;
mod new_folder;
mod node;
mod node_copy;
mod notices;
mod protect;
mod restore;
mod routing;
mod seed;
mod texts;
mod unlock;
mod welcome;

/// A node address of a test.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test";
/// A second node address of a test.
const OTHER_NODE: &str = "/ip4/127.0.0.1/tcp/2/p2p/other-node-of-a-test";
/// An account number of a test.
const NUMBER: &str = "1111 2222 3333 4444";

/// Every answer of the start check.
const PROFILE_STARTS: [ProfileStart; 9] = [
    ProfileStart::Fresh,
    ProfileStart::ProfileExists { tier: None },
    ProfileStart::ProfileExists {
        tier: Some(Tier::SystemLogin),
    },
    ProfileStart::KeyFileAlone,
    ProfileStart::UnusableKeyFile,
    ProfileStart::DatabaseAlone,
    ProfileStart::TargetRefused,
    ProfileStart::FolderMissing,
    ProfileStart::Unclassified,
];

/// Every refusal of the password step.
const PROTECT_REFUSALS: [ProtectRefusal; 11] = [
    ProtectRefusal::ProfileExists,
    ProtectRefusal::ProfileOpenElsewhere,
    ProtectRefusal::TargetRefused,
    ProtectRefusal::KeyStoreTemporary,
    ProtectRefusal::KeyStoreLost,
    ProtectRefusal::MemoryShort {
        needed: MemorySize::bytes(1_500_000_000),
        available: MemorySize::bytes(250_000_000),
    },
    ProtectRefusal::AllocFailed,
    ProtectRefusal::PasswordTooShort,
    ProtectRefusal::PasswordCharacter(CHARACTER_SEVEN),
    ProtectRefusal::PasswordRefused,
    ProtectRefusal::Unclassified,
];

/// The faults of the creation that lead back to the password step, each with
/// the notice that step shows: they are no state of the finishing stage.
const MEMORY_FAULTS: [(CreateFault, ProtectNotice); 2] = [
    (
        CreateFault::MemoryShort {
            needed: MemorySize::bytes(1_500_000_000),
            available: MemorySize::bytes(250_000_000),
        },
        ProtectNotice::Refused(ProtectRefusal::MemoryShort {
            needed: MemorySize::bytes(1_500_000_000),
            available: MemorySize::bytes(250_000_000),
        }),
    ),
    (
        CreateFault::AllocFailed,
        ProtectNotice::Refused(ProtectRefusal::AllocFailed),
    ),
];

/// Every fault of the seed step.
const SEED_FAULTS: [SeedFault; 4] = [
    SeedFault::CouldNotMake,
    SeedFault::AlreadyShown,
    SeedFault::NotShown,
    SeedFault::NoSeed,
];

/// Every fault of the creation.
const CREATE_FAULTS: [CreateFault; 8] = [
    CreateFault::NotConfirmed,
    CreateFault::ProfileExists,
    CreateFault::ProfileOpenElsewhere,
    CreateFault::TargetRefused,
    CreateFault::IncompleteCreation,
    CreateFault::KeyStoreTemporary,
    CreateFault::KeyStoreLost,
    CreateFault::Unclassified,
];

/// Every fault of the publication.
const PUBLISH_FAULTS: [PublishFault; 7] = [
    PublishFault::RegistrationClosed,
    PublishFault::NodeFull,
    PublishFault::AddressRefused,
    PublishFault::Unreachable,
    PublishFault::Refused,
    PublishFault::NotServedBack,
    PublishFault::Unclassified,
];

/// Every fault of the open that a screen shows: [`SessionFault::PasswordGone`]
/// leads to the unlock gate.
const SESSION_FAULTS: [SessionFault; 2] =
    [SessionFault::KeyStoreTemporary, SessionFault::Unclassified];

/// Every fault of the names.
const NAMES_FAULTS: [NamesFault; 9] = [
    NamesFault::DisplayNameRefused,
    NamesFault::Username(UsernameFault::Character),
    NamesFault::Username(UsernameFault::TooSoon { hours: 7 }),
    NamesFault::Username(UsernameFault::Node(NodeFault::KeyFull)),
    NamesFault::Username(UsernameFault::Node(NodeFault::NotAdmitted)),
    NamesFault::Username(UsernameFault::Unreachable),
    NamesFault::Unreachable,
    NamesFault::Refused,
    NamesFault::Unclassified,
];

/// The flow at `stage`, with the session of a flow that starts.
fn flow(stage: Stage) -> FirstRun {
    FirstRun::at(stage, Session::new())
}

/// The flow at `stage` with `session`.
fn flow_with(stage: Stage, session: Session) -> FirstRun {
    FirstRun::at(stage, session)
}

/// A session whose node is [`NODE`].
fn with_node() -> Session {
    Session::new().node_set(node_address(NODE))
}

/// The node form with `text` in its field and `problem` under it.
fn node_form(text: &str, problem: Option<NodeRefusal>) -> NodeForm {
    NodeForm {
        entry: NodeEntry::typed(text.to_owned()),
        phase: NodePhase::Typing { problem },
    }
}

/// Takes the node at `text` through the node step: typed, reached, used and
/// saved. Gives the effect of the save.
#[track_caller]
fn take_node(flow: &mut FirstRun, text: &str) -> Effect {
    let node = |event| Event::Node(NodeEvent::Form(event));
    moved(
        flow,
        node(NodeFormEvent::Submitted(NodeEntry::typed(text.to_owned()))),
    );
    moved(flow, node(NodeFormEvent::Reached(Ok(reached_node(text)))));
    // The account of an unlock asks the node first; the others save it.
    if let Effect::AskAccount(_) = moved(flow, node(NodeFormEvent::UsePressed)) {
        let held = Event::Node(NodeEvent::AccountAsked(AccountAt::Held));
        assert!(matches!(moved(flow, held), Effect::SaveNode(..)));
    }
    moved(flow, node(NodeFormEvent::Saved(Ok(()))))
}

/// A session that holds everything the last screen shows.
fn full_session() -> Session {
    with_node()
        .tier_set(Tier::PasswordOnly)
        .account_number_set(account_number(NUMBER))
}

/// Hands `event` to `flow`, which must take it. Gives the effect.
#[track_caller]
fn moved(flow: &mut FirstRun, event: Event) -> Effect {
    match flow.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("the event was refused: {refusal:?}"),
    }
}

/// Hands `event` to `flow`, which must refuse it and keep its stage and its
/// session. Gives the refusal.
#[track_caller]
fn refused(flow: &mut FirstRun, event: Event) -> Refusal {
    let before = flow.clone();
    match flow.apply(event) {
        Outcome::Refused(refusal) => {
            assert_eq!(flow.stage(), before.stage());
            assert_eq!(flow.session(), before.session());
            refusal
        }
        Outcome::Moved(effect) => panic!("the event was taken: {effect:?}"),
    }
}

/// The password form that shows `notice`, both fields masked, no question.
fn form(notice: Option<ProtectNotice>) -> ProtectForm {
    ProtectForm {
        notice,
        reveal: Reveal {
            password: false,
            repeat: false,
        },
        dialog: false,
    }
}

/// What a person typed on the names form.
fn names_entry(display_name: &str, username: &str, findable: Findable) -> NamesEntry {
    NamesEntry {
        display_name: DisplayName::typed(display_name.to_owned()),
        username: UsernameText::typed(username.to_owned()),
        findable,
    }
}
