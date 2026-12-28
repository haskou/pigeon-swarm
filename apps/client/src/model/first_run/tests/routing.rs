// SPDX-License-Identifier: AGPL-3.0-only
//! The rules that hold at every stage, for every event.
//!
//! [`stages`] holds every stage in every sub-state and [`events`] every event
//! in every variant. Each test here hands every event to every stage.

use std::collections::BTreeSet;
use std::mem::discriminant;

use super::{NODE, NUMBER, OTHER_NODE, flow_with, form, full_session, names_entry, node_form};
use crate::model::first_run::unlock::Why;
use crate::model::first_run::{
    CameFrom, CheckEvent, CheckNotes, Event, Existing, ExistingEvent, Finishing, FinishingEvent,
    FirstRun, FolderEvent, FolderPage, GivingUp, MismatchEvent, MismatchStep, Names, NamesEvent,
    NamesPhase, NamesProgress, NodeCopyEvent, NodeEvent, NodeFor, NodeForm, NodeFormEvent,
    NodePhase, NodeStep, Outcome, Problem, Protect, ProtectEvent, ProtectForm, ProtectNotice,
    Ready, ReadyEvent, ReadyFor, ReadyPhase, Refusal, Restore, RestoreEvent, RevealField, SeedForm,
    SeedGate, SeedGateEvent, SeedShown, SeedShownEvent, Stage, Unlock, UnlockEvent, UnlockState,
    Welcome, WelcomeEvent,
};
use crate::model::removed::DeletionEvent;
use crate::model::shell::Op;
use crate::port::chat::Findable;
use crate::port::deletion::{LeftBehind, RemainsEnd, RemainsFault};
use crate::port::doubles::{account_number, group, node_address, reached_node};
use crate::port::first_run::OpenStop;
use crate::port::first_run::{
    AccountNode, AfterPublish, CreateFault, FindFault, GiveUpFault, GroupCheck, HeldAccount,
    Leftover, Lookup, LowerTierChoice, MemorySize, NamesFault, NodeEntry, NodeRefusal,
    OpenAppFault, ProfileStart, ProtectRefusal, PublishFailure, PublishFault, RemovedBecause,
    RestoreEnd, RestoreFailure, RestoreFault, RestoreLeft, SeedFault, SeedProblem, SendAgainFault,
    SessionFault, Tier, Unfinished, UnlockFault, Unlocked, Unsendable,
};
use crate::port::notices::Unread;
use crate::port::password::BrokenRule;
use crate::secret::{AnswerShape, PasswordVerdict};

/// The number of stages, and of event groups.
const GROUPS: usize = 13;

/// The place of the group of `stage`. Every stage is named: a new one does not
/// compile until it has a place and a sample in [`stages`].
const fn group_of_stage(stage: &Stage) -> usize {
    match stage {
        Stage::Welcome(_) => 0,
        Stage::ExistingAccount(_) => 1,
        Stage::Node(_) => 2,
        Stage::Protect(_) => 3,
        Stage::SeedGate(_) => 4,
        Stage::SeedShown(_) => 5,
        Stage::CheckNotes(_) => 6,
        Stage::Mismatch(_) => 7,
        Stage::Finishing(_) => 8,
        Stage::Names(_) => 9,
        Stage::Ready(_) => 10,
        Stage::Unlock(_) => 11,
        Stage::Restore(_) => 12,
    }
}

/// The places of the stages that take `event`: one, but for the Copy button.
/// An event of the notices is for no stage: its tests are in `notices`.
const fn groups_of_event(event: &Event) -> &'static [usize] {
    match event {
        Event::Welcome(_) => &[0],
        Event::Existing(_) => &[1],
        Event::Node(_) => &[2],
        Event::Protect(_) => &[3],
        Event::SeedGate(_) => &[4],
        Event::SeedShown(_) => &[5],
        Event::Check(_) => &[6],
        Event::Mismatch(_) => &[7],
        Event::Finishing(_) => &[8],
        Event::Names(_) => &[9],
        Event::Ready(_) => &[10],
        Event::Unlock(_) => &[11],
        Event::Restore(_) => &[12],
        Event::NodeCopy(_) => &[2, 8],
        Event::Notices(_) => &[],
    }
}

/// The page `page` of a folder that takes no new account.
const fn folder(page: FolderPage) -> Stage {
    Stage::Welcome(Welcome::Folder(page))
}

/// The stages before the seed.
fn early_stages() -> Vec<Stage> {
    let cannot_answer = Some(ProtectNotice::Refused(ProtectRefusal::KeyStoreTemporary));
    vec![
        Stage::Welcome(Welcome::Idle),
        Stage::Welcome(Welcome::Starting),
        Stage::Welcome(Welcome::TargetRefused),
        Stage::Welcome(Welcome::Interrupted),
        folder(FolderPage::KeyFileAlone { waiting: true }),
        folder(FolderPage::KeyFileAlone { waiting: false }),
        folder(FolderPage::KeyFileKept),
        folder(FolderPage::Deleting),
        folder(FolderPage::Ended(RemainsEnd::OpenElsewhere)),
        folder(FolderPage::Ended(RemainsEnd::NotFinished)),
        folder(FolderPage::UnusableKeyFile),
        folder(FolderPage::DatabaseAlone),
        folder(FolderPage::NotRead),
        folder(FolderPage::Missing),
        Stage::ExistingAccount(Existing::Choosing),
        Stage::ExistingAccount(Existing::Looking),
        Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::NewAccount,
        }),
        Stage::Node(NodeStep {
            form: node_form(NODE, Some(NodeRefusal::Malformed)),
            purpose: NodeFor::OpenedAccount { unreadable: false },
        }),
        Stage::Node(NodeStep {
            form: NodeForm {
                entry: NodeEntry::typed(NODE.to_owned()),
                phase: NodePhase::Checking,
            },
            purpose: NodeFor::NewAccount,
        }),
        Stage::Node(NodeStep {
            form: NodeForm {
                entry: NodeEntry::typed(NODE.to_owned()),
                phase: NodePhase::Reached(reached_node(NODE)),
            },
            purpose: NodeFor::NewAccount,
        }),
        Stage::Node(NodeStep {
            form: NodeForm {
                entry: NodeEntry::typed(NODE.to_owned()),
                phase: NodePhase::Saving(reached_node(NODE)),
            },
            purpose: NodeFor::OpenedAccount { unreadable: false },
        }),
        Stage::Protect(Protect::Editing(form(None))),
        Stage::Protect(Protect::Editing(form(cannot_answer))),
        Stage::Protect(Protect::Editing(ProtectForm {
            dialog: true,
            ..form(cannot_answer)
        })),
        Stage::Protect(Protect::Reading),
        Stage::Protect(Protect::Checking),
    ]
}

/// The stages of the seed and its check.
fn seed_stages() -> Vec<Stage> {
    let (group, new_seed) = (group(3), false);
    vec![
        Stage::SeedGate(SeedGate::Idle { fault: None }),
        Stage::SeedGate(SeedGate::CancelAsked { fault: None }),
        Stage::SeedShown(SeedShown::Shown { group, new_seed }),
        Stage::SeedShown(SeedShown::CancelAsked { group, new_seed }),
        Stage::CheckNotes(CheckNotes {
            group,
            malformed: false,
            reveal: false,
            asked: false,
        }),
        Stage::Mismatch(MismatchStep::Shown),
        Stage::Mismatch(MismatchStep::CancelAsked),
    ]
}

/// The stages after a matched group.
fn late_stages() -> Vec<Stage> {
    let fault = CreateFault::KeyStoreTemporary;
    let entry = || names_entry("Sam Rivera", "sam", Findable::ByName);
    let publishing = |progress| {
        Stage::Names(Names {
            phase: NamesPhase::Publishing {
                progress,
                entry: entry(),
            },
            published_name: None,
        })
    };
    vec![
        Stage::Finishing(Finishing::Creating),
        Stage::Finishing(Finishing::Publishing),
        Stage::Finishing(Finishing::Opening),
        Stage::Finishing(Finishing::CreateFailed {
            fault,
            dialog: false,
        }),
        Stage::Finishing(Finishing::CreateFailed {
            fault,
            dialog: true,
        }),
        Stage::Finishing(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: node_form(NODE, None),
        }),
        not_confirmed(None),
        not_confirmed(Some(node_form(NODE, None))),
        not_confirmed(Some(NodeForm {
            entry: NodeEntry::typed(NODE.to_owned()),
            phase: NodePhase::Checking,
        })),
        Stage::Finishing(Finishing::SendingAgain {
            node: node_address(NODE),
        }),
        Stage::Finishing(Finishing::OpeningSent),
        Stage::Finishing(Finishing::Unsendable {
            why: Unsendable::DeviceRemoved,
            node: node_address(NODE),
        }),
        Stage::Finishing(Finishing::NeverSigned),
        Stage::Finishing(Finishing::AskingToRemove { waiting: true }),
        Stage::Finishing(Finishing::AskingToRemove { waiting: false }),
        Stage::Finishing(Finishing::Removing),
        Stage::Finishing(Finishing::NotAllRemoved(Leftover::KeyFile)),
        Stage::Finishing(Finishing::NotAllRemoved(Leftover::KeyStore(
            LeftBehind::KeyStoreEntry,
        ))),
        Stage::Finishing(Finishing::OpenFailed(SessionFault::Unclassified)),
        Stage::Names(Names {
            phase: NamesPhase::Editing {
                fault: None,
                last: None,
            },
            published_name: None,
        }),
        publishing(NamesProgress::DisplayName),
        publishing(NamesProgress::Username),
        ready(ReadyPhase::Shown),
        ready(ReadyPhase::Opening),
        ready(ReadyPhase::Failed(OpenAppFault::NotOpen)),
        ready(ReadyPhase::Failed(OpenAppFault::Unclassified)),
        ready(ReadyPhase::Opened),
    ]
}

/// An account its node did not confirm, with `form` open.
fn not_confirmed(form: Option<NodeForm>) -> Stage {
    Stage::Finishing(Finishing::NotConfirmed {
        fault: None,
        node: node_address(NODE),
        form,
    })
}

/// The last screen of [`full_session`], at `phase`.
fn ready(phase: ReadyPhase) -> Stage {
    Stage::Ready(Ready {
        node: node_address(NODE),
        tier: Tier::PasswordOnly,
        account_number: account_number(NUMBER),
        username: None,
        account: ReadyFor::NewAccount,
        phase,
    })
}

/// The memory amounts of a test: what the derivation needs and what is free.
const NEEDED: MemorySize = MemorySize::bytes(1_000_000_000);
const AVAILABLE: MemorySize = MemorySize::bytes(300_000_000);

/// Every state of the unlock gate.
pub(super) fn unlock_states() -> Vec<UnlockState> {
    vec![
        UnlockState::Form { problem: None },
        UnlockState::Form {
            problem: Some(Problem::WrongPassword),
        },
        UnlockState::Form {
            problem: Some(Problem::WrongPasswordAfterOneAttempt),
        },
        UnlockState::FormAfterSend,
        UnlockState::FormTryAnyway {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::Unlocking,
        UnlockState::UnlockingAnyway,
        UnlockState::Improving,
        UnlockState::ImprovingAnyway,
        UnlockState::Opening,
        UnlockState::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockState::AllocFailed,
        UnlockState::KeyStoreTemporary,
        UnlockState::AnotherKeyStore {
            old_store_gone: false,
        },
        UnlockState::AskingOldStoreGone,
        UnlockState::AnotherKeyStore {
            old_store_gone: true,
        },
        UnlockState::KeyStoreAdapterFault,
        UnlockState::KeyOfAnotherBuild,
        UnlockState::KeyLost,
        UnlockState::Damaged,
        UnlockState::OpenElsewhere,
        UnlockState::TargetRefused,
        UnlockState::NotOpened(Why::Stopped(OpenStop::Files)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::RecordMissing)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::SelfTest)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::NodeAddress)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::Session)),
        UnlockState::NotOpened(Why::Busy),
        UnlockState::NotOpened(Why::NotKnown),
        UnlockState::HandOverFailed(OpenAppFault::NotOpen),
        UnlockState::HandOverFailed(OpenAppFault::Unclassified),
        UnlockState::Opened,
        UnlockState::NotRead(Unread::State),
        UnlockState::ReadingAgain(Unread::State),
        UnlockState::NotRead(Unread::Notices),
        UnlockState::ReadingAgain(Unread::Notices),
        UnlockState::OpeningToRead,
        UnlockState::OpenedToRead,
    ]
}

/// Every stage of the unlock gate.
fn unlock_stages() -> Vec<Stage> {
    let mut all: Vec<Stage> = unlock_states()
        .into_iter()
        .map(|state| {
            Stage::Unlock(Unlock {
                tier: None,
                state,
                revealed: false,
            })
        })
        .collect();
    all.push(Stage::Unlock(Unlock {
        tier: Some(Tier::SystemLogin),
        state: UnlockState::Form { problem: None },
        revealed: true,
    }));
    all
}

/// Every event of the unlock gate.
pub(super) fn unlock_events() -> Vec<Event> {
    let unlocked = Unlocked {
        account_number: account_number(NUMBER),
        tier: Tier::PasswordOnly,
        changes: Vec::new(),
        node: AccountNode::None { listed: None },
    };
    let held = HeldAccount {
        account_number: account_number(NUMBER),
        tier: Tier::PasswordOnly,
    };
    let faults = [
        UnlockFault::WrongPasswordOrFactor,
        UnlockFault::MemoryShort {
            needed: NEEDED,
            available: AVAILABLE,
        },
        UnlockFault::AllocFailed,
        UnlockFault::KeyStoreTemporary,
        UnlockFault::AnotherKeyStore,
        UnlockFault::KeyStoreAdapterFault,
        UnlockFault::KeyOfAnotherBuild,
        UnlockFault::KeyLost,
        UnlockFault::Damaged,
        UnlockFault::OpenElsewhere,
        UnlockFault::TargetRefused,
        UnlockFault::IncompleteCreation,
        UnlockFault::Stopped(OpenStop::Files),
        UnlockFault::Stopped(OpenStop::RecordMissing),
        UnlockFault::Stopped(OpenStop::SelfTest),
        UnlockFault::Stopped(OpenStop::NodeAddress),
        UnlockFault::Stopped(OpenStop::Session),
        UnlockFault::Busy,
        UnlockFault::Unclassified,
    ];
    let mut all = vec![
        UnlockEvent::Submitted,
        UnlockEvent::RevealToggled,
        UnlockEvent::RetryPressed,
        UnlockEvent::TryAnywayPressed,
        UnlockEvent::RaiseStarted,
        UnlockEvent::BackPressed,
        UnlockEvent::RestorePressed,
        UnlockEvent::LinkPressed,
        UnlockEvent::ClosePressed,
        UnlockEvent::OldStoreGonePressed,
        UnlockEvent::OldStoreGoneCancelled,
        UnlockEvent::OldStoreGoneConfirmed,
        UnlockEvent::Answered(Ok(unlocked)),
        UnlockEvent::FoundRemoved(held.clone(), Ok(Vec::new())),
        UnlockEvent::NotRead(held.clone(), Unread::State),
        UnlockEvent::NotRead(held, Unread::Notices),
        UnlockEvent::LockPressed,
        UnlockEvent::FoundUnfinished(
            Unfinished::NotConfirmed {
                node: node_address(NODE),
            },
            Tier::PasswordOnly,
        ),
        UnlockEvent::FoundUnfinished(Unfinished::NeverSigned, Tier::PasswordOnly),
        UnlockEvent::FoundStoppedRestore(None),
        UnlockEvent::AppOpened(Ok(())),
        UnlockEvent::AppOpened(Err(OpenAppFault::NotOpen)),
        UnlockEvent::AppOpened(Err(OpenAppFault::Unclassified)),
    ];
    all.extend(faults.map(|fault| UnlockEvent::Answered(Err(fault))));
    all.into_iter().map(Event::Unlock).collect()
}

/// Every stage of the restore, and the node step for another node of it.
fn restore_stages() -> Vec<Stage> {
    let number = || account_number(NUMBER);
    let form = |problem| {
        Stage::Restore(Restore::Form(SeedForm {
            problem,
            removed: None,
            revealed: false,
        }))
    };
    vec![
        form(None),
        form(Some(SeedProblem::TooShort)),
        Stage::Restore(Restore::Reading),
        Stage::Restore(Restore::Looking { number: number() }),
        Stage::Restore(Restore::Found { number: number() }),
        Stage::Restore(Restore::NoAccount { number: number() }),
        Stage::Restore(Restore::NodeProblem {
            number: number(),
            fault: FindFault::Unreachable,
        }),
        Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::Restore,
        }),
        Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::RestoreElsewhere { number: number() },
        }),
        Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::StoppedRestore,
        }),
        Stage::Restore(Restore::Stopped { listed: None }),
        Stage::Restore(Restore::Restoring),
        Stage::Restore(Restore::NewFolder {
            from: CameFrom::ExistingAccount,
        }),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::Unclassified,
            left: RestoreLeft::Kept,
        }),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::Unclassified,
            left: RestoreLeft::Nothing,
        }),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::ProfileExists,
            left: RestoreLeft::Nothing,
        }),
        Stage::Restore(Restore::OpeningSession),
        Stage::Restore(Restore::SessionFailed(SessionFault::Unclassified)),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::Stuck,
            left: RestoreLeft::Kept,
        }),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::DeviceRemoved,
            left: RestoreLeft::Kept,
        }),
        Stage::Restore(Restore::Failed {
            fault: RestoreFault::RemovalNotShown,
            left: RestoreLeft::Kept,
        }),
    ]
    .into_iter()
    .chain(super::give_up::every_state().map(|state| Stage::Restore(Restore::GiveUp(state))))
    .collect()
}

/// The events of the restore.
fn restore_events() -> Vec<Event> {
    [
        RestoreEvent::Submitted,
        RestoreEvent::RevealToggled,
        RestoreEvent::SeedRead(Ok(account_number(NUMBER))),
        RestoreEvent::SeedRead(Err(SeedProblem::Unclassified)),
        RestoreEvent::Looked(Ok(Lookup::Found)),
        RestoreEvent::Looked(Ok(Lookup::NoAccount)),
        RestoreEvent::Looked(Err(FindFault::Unclassified)),
        RestoreEvent::BackPressed,
        RestoreEvent::ConfirmPressed,
        RestoreEvent::TryAgainPressed,
        RestoreEvent::AnotherNodePressed,
        RestoreEvent::Ended(Ok(RestoreEnd::Restored(Tier::PasswordOnly))),
        RestoreEvent::Ended(Ok(RestoreEnd::Removed(RemovedBecause::KeyRevoked))),
        RestoreEvent::Ended(Err(RestoreFailure::UNKNOWN)),
        RestoreEvent::SessionOpened(Ok(account_number(NUMBER))),
        RestoreEvent::SessionOpened(Err(SessionFault::Unclassified)),
        RestoreEvent::FinishPressed,
        RestoreEvent::TypeAgainPressed,
        RestoreEvent::BackToStartPressed,
        RestoreEvent::NewFolderPressed,
        RestoreEvent::Ended(Ok(RestoreEnd::CanGiveUp(super::give_up::REMOVED))),
        RestoreEvent::GiveUp(DeletionEvent::OfferPressed),
        RestoreEvent::GiveUp(DeletionEvent::WaitOver),
        RestoreEvent::GiveUp(DeletionEvent::KeepPressed),
        RestoreEvent::GiveUp(DeletionEvent::RevealPressed),
        RestoreEvent::GiveUp(DeletionEvent::Confirmed { typed: false }),
        RestoreEvent::GiveUp(DeletionEvent::Confirmed { typed: true }),
        RestoreEvent::GiveUp(DeletionEvent::ContinuePressed),
        RestoreEvent::GiveUp(DeletionEvent::AgainPressed),
        RestoreEvent::GiveUp(DeletionEvent::ClosePressed),
        RestoreEvent::GaveUp(Ok(RestoreEnd::Removed(RemovedBecause::Deleted))),
        RestoreEvent::GaveUp(Err(GiveUpFault::Failed(RestoreFailure::UNKNOWN))),
    ]
    .map(Event::Restore)
    .into()
}

/// Every stage, in every sub-state.
pub(super) fn stages() -> Vec<Stage> {
    let mut all = early_stages();
    all.extend(seed_stages());
    all.extend(late_stages());
    all.extend(unlock_stages());
    all.extend(restore_stages());
    all
}

/// The events of the stages before the seed.
fn early_events() -> Vec<Event> {
    let typed = || NodeEntry::typed(OTHER_NODE.to_owned());
    let mut all = vec![
        Event::Welcome(WelcomeEvent::CreatePressed),
        Event::Welcome(WelcomeEvent::ExistingPressed),
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh)),
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::ProfileExists {
            tier: None,
        })),
        Event::Welcome(WelcomeEvent::Launched),
        Event::Existing(ExistingEvent::BackPressed),
        Event::Existing(ExistingEvent::LinkPressed),
        Event::Existing(ExistingEvent::RestorePressed),
        Event::Existing(ExistingEvent::FolderChecked(ProfileStart::Fresh)),
        Event::Node(NodeEvent::BackPressed),
        Event::Node(NodeEvent::FolderTaken(ProfileStart::ProfileExists {
            tier: None,
        })),
        Event::Node(NodeEvent::Form(NodeFormEvent::Submitted(typed()))),
        Event::Node(NodeEvent::Form(NodeFormEvent::Reached(Ok(reached_node(
            OTHER_NODE,
        ))))),
        Event::Node(NodeEvent::Form(NodeFormEvent::Reached(Err(
            NodeRefusal::Malformed,
        )))),
        Event::Node(NodeEvent::Form(NodeFormEvent::UsePressed)),
        Event::Node(NodeEvent::Form(NodeFormEvent::Saved(Ok(())))),
        Event::Node(NodeEvent::Form(NodeFormEvent::Saved(Err(
            NodeRefusal::NotSaved,
        )))),
    ];
    all.extend(
        [
            FolderEvent::QuestionStood,
            FolderEvent::KeepPressed,
            FolderEvent::DeletePressed,
            FolderEvent::Deleted(Ok(())),
            FolderEvent::Deleted(Err(RemainsFault::NotAlone)),
            FolderEvent::Deleted(Err(RemainsFault::Ended(RemainsEnd::NotFinished))),
            FolderEvent::ReadAgainPressed,
            FolderEvent::NewFolderPressed,
            FolderEvent::ClosePressed,
        ]
        .map(|event| Event::Welcome(WelcomeEvent::Folder(event))),
    );
    all.extend(
        [
            ProtectEvent::BackPressed,
            ProtectEvent::RevealToggled(RevealField::Password),
            ProtectEvent::RevealToggled(RevealField::Repeat),
            ProtectEvent::Submitted(PasswordVerdict::Ready),
            ProtectEvent::Submitted(PasswordVerdict::EdgeSpace),
            ProtectEvent::Submitted(PasswordVerdict::Mismatch),
            ProtectEvent::Submitted(PasswordVerdict::Breaks(BrokenRule::TooShort)),
            ProtectEvent::PasswordSet(Ok(())),
            ProtectEvent::PasswordSet(Err(ProtectRefusal::KeyStoreTemporary)),
            ProtectEvent::LowerTierAsked,
            ProtectEvent::LowerTierConfirmed,
            ProtectEvent::LowerTierCancelled,
        ]
        .map(Event::Protect),
    );
    all
}

/// The events of the seed and its check.
fn seed_events() -> Vec<Event> {
    let mut all = vec![
        Event::SeedGate(SeedGateEvent::ShowPressed),
        Event::SeedGate(SeedGateEvent::Revealed(Ok(group(8)))),
        Event::SeedGate(SeedGateEvent::Revealed(Err(SeedFault::CouldNotMake))),
        Event::SeedGate(SeedGateEvent::CancelPressed),
        Event::SeedGate(SeedGateEvent::KeepGoing),
        Event::SeedGate(SeedGateEvent::StopSetup),
        Event::SeedShown(SeedShownEvent::ContinuePressed { acknowledged: true }),
        Event::SeedShown(SeedShownEvent::ContinuePressed {
            acknowledged: false,
        }),
        Event::SeedShown(SeedShownEvent::CancelPressed),
        Event::SeedShown(SeedShownEvent::KeepGoing),
        Event::SeedShown(SeedShownEvent::StopSetup),
    ];
    all.extend(
        [
            CheckEvent::Submitted(AnswerShape::WholeGroup),
            CheckEvent::Submitted(AnswerShape::Malformed),
            CheckEvent::Checked(Ok(GroupCheck::Matched)),
            CheckEvent::Checked(Ok(GroupCheck::Mismatch)),
            CheckEvent::Checked(Err(SeedFault::NoSeed)),
            CheckEvent::StartAgainPressed,
            CheckEvent::RevealToggled,
            CheckEvent::CancelPressed,
            CheckEvent::KeepGoing,
            CheckEvent::StopSetup,
        ]
        .map(Event::Check),
    );
    all.extend(
        [
            MismatchEvent::ShowNewSeedPressed,
            MismatchEvent::CancelPressed,
            MismatchEvent::KeepGoing,
            MismatchEvent::StopSetup,
        ]
        .map(Event::Mismatch),
    );
    all
}

/// The events of the stages after a matched group.
fn late_events() -> Vec<Event> {
    let entry = || names_entry("Sam Rivera", "sam", Findable::ByName);
    let mut all: Vec<Event> = [
        FinishingEvent::ProfileCreated(Ok(Tier::PasswordOnly)),
        FinishingEvent::ProfileCreated(Err(CreateFault::KeyStoreTemporary)),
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
        FinishingEvent::NewSeedPressed,
        FinishingEvent::RetryPressed,
        FinishingEvent::LowerTierAsked,
        FinishingEvent::LowerTierConfirmed,
        FinishingEvent::LowerTierCancelled,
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
        FinishingEvent::Node(NodeFormEvent::Reached(Ok(reached_node(OTHER_NODE)))),
        FinishingEvent::Node(NodeFormEvent::Reached(Err(NodeRefusal::Malformed))),
        FinishingEvent::Node(NodeFormEvent::UsePressed),
        FinishingEvent::Node(NodeFormEvent::Saved(Ok(()))),
    ]
    .map(Event::Finishing)
    .into();
    all.extend(
        [
            NamesEvent::Submitted(Some(entry())),
            NamesEvent::Submitted(None),
            NamesEvent::DisplayNamePublished(Ok(())),
            NamesEvent::DisplayNamePublished(Err(NamesFault::Refused)),
            NamesEvent::UsernamePublished(Ok(None)),
            NamesEvent::UsernamePublished(Err(NamesFault::Unclassified.into())),
        ]
        .map(Event::Names),
    );
    all.extend(
        [
            ReadyEvent::OpenPressed,
            ReadyEvent::AppOpened(Ok(())),
            ReadyEvent::AppOpened(Err(OpenAppFault::NotOpen)),
            ReadyEvent::AppOpened(Err(OpenAppFault::Unclassified)),
        ]
        .map(Event::Ready),
    );
    all
}

/// Every event, in every variant.
fn events() -> Vec<Event> {
    let mut all = early_events();
    all.extend(seed_events());
    all.extend(late_events());
    all.extend(unlock_events());
    all.extend(restore_events());
    all.extend([
        Event::NodeCopy(NodeCopyEvent::Pressed),
        Event::NodeCopy(NodeCopyEvent::Answered {
            op: Op::new(0),
            answer: Ok(()),
        }),
    ]);
    all
}

/// One event handed to one stage: the flow before, the flow after, the event
/// and what the flow answered.
struct Trial {
    before: FirstRun,
    after: FirstRun,
    event: Event,
    outcome: Outcome,
}

/// Every event handed to every stage, each on a flow of its own whose session
/// holds everything a stage can need.
fn trials() -> Vec<Trial> {
    let mut all = Vec::new();
    for stage in stages() {
        for event in events() {
            let before = flow_with(stage.clone(), full_session());
            let mut after = before.clone();
            let outcome = after.apply(event.clone());
            all.push(Trial {
                before,
                after,
                event,
                outcome,
            });
        }
    }
    all
}

#[test]
fn the_samples_hold_every_stage_and_every_group_of_events() {
    let every: BTreeSet<usize> = (0..GROUPS).collect();
    let of_stages: BTreeSet<usize> = stages().iter().map(group_of_stage).collect();
    let of_events: BTreeSet<usize> = events().iter().flat_map(groups_of_event).copied().collect();
    assert_eq!(of_stages, every);
    assert_eq!(of_events, every);
}

#[test]
fn an_event_of_another_stage_is_refused_as_such() {
    let mut seen = 0;
    for trial in trials() {
        if groups_of_event(&trial.event).contains(&group_of_stage(trial.before.stage())) {
            assert_ne!(
                trial.outcome,
                Outcome::Refused(Refusal::WrongStage),
                "{:?} takes or refuses its own {:?}",
                trial.before.stage(),
                trial.event
            );
        } else {
            assert_eq!(trial.outcome, Outcome::Refused(Refusal::WrongStage));
            seen += 1;
        }
    }
    assert!(seen > 0);
}

#[test]
fn a_refused_event_changes_neither_the_stage_nor_the_session() {
    let mut seen = 0;
    for trial in trials() {
        if matches!(trial.outcome, Outcome::Refused(_)) {
            assert_eq!(trial.after.stage(), trial.before.stage());
            assert_eq!(trial.after.session(), trial.before.session());
            seen += 1;
        }
    }
    assert!(seen > 0);
}

#[test]
fn only_a_matched_group_on_the_check_leads_into_the_creation() {
    let matched = Event::Check(CheckEvent::Checked(Ok(GroupCheck::Matched)));
    let mut seen = 0;
    let mut found = 0;
    for trial in trials() {
        let was_finishing = matches!(trial.before.stage(), Stage::Finishing(_));
        let is_finishing = matches!(trial.after.stage(), Stage::Finishing(_));
        if is_finishing && !was_finishing {
            if matches!(trial.before.stage(), Stage::Unlock(_)) {
                // The one other way in: an unlock that found an account that
                // is not finished. It leads to its screen and starts nothing.
                assert!(matches!(
                    trial.event,
                    Event::Unlock(UnlockEvent::FoundUnfinished(..))
                ));
                assert!(matches!(
                    trial.after.stage(),
                    Stage::Finishing(Finishing::NotConfirmed { .. } | Finishing::NeverSigned)
                ));
                assert_eq!(
                    trial.outcome,
                    Outcome::Moved(crate::model::first_run::Effect::None)
                );
                found += 1;
                continue;
            }
            assert!(matches!(trial.before.stage(), Stage::CheckNotes(_)));
            assert_eq!(trial.event, matched);
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
    assert!(found > 0);
}

#[test]
fn the_kept_records_are_sent_only_by_a_press_or_a_node_the_person_used() {
    let mut seen = 0;
    for trial in trials() {
        if let Outcome::Moved(crate::model::first_run::Effect::SendAgain(_)) = trial.outcome {
            assert_eq!(
                trial.event,
                Event::Finishing(FinishingEvent::SendAgainPressed)
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}

#[test]
fn an_account_is_removed_only_by_the_answer_to_the_question() {
    let mut seen = 0;
    for trial in trials() {
        if trial.outcome == Outcome::Moved(crate::model::first_run::Effect::RemoveUnfinished) {
            assert_eq!(
                trial.before.stage(),
                &Stage::Finishing(Finishing::AskingToRemove { waiting: false })
            );
            assert_eq!(trial.event, Event::Finishing(FinishingEvent::RemovePressed));
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}

#[test]
fn what_a_stopped_deletion_left_goes_only_by_the_answer_to_its_question() {
    let mut seen = 0;
    for trial in trials() {
        if trial.outcome == Outcome::Moved(crate::model::first_run::Effect::DeleteRemains) {
            assert_eq!(
                trial.before.stage(),
                &folder(FolderPage::KeyFileAlone { waiting: false })
            );
            let press = WelcomeEvent::Folder(FolderEvent::DeletePressed);
            assert_eq!(trial.event, Event::Welcome(press));
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}

#[test]
fn a_restore_is_given_up_only_by_the_answer_to_its_question() {
    let mut seen = 0;
    for trial in trials() {
        if trial.outcome == Outcome::Moved(crate::model::first_run::Effect::GiveUp) {
            let Stage::Restore(Restore::GiveUp(GivingUp::Asking { question, .. })) =
                trial.before.stage()
            else {
                panic!("{:?}", trial.before.stage());
            };
            assert!(!question.waiting);
            let press = DeletionEvent::Confirmed { typed: true };
            assert_eq!(trial.event, Event::Restore(RestoreEvent::GiveUp(press)));
            seen += 1;
        }
    }
    // One question for each cause, and one after a password that was refused.
    assert_eq!(seen, 3);
}

#[test]
fn no_event_starts_the_creation_but_a_matched_group() {
    let matched = Event::Check(CheckEvent::Checked(Ok(GroupCheck::Matched)));
    for trial in trials() {
        if let Outcome::Moved(crate::model::first_run::Effect::CreateProfile(_)) = trial.outcome {
            assert_eq!(trial.event, matched);
        }
    }
}

#[test]
fn a_seed_comes_on_screen_only_by_a_new_reveal() {
    let mut seen = 0;
    for trial in trials() {
        let was_shown = matches!(trial.before.stage(), Stage::SeedShown(_));
        let is_shown = matches!(trial.after.stage(), Stage::SeedShown(_));
        if is_shown && !was_shown {
            assert!(matches!(trial.before.stage(), Stage::SeedGate(_)));
            assert!(matches!(
                trial.event,
                Event::SeedGate(SeedGateEvent::Revealed(Ok(_)))
            ));
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}

#[test]
fn the_lower_level_is_chosen_only_by_the_answer_to_its_question() {
    let mut seen = 0;
    for trial in trials() {
        let before = trial.before.session().lower_tier();
        let after = trial.after.session().lower_tier();
        assert_eq!(before, LowerTierChoice::FollowSelection);
        if after != before {
            assert!(matches!(
                trial.event,
                Event::Protect(ProtectEvent::LowerTierConfirmed)
                    | Event::Finishing(FinishingEvent::LowerTierConfirmed)
            ));
            seen += 1;
        }
    }
    // Once on the password step and once after a failed creation.
    assert_eq!(seen, 2);
}

/// Whether the step at `trial` refuses a new password by itself: the one submit
/// after which the typed text stays in its fields.
fn keeps_the_form(trial: &Trial) -> bool {
    let warned = trial.before.session().edge_space_warned();
    let typing = matches!(trial.before.stage(), Stage::Protect(Protect::Editing(_)));
    let Event::Protect(ProtectEvent::Submitted(verdict)) = &trial.event else {
        return false;
    };
    let refused = match verdict {
        PasswordVerdict::Mismatch | PasswordVerdict::Breaks(_) => true,
        PasswordVerdict::EdgeSpace => !warned,
        PasswordVerdict::Ready => false,
    };
    typing && refused
}

#[test]
fn the_submit_of_a_form_with_a_secret_replaces_the_form_unless_the_step_keeps_a_new_password() {
    let submits = [
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::EdgeSpace)),
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Mismatch)),
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Breaks(
            BrokenRule::TooShort,
        ))),
        Event::Check(CheckEvent::Submitted(AnswerShape::WholeGroup)),
        Event::Check(CheckEvent::Submitted(AnswerShape::Malformed)),
        Event::Unlock(UnlockEvent::Submitted),
        Event::Restore(RestoreEvent::Submitted),
        Event::Restore(RestoreEvent::GiveUp(DeletionEvent::Confirmed {
            typed: true,
        })),
        Event::Restore(RestoreEvent::GiveUp(DeletionEvent::Confirmed {
            typed: false,
        })),
    ];
    let (mut seen, mut kept) = (0, 0);
    for trial in trials() {
        let keeps = keeps_the_form(&trial);
        // Only the Show controls are new over a form that stays.
        assert_eq!(trial.after.shows() != trial.before.shows(), keeps);
        if submits.contains(&trial.event) {
            // Taken or refused, matched stage or not: the typed text is gone.
            assert_eq!(trial.after.forms() == trial.before.forms(), keeps);
            seen += 1;
            kept += usize::from(keeps);
        }
    }
    assert_eq!(seen, submits.len() * stages().len());
    assert!(kept >= 2, "{kept}");
}

#[test]
fn a_change_of_stage_and_a_submit_that_keeps_nothing_replace_the_forms_and_nothing_else_does() {
    for trial in trials() {
        let submit = matches!(
            trial.event,
            Event::Protect(ProtectEvent::Submitted(_))
                | Event::Check(CheckEvent::Submitted(_))
                | Event::Unlock(UnlockEvent::Submitted)
                | Event::Restore(
                    RestoreEvent::Submitted | RestoreEvent::GiveUp(DeletionEvent::Confirmed { .. })
                )
        );
        let changed = discriminant(trial.before.stage()) != discriminant(trial.after.stage());
        let replaced = trial.after.forms() != trial.before.forms();
        assert_eq!(
            replaced,
            (submit && !keeps_the_form(&trial)) || changed,
            "{:?} with {:?}",
            trial.before.stage(),
            trial.event
        );
    }
}

#[test]
fn the_form_generation_counts_up_by_one() {
    let mut flow = flow_with(Stage::Welcome(Welcome::Idle), full_session());
    assert_eq!(flow.forms().value(), 0);
    let _ = flow.apply(Event::Welcome(WelcomeEvent::ExistingPressed));
    assert_eq!(flow.forms().value(), 1);
    let _ = flow.apply(Event::Check(CheckEvent::Submitted(AnswerShape::Malformed)));
    assert_eq!(flow.forms().value(), 2);
}

#[test]
fn the_state_of_the_flow_can_be_printed_and_copied_so_it_can_hold_no_secret() {
    use crate::test_probes::implements;
    use std::fmt::Debug;
    // A secret type is neither `Debug` nor `Clone`: a type that derives both
    // cannot have one as a field.
    assert!(implements!(FirstRun: Debug));
    assert!(implements!(FirstRun: Clone));
    assert!(implements!(Event: Debug));
    assert!(implements!(Event: Clone));
    assert!(!implements!(crate::secret::SecretText: Debug));
    assert!(!implements!(crate::secret::SecretText: Clone));
}
