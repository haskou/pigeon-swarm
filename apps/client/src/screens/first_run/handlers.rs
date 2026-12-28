// SPDX-License-Identifier: AGPL-3.0-only
//! The handlers of the first-run controls.
//!
//! [`Control`] is the closed list of the controls of the flow. Each one is a
//! submit button of a form, and the id of that form is [`Control::form`]. The
//! page hands the submit of a form to [`handle`] with its control; a wiring
//! test calls the same function. Show and Hide of a secret field are not
//! submits: they end in [`toggle`].
//!
//! A handler reads the form once, hands the model one event and answers with
//! the [`Job`] that is left for the driver. The handler of "Show my seed" is
//! the one that calls the backend itself, because the seed node must be built
//! inside that call.
//!
//! A secret passes through here in a wiping type: from the read of the form to
//! the job, and nowhere else. When the model does not ask for it, it is
//! dropped here.
//!
//! The node of the seed is dropped here too, in one place: [`handle`] ends
//! every control with the rule that the node lives only while the seed is on
//! screen.

use dioxus::prelude::FormData;

use super::seed_slot::{SeedSlot, seed_grid};
use super::{Job, forms};
use crate::driver::{self, Carried};
use crate::model::account_at::WithoutPress;
use crate::model::first_run::{
    CheckEvent, Effect, Event, ExistingEvent, FinishingEvent, FirstRun, FolderEvent, MismatchEvent,
    NamesEvent, NodeCopyEvent, NodeEvent, NodeFormEvent, Outcome, ProtectEvent, ReadyEvent,
    RestoreEvent, RevealField, SeedGateEvent, SeedShownEvent, Stage, UnlockEvent, WelcomeEvent,
};
use crate::model::removed::DeletionEvent;
use crate::port::first_run::FirstRunBackend;
use crate::secret;
use crate::text::Texts;
use crate::text::spoken::SpokenWords;

/// A control of the first-run flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Welcome: "Create a new account".
    WelcomeCreate,
    /// Welcome: "I already have an account".
    WelcomeExisting,
    /// Key file alone: "Keep it".
    FolderKeep,
    /// Key file alone: "Delete what is left".
    FolderDelete,
    /// A folder that was not read, or a deletion that ended: "Try again".
    FolderReadAgain,
    /// A deletion that left something: "Continue".
    FolderContinue,
    /// A folder that takes no new account: the way to a new one.
    FolderNew,
    /// A folder that takes no new account: "Close Pigeon Swarm".
    FolderClose,
    /// I already have an account: "Back".
    ExistingBack,
    /// I already have an account: "Link with another device".
    ExistingLink,
    /// I already have an account: "Restore with your recovery seed".
    ExistingRestore,
    /// Choose a node: "Back".
    NodeBack,
    /// Choose a node: "Connect", with the address field.
    NodeConnect,
    /// Choose a node, node reached: "Use this node".
    NodeUse,
    /// A node reached, on the node step and after a publication that failed:
    /// "Copy", beside its whole ID. The two are never on one screen.
    NodeIdCopy,
    /// Choose a node, the question about a node without the account: "Cancel",
    /// the close button, the backdrop.
    NodeWithoutCancel,
    /// Choose a node, the same question: "Use this node anyway", with the tick.
    NodeWithoutUse,
    /// Protect this device: "Back".
    ProtectBack,
    /// Protect this device: "Continue", with the two password fields.
    ProtectContinue,
    /// Protect this device: "Use password only instead".
    ProtectLowerAsk,
    /// Protect this device, the question: "Cancel", the close button, the
    /// backdrop.
    ProtectLowerCancel,
    /// Protect this device, the question: "Use password only".
    ProtectLowerConfirm,
    /// Recovery seed, before: "Show my seed".
    SeedShow,
    /// Recovery seed, before: "Cancel setup".
    SeedGateCancel,
    /// Recovery seed, before, the question: "Keep going", the close button,
    /// the backdrop.
    SeedGateKeepGoing,
    /// Recovery seed, before, the question: "Stop setup".
    SeedGateStop,
    /// Recovery seed, shown: "Continue", with the tick.
    SeedContinue,
    /// Recovery seed, shown: "Cancel setup".
    SeedShownCancel,
    /// Recovery seed, shown, the question: "Keep going", the close button,
    /// the backdrop.
    SeedShownKeepGoing,
    /// Recovery seed, shown, the question: "Stop setup".
    SeedShownStop,
    /// Check your notes: "Check", with the answer field.
    CheckSubmit,
    /// Check your notes: "Start again with a new seed".
    CheckStartAgain,
    /// Check your notes: the Escape key. The step draws no button for it.
    CheckCancel,
    /// Check your notes, the question: "Keep going", the close button, the
    /// backdrop.
    CheckKeepGoing,
    /// Check your notes, the question: "Stop setup".
    CheckStop,
    /// Group did not match: "Show a new seed".
    MismatchNewSeed,
    /// Group did not match: "Cancel setup".
    MismatchCancel,
    /// Group did not match, the question: "Keep going", the close button, the
    /// backdrop.
    MismatchKeepGoing,
    /// Group did not match, the question: "Stop setup".
    MismatchStop,
    /// Creation failed: "Show a new seed".
    FinishingNewSeed,
    /// Creation failed: "Use password only instead".
    FinishingLowerAsk,
    /// Creation failed, the question: "Cancel", the close button, the
    /// backdrop.
    FinishingLowerCancel,
    /// Creation failed, the question: "Use password only".
    FinishingLowerConfirm,
    /// Creation failed with no way on for a new seed: "Back to the start".
    FinishingBackToStart,
    /// Publication failed: "Connect", with the address field.
    FinishingNodeConnect,
    /// Publication failed, node reached: "Use this node".
    FinishingNodeUse,
    /// Open failed: "Try again".
    FinishingRetry,
    /// Account that is not finished: "Close Pigeon Swarm".
    FinishingClose,
    /// Account not confirmed by the node: "Try this node again".
    FinishingSendAgain,
    /// Account not confirmed by the node: "This node has another address".
    FinishingOtherAddress,
    /// The form for another address of the node: "Back".
    FinishingAddressBack,
    /// Account that was never signed: "Make a new account".
    FinishingNewAccount,
    /// Account that was never signed, the question: "Keep it", the close
    /// button, the backdrop.
    FinishingKeep,
    /// Account that was never signed, the question: "Remove it and make a new
    /// account".
    FinishingRemove,
    /// After a removal that left something: "Continue".
    FinishingContinue,
    /// How people see you: "Done", with the names form.
    NamesDone,
    /// Account ready: "Open Pigeon Swarm".
    ReadyOpen,
    /// Unlock: "Unlock", with the password field.
    UnlockSubmit,
    /// Unlock: "Retry" or "Try again".
    UnlockRetry,
    /// Unlock, the state of this device cannot be read: "Lock Pigeon Swarm".
    UnlockLock,
    /// Unlock, short memory: "Try anyway".
    UnlockTryAnyway,
    /// Unlock, after "Try anyway": "Back".
    UnlockBack,
    /// Unlock: "Restore from seed".
    UnlockRestore,
    /// Unlock, lost device key: "Link with another device".
    UnlockLink,
    /// Unlock, unexpected answer of the key store: "Close Pigeon Swarm".
    UnlockClose,
    /// Unlock, another key store answered: "The old key store is gone".
    UnlockOldStoreGone,
    /// Unlock, the question about the old key store: "Cancel", the close
    /// button, the backdrop.
    UnlockOldStoreCancel,
    /// Unlock, the question about the old key store: "Yes, it is gone".
    UnlockOldStoreConfirm,
    /// Restore: "Continue", with the seed field.
    RestoreContinue,
    /// Restore, one step back: "Back", "No, go back" and "Check the seed".
    /// Each is on a screen of its own.
    RestoreBack,
    /// Restore, account found: "Yes, this is my account".
    RestoreConfirm,
    /// Restore, no answer from the node, or a restored account that did not
    /// open: "Try again".
    RestoreTryAgain,
    /// Restore, no account or no answer: "Choose another node".
    RestoreAnotherNode,
    /// Restore: "Finish the restore", of one that stopped or failed.
    RestoreFinish,
    /// Restore: "Type the seed again", after one that left nothing.
    RestoreTypeAgain,
    /// Restore: "Back to the start", in a folder that takes no restore.
    RestoreToStart,
    /// Restore: "Restore from seed", of one that may never end: how to restore
    /// in a new folder.
    RestoreNewFolder,
    /// Restore that can never be finished: "Delete this restore" beside its
    /// cause, which asks for the seed first.
    RestoreGiveUp,
    /// Restore that can never be finished, the question: "Keep it", the close
    /// button, the backdrop.
    RestoreGiveUpKeep,
    /// Restore that can never be finished, the question: "Delete this restore",
    /// with the password field.
    RestoreGiveUpConfirm,
    /// Restore whose deletion left something: "Continue".
    RestoreGiveUpContinue,
    /// Restore whose deletion did not finish: "Try again".
    RestoreGiveUpAgain,
    /// Restore whose deletion did not finish: "Close Pigeon Swarm".
    RestoreGiveUpClose,
}

impl Control {
    /// Every control, for a test that walks them.
    pub const ALL: [Self; 83] = [
        Self::WelcomeCreate,
        Self::WelcomeExisting,
        Self::FolderKeep,
        Self::FolderDelete,
        Self::FolderReadAgain,
        Self::FolderContinue,
        Self::FolderNew,
        Self::FolderClose,
        Self::ExistingBack,
        Self::ExistingLink,
        Self::ExistingRestore,
        Self::NodeBack,
        Self::NodeConnect,
        Self::NodeUse,
        Self::NodeIdCopy,
        Self::NodeWithoutCancel,
        Self::NodeWithoutUse,
        Self::ProtectBack,
        Self::ProtectContinue,
        Self::ProtectLowerAsk,
        Self::ProtectLowerCancel,
        Self::ProtectLowerConfirm,
        Self::SeedShow,
        Self::SeedGateCancel,
        Self::SeedGateKeepGoing,
        Self::SeedGateStop,
        Self::SeedContinue,
        Self::SeedShownCancel,
        Self::SeedShownKeepGoing,
        Self::SeedShownStop,
        Self::CheckSubmit,
        Self::CheckStartAgain,
        Self::CheckCancel,
        Self::CheckKeepGoing,
        Self::CheckStop,
        Self::MismatchNewSeed,
        Self::MismatchCancel,
        Self::MismatchKeepGoing,
        Self::MismatchStop,
        Self::FinishingNewSeed,
        Self::FinishingLowerAsk,
        Self::FinishingLowerCancel,
        Self::FinishingLowerConfirm,
        Self::FinishingBackToStart,
        Self::FinishingNodeConnect,
        Self::FinishingNodeUse,
        Self::FinishingRetry,
        Self::FinishingClose,
        Self::FinishingSendAgain,
        Self::FinishingOtherAddress,
        Self::FinishingAddressBack,
        Self::FinishingNewAccount,
        Self::FinishingKeep,
        Self::FinishingRemove,
        Self::FinishingContinue,
        Self::NamesDone,
        Self::ReadyOpen,
        Self::UnlockSubmit,
        Self::UnlockRetry,
        Self::UnlockLock,
        Self::UnlockTryAnyway,
        Self::UnlockBack,
        Self::UnlockRestore,
        Self::UnlockLink,
        Self::UnlockClose,
        Self::UnlockOldStoreGone,
        Self::UnlockOldStoreCancel,
        Self::UnlockOldStoreConfirm,
        Self::RestoreContinue,
        Self::RestoreBack,
        Self::RestoreConfirm,
        Self::RestoreTryAgain,
        Self::RestoreAnotherNode,
        Self::RestoreFinish,
        Self::RestoreTypeAgain,
        Self::RestoreToStart,
        Self::RestoreNewFolder,
        Self::RestoreGiveUp,
        Self::RestoreGiveUpKeep,
        Self::RestoreGiveUpConfirm,
        Self::RestoreGiveUpContinue,
        Self::RestoreGiveUpAgain,
        Self::RestoreGiveUpClose,
    ];

    /// The id of the form whose submit is this control.
    #[must_use]
    pub const fn form(self) -> &'static str {
        match self {
            Self::WelcomeCreate => "welcome-create",
            Self::WelcomeExisting => "welcome-existing",
            Self::FolderKeep => "folder-keep",
            Self::FolderDelete => "folder-delete",
            Self::FolderReadAgain => "folder-read-again",
            Self::FolderContinue => "folder-continue",
            Self::FolderNew => "folder-new",
            Self::FolderClose => "folder-close",
            Self::ExistingBack => "existing-back",
            Self::ExistingLink => "existing-link",
            Self::ExistingRestore => "existing-restore",
            Self::NodeBack => "node-back",
            Self::NodeConnect => "node-connect",
            Self::NodeUse => "node-use",
            Self::NodeIdCopy => "node-id-copy",
            Self::NodeWithoutCancel => "node-without-cancel",
            Self::NodeWithoutUse => "node-without-use",
            Self::ProtectBack => "protect-back",
            Self::ProtectContinue => "protect-continue",
            Self::ProtectLowerAsk => "protect-lower-ask",
            Self::ProtectLowerCancel => "protect-lower-cancel",
            Self::ProtectLowerConfirm => "protect-lower-confirm",
            Self::SeedShow => "seed-show",
            Self::SeedGateCancel => "seed-gate-cancel",
            Self::SeedGateKeepGoing => "seed-gate-keep-going",
            Self::SeedGateStop => "seed-gate-stop",
            Self::SeedContinue => "seed-continue",
            Self::SeedShownCancel => "seed-shown-cancel",
            Self::SeedShownKeepGoing => "seed-shown-keep-going",
            Self::SeedShownStop => "seed-shown-stop",
            Self::CheckSubmit => "check-submit",
            Self::CheckStartAgain => "check-start-again",
            Self::CheckCancel => "check-cancel",
            Self::CheckKeepGoing => "check-keep-going",
            Self::CheckStop => "check-stop",
            Self::MismatchNewSeed => "mismatch-new-seed",
            Self::MismatchCancel => "mismatch-cancel",
            Self::MismatchKeepGoing => "mismatch-keep-going",
            Self::MismatchStop => "mismatch-stop",
            Self::FinishingNewSeed => "finishing-new-seed",
            Self::FinishingLowerAsk => "finishing-lower-ask",
            Self::FinishingLowerCancel => "finishing-lower-cancel",
            Self::FinishingLowerConfirm => "finishing-lower-confirm",
            Self::FinishingBackToStart => "finishing-back-to-start",
            Self::FinishingNodeConnect => "finishing-node-connect",
            Self::FinishingNodeUse => "finishing-node-use",
            Self::FinishingRetry => "finishing-retry",
            Self::FinishingClose => "finishing-close",
            Self::FinishingSendAgain => "finishing-send-again",
            Self::FinishingOtherAddress => "finishing-other-address",
            Self::FinishingAddressBack => "finishing-address-back",
            Self::FinishingNewAccount => "finishing-new-account",
            Self::FinishingKeep => "finishing-keep",
            Self::FinishingRemove => "finishing-remove",
            Self::FinishingContinue => "finishing-continue",
            Self::NamesDone => "names-done",
            Self::ReadyOpen => "ready-open",
            Self::UnlockSubmit => "unlock-submit",
            Self::UnlockRetry => "unlock-retry",
            Self::UnlockLock => "unlock-lock",
            Self::UnlockTryAnyway => "unlock-try-anyway",
            Self::UnlockBack => "unlock-back",
            Self::UnlockRestore => "unlock-restore",
            Self::UnlockLink => "unlock-link",
            Self::UnlockClose => "unlock-close",
            Self::UnlockOldStoreGone => "unlock-old-store-gone",
            Self::UnlockOldStoreCancel => "unlock-old-store-cancel",
            Self::UnlockOldStoreConfirm => "unlock-old-store-confirm",
            Self::RestoreContinue => "restore-continue",
            Self::RestoreBack => "restore-back",
            Self::RestoreConfirm => "restore-confirm",
            Self::RestoreTryAgain => "restore-try-again",
            Self::RestoreAnotherNode => "restore-another-node",
            Self::RestoreFinish => "restore-finish",
            Self::RestoreTypeAgain => "restore-type-again",
            Self::RestoreToStart => "restore-to-start",
            Self::RestoreNewFolder => "restore-new-folder",
            Self::RestoreGiveUp => "restore-give-up",
            Self::RestoreGiveUpKeep => "restore-give-up-keep",
            Self::RestoreGiveUpConfirm => "restore-give-up-confirm",
            Self::RestoreGiveUpContinue => "restore-give-up-continue",
            Self::RestoreGiveUpAgain => "restore-give-up-again",
            Self::RestoreGiveUpClose => "restore-give-up-close",
        }
    }
}

/// A Show or Hide control of a secret field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle {
    /// The password field of the protect step.
    Password,
    /// The repeat field of the protect step.
    Repeat,
    /// The answer field of the check step.
    Answer,
    /// The password field of the unlock.
    Unlock,
    /// The seed field of the restore.
    Seed,
    /// The password field of the question before a restore is deleted.
    GiveUp,
}

/// Show or Hide of the secret field `which`: the model flips its flag. No
/// character of the field comes here.
pub fn toggle(which: Toggle, model: &mut FirstRun) {
    let event = match which {
        Toggle::Password => Event::Protect(ProtectEvent::RevealToggled(RevealField::Password)),
        Toggle::Repeat => Event::Protect(ProtectEvent::RevealToggled(RevealField::Repeat)),
        Toggle::Answer => Event::Check(CheckEvent::RevealToggled),
        Toggle::Unlock => Event::Unlock(UnlockEvent::RevealToggled),
        Toggle::Seed => Event::Restore(RestoreEvent::RevealToggled),
        Toggle::GiveUp => on_the_way_out(DeletionEvent::RevealPressed),
    };
    // A refused toggle changes nothing, and nothing follows a taken one.
    let _ = model.apply(event);
}

/// `true` while the flow is on the screen that shows the seed, with or without
/// the question over it. Two things hang on it: the node of the seed is kept
/// only then, and the root of the flow stops Copy and Cut for the whole page
/// then, whatever element the command starts from.
#[must_use]
pub const fn seed_on_screen(model: &FirstRun) -> bool {
    matches!(model.stage(), Stage::SeedShown(_))
}

/// The submit of the form of `control`.
///
/// `form` is the data of that submit: the fields of the form, or nothing for
/// a control that takes none. `backend`, `slot` and `texts` are used by "Show
/// my seed".
///
/// Whatever the control, the node of the seed does not outlive the seed
/// screen: when the flow is not on that screen after the control, the node is
/// dropped. This is the one place that drops it. While the screen stays (a
/// Continue without the tick, the question and its "Keep going", a control the
/// model refuses) the node stays, so the person can go on writing.
pub fn handle(
    control: Control,
    model: &mut FirstRun,
    form: &FormData,
    backend: &dyn FirstRunBackend,
    slot: &SeedSlot,
    texts: &Texts,
) -> Job {
    let job = dispatch(control, model, form, backend, slot, texts);
    if !seed_on_screen(model) {
        slot.clear();
    }
    job
}

/// Hands the model the typed names.
fn names_done(model: &mut FirstRun, form: &FormData) -> Job {
    let typed = NamesEvent::Submitted(forms::names_entry(form));
    press(model, Event::Names(typed))
}

/// "Connect", with the node in the field of `form`.
fn typed_node(form: &FormData) -> NodeFormEvent {
    NodeFormEvent::Submitted(forms::node_entry(form))
}

/// Hands the model the event of `control` and gives what is left to do.
fn dispatch(
    control: Control,
    model: &mut FirstRun,
    form: &FormData,
    backend: &dyn FirstRunBackend,
    slot: &SeedSlot,
    texts: &Texts,
) -> Job {
    match control {
        Control::ProtectContinue => protect_continue(model, form, backend),
        Control::SeedShow => seed_show(model, backend, slot, texts),
        Control::SeedContinue => press(
            model,
            Event::SeedShown(SeedShownEvent::ContinuePressed {
                acknowledged: forms::written_down(form),
            }),
        ),
        Control::CheckSubmit => check_submit(model, form),
        Control::UnlockSubmit => unlock_submit(model, form),
        Control::RestoreContinue => restore_continue(model, form),
        Control::RestoreGiveUpConfirm => restore_give_up(model, form),
        Control::NodeConnect => press(model, Event::Node(NodeEvent::Form(typed_node(form)))),
        Control::FinishingNodeConnect => press(
            model,
            Event::Finishing(FinishingEvent::Node(typed_node(form))),
        ),
        Control::NodeWithoutUse => press(
            model,
            Event::Node(NodeEvent::Without(WithoutPress::Used {
                ticked: forms::understood(form),
            })),
        ),
        Control::NamesDone => names_done(model, form),
        Control::WelcomeCreate
        | Control::WelcomeExisting
        | Control::FolderKeep
        | Control::FolderDelete
        | Control::FolderReadAgain
        | Control::FolderContinue
        | Control::FolderNew
        | Control::FolderClose
        | Control::ExistingBack
        | Control::ExistingLink
        | Control::ExistingRestore
        | Control::NodeBack
        | Control::NodeUse
        | Control::NodeIdCopy
        | Control::NodeWithoutCancel
        | Control::ProtectBack
        | Control::ProtectLowerAsk
        | Control::ProtectLowerCancel
        | Control::ProtectLowerConfirm
        | Control::SeedGateCancel
        | Control::SeedGateKeepGoing
        | Control::SeedGateStop
        | Control::SeedShownCancel
        | Control::SeedShownKeepGoing
        | Control::SeedShownStop
        | Control::CheckStartAgain
        | Control::CheckCancel
        | Control::CheckKeepGoing
        | Control::CheckStop
        | Control::MismatchNewSeed
        | Control::MismatchCancel
        | Control::MismatchKeepGoing
        | Control::MismatchStop
        | Control::FinishingNewSeed
        | Control::FinishingLowerAsk
        | Control::FinishingLowerCancel
        | Control::FinishingLowerConfirm
        | Control::FinishingBackToStart
        | Control::FinishingNodeUse
        | Control::FinishingRetry
        | Control::FinishingClose
        | Control::FinishingSendAgain
        | Control::FinishingOtherAddress
        | Control::FinishingAddressBack
        | Control::FinishingNewAccount
        | Control::FinishingKeep
        | Control::FinishingRemove
        | Control::FinishingContinue
        | Control::ReadyOpen
        | Control::UnlockRetry
        | Control::UnlockLock
        | Control::UnlockTryAnyway
        | Control::UnlockBack
        | Control::UnlockRestore
        | Control::UnlockLink
        | Control::UnlockClose
        | Control::UnlockOldStoreGone
        | Control::UnlockOldStoreCancel
        | Control::UnlockOldStoreConfirm
        | Control::RestoreBack
        | Control::RestoreConfirm
        | Control::RestoreTryAgain
        | Control::RestoreAnotherNode
        | Control::RestoreFinish
        | Control::RestoreTypeAgain
        | Control::RestoreToStart
        | Control::RestoreNewFolder
        | Control::RestoreGiveUp
        | Control::RestoreGiveUpKeep
        | Control::RestoreGiveUpContinue
        | Control::RestoreGiveUpAgain
        | Control::RestoreGiveUpClose => press_of(control, model),
    }
}

/// The press of a control that takes no field.
fn press_of(control: Control, model: &mut FirstRun) -> Job {
    pressed(control).map_or_else(Job::nothing, |event| press(model, event))
}

/// Hands the model one event that carries no secret.
fn press(model: &mut FirstRun, event: Event) -> Job {
    Job::after(model.apply(event))
}

/// The event of a control whose handler is one press. A control whose form has
/// fields has no such event, and neither has "Show my seed": their handlers
/// read the form or call the backend.
const fn pressed(control: Control) -> Option<Event> {
    Some(match control {
        Control::WelcomeCreate => Event::Welcome(WelcomeEvent::CreatePressed),
        Control::WelcomeExisting => Event::Welcome(WelcomeEvent::ExistingPressed),
        Control::FolderKeep => on_the_folder(FolderEvent::KeepPressed),
        Control::FolderDelete => on_the_folder(FolderEvent::DeletePressed),
        Control::FolderNew => on_the_folder(FolderEvent::NewFolderPressed),
        Control::FolderClose => on_the_folder(FolderEvent::ClosePressed),
        Control::FolderReadAgain | Control::FolderContinue => {
            on_the_folder(FolderEvent::ReadAgainPressed)
        }
        Control::ExistingBack => Event::Existing(ExistingEvent::BackPressed),
        // Not built yet: link this device with another device of the account.
        Control::ExistingLink => Event::Existing(ExistingEvent::LinkPressed),
        Control::ExistingRestore => Event::Existing(ExistingEvent::RestorePressed),
        Control::NodeBack => Event::Node(NodeEvent::BackPressed),
        Control::NodeUse => Event::Node(NodeEvent::Form(NodeFormEvent::UsePressed)),
        Control::NodeIdCopy => Event::NodeCopy(NodeCopyEvent::Pressed),
        Control::NodeWithoutCancel => Event::Node(NodeEvent::Without(WithoutPress::Stopped)),
        Control::ProtectBack => Event::Protect(ProtectEvent::BackPressed),
        Control::ProtectLowerAsk => Event::Protect(ProtectEvent::LowerTierAsked),
        Control::ProtectLowerCancel => Event::Protect(ProtectEvent::LowerTierCancelled),
        Control::ProtectLowerConfirm => Event::Protect(ProtectEvent::LowerTierConfirmed),
        Control::SeedGateCancel => Event::SeedGate(SeedGateEvent::CancelPressed),
        Control::SeedGateKeepGoing => Event::SeedGate(SeedGateEvent::KeepGoing),
        Control::SeedGateStop => Event::SeedGate(SeedGateEvent::StopSetup),
        Control::SeedShownCancel => Event::SeedShown(SeedShownEvent::CancelPressed),
        Control::SeedShownKeepGoing => Event::SeedShown(SeedShownEvent::KeepGoing),
        Control::SeedShownStop => Event::SeedShown(SeedShownEvent::StopSetup),
        Control::CheckStartAgain => Event::Check(CheckEvent::StartAgainPressed),
        Control::CheckCancel => Event::Check(CheckEvent::CancelPressed),
        Control::CheckKeepGoing => Event::Check(CheckEvent::KeepGoing),
        Control::CheckStop => Event::Check(CheckEvent::StopSetup),
        Control::MismatchNewSeed => Event::Mismatch(MismatchEvent::ShowNewSeedPressed),
        Control::MismatchCancel => Event::Mismatch(MismatchEvent::CancelPressed),
        Control::MismatchKeepGoing => Event::Mismatch(MismatchEvent::KeepGoing),
        Control::MismatchStop => Event::Mismatch(MismatchEvent::StopSetup),
        Control::FinishingNewSeed => Event::Finishing(FinishingEvent::NewSeedPressed),
        Control::FinishingLowerAsk => Event::Finishing(FinishingEvent::LowerTierAsked),
        Control::FinishingLowerCancel => Event::Finishing(FinishingEvent::LowerTierCancelled),
        Control::FinishingLowerConfirm => Event::Finishing(FinishingEvent::LowerTierConfirmed),
        Control::FinishingBackToStart => Event::Finishing(FinishingEvent::BackToStartPressed),
        Control::FinishingNodeUse => {
            Event::Finishing(FinishingEvent::Node(NodeFormEvent::UsePressed))
        }
        Control::FinishingRetry => Event::Finishing(FinishingEvent::RetryPressed),
        Control::FinishingClose => Event::Finishing(FinishingEvent::ClosePressed),
        Control::FinishingSendAgain => Event::Finishing(FinishingEvent::SendAgainPressed),
        Control::FinishingOtherAddress => Event::Finishing(FinishingEvent::OtherAddressPressed),
        Control::FinishingAddressBack => Event::Finishing(FinishingEvent::AddressBackPressed),
        Control::FinishingNewAccount => Event::Finishing(FinishingEvent::NewAccountPressed),
        Control::FinishingKeep => Event::Finishing(FinishingEvent::KeepPressed),
        Control::FinishingRemove => Event::Finishing(FinishingEvent::RemovePressed),
        Control::FinishingContinue => Event::Finishing(FinishingEvent::ContinuePressed),
        Control::ReadyOpen => Event::Ready(ReadyEvent::OpenPressed),
        Control::UnlockRetry => Event::Unlock(UnlockEvent::RetryPressed),
        Control::UnlockLock => Event::Unlock(UnlockEvent::LockPressed),
        Control::UnlockTryAnyway => Event::Unlock(UnlockEvent::TryAnywayPressed),
        Control::UnlockBack => Event::Unlock(UnlockEvent::BackPressed),
        Control::UnlockRestore => Event::Unlock(UnlockEvent::RestorePressed),
        // Not built yet: link this device with another device of the account.
        Control::UnlockLink => Event::Unlock(UnlockEvent::LinkPressed),
        Control::UnlockClose => Event::Unlock(UnlockEvent::ClosePressed),
        Control::UnlockOldStoreGone => Event::Unlock(UnlockEvent::OldStoreGonePressed),
        Control::UnlockOldStoreCancel => Event::Unlock(UnlockEvent::OldStoreGoneCancelled),
        Control::UnlockOldStoreConfirm => Event::Unlock(UnlockEvent::OldStoreGoneConfirmed),
        Control::RestoreBack => Event::Restore(RestoreEvent::BackPressed),
        Control::RestoreConfirm => Event::Restore(RestoreEvent::ConfirmPressed),
        Control::RestoreTryAgain => Event::Restore(RestoreEvent::TryAgainPressed),
        Control::RestoreAnotherNode => Event::Restore(RestoreEvent::AnotherNodePressed),
        Control::RestoreFinish => Event::Restore(RestoreEvent::FinishPressed),
        Control::RestoreTypeAgain => Event::Restore(RestoreEvent::TypeAgainPressed),
        Control::RestoreToStart => Event::Restore(RestoreEvent::BackToStartPressed),
        Control::RestoreNewFolder => Event::Restore(RestoreEvent::NewFolderPressed),
        Control::RestoreGiveUp => on_the_way_out(DeletionEvent::OfferPressed),
        Control::RestoreGiveUpKeep => on_the_way_out(DeletionEvent::KeepPressed),
        Control::RestoreGiveUpContinue => on_the_way_out(DeletionEvent::ContinuePressed),
        Control::RestoreGiveUpAgain => on_the_way_out(DeletionEvent::AgainPressed),
        Control::RestoreGiveUpClose => on_the_way_out(DeletionEvent::ClosePressed),
        Control::NodeConnect
        | Control::NodeWithoutUse
        | Control::ProtectContinue
        | Control::SeedShow
        | Control::SeedContinue
        | Control::CheckSubmit
        | Control::FinishingNodeConnect
        | Control::NamesDone
        | Control::UnlockSubmit
        | Control::RestoreContinue
        | Control::RestoreGiveUpConfirm => return None,
    })
}

/// The event of a press on the page of a folder that takes no new account.
const fn on_the_folder(event: FolderEvent) -> Event {
    Event::Welcome(WelcomeEvent::Folder(event))
}

/// The event of a press on the way out of a restore that can never be finished.
const fn on_the_way_out(event: DeletionEvent) -> Event {
    Event::Restore(RestoreEvent::GiveUp(event))
}

/// "Continue" of the protect step. The two fields are read into wiping types
/// and judged, with the rules of `backend`; the model learns the verdict only.
/// The password goes on beside the effect that sends it to the backend, and is
/// dropped here when the model asks for no such effect. The repeated copy is
/// dropped here in every case.
fn protect_continue(model: &mut FirstRun, form: &FormData, backend: &dyn FirstRunBackend) -> Job {
    let entry = forms::take_passwords(form);
    let verdict = secret::judge(&entry, backend);
    match model.apply(Event::Protect(ProtectEvent::Submitted(verdict))) {
        Outcome::Moved(effect @ Effect::SetPassword(_)) => Job {
            effect,
            carried: Carried::Password(secret::accept(entry)),
        },
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => Job::after(outcome),
    }
}

/// "Check" of the check step. The typed group is read into a wiping type; the
/// model learns its shape only. A group of the right shape goes on beside the
/// effect that checks it; any other is dropped here and nothing is checked, so
/// a slip of the finger does not cost the seed.
fn check_submit(model: &mut FirstRun, form: &FormData) -> Job {
    let answer = forms::take_answer(form);
    let shape = secret::answer_shape(&answer);
    match model.apply(Event::Check(CheckEvent::Submitted(shape))) {
        Outcome::Moved(effect @ Effect::ConfirmGroup) => Job {
            effect,
            carried: Carried::Answer(answer),
        },
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => Job::after(outcome),
    }
}

/// "Unlock". The password field is read into a wiping type; the model learns
/// only that the form was sent. The password goes on beside the effect that
/// opens the account, and is dropped here when the model takes no attempt now
/// (one is running, or the screen has no form).
fn unlock_submit(model: &mut FirstRun, form: &FormData) -> Job {
    let password = forms::take_password(form);
    match model.apply(Event::Unlock(UnlockEvent::Submitted)) {
        Outcome::Moved(effect @ Effect::Unlock(_)) => Job {
            effect,
            carried: Carried::Password(password),
        },
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => Job::after(outcome),
    }
}

/// "Continue" of the restore. The seed field is read into a wiping type; the
/// model learns only that the form was sent. The seed goes on beside the effect
/// that reads it, and is dropped here when the model takes no seed now.
fn restore_continue(model: &mut FirstRun, form: &FormData) -> Job {
    let typed = forms::take_seed(form);
    match model.apply(Event::Restore(RestoreEvent::Submitted)) {
        Outcome::Moved(effect @ Effect::ReadSeed) => Job {
            effect,
            carried: Carried::Seed(typed),
        },
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => Job::after(outcome),
    }
}

/// "Delete this restore" of the question. The password field is read into a wiping
/// type; the model learns only whether something was typed. The password goes on
/// beside the effect that deletes, and is dropped here when the model does not
/// delete now.
fn restore_give_up(model: &mut FirstRun, form: &FormData) -> Job {
    let password = forms::take_password(form);
    let typed = !password.is_empty();
    match model.apply(on_the_way_out(DeletionEvent::Confirmed { typed })) {
        Outcome::Moved(effect @ Effect::GiveUp) => Job {
            effect,
            carried: Carried::Password(password),
        },
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => Job::after(outcome),
    }
}

/// "Show my seed". The model is asked first; only its answer makes the
/// backend build a seed. The spoken words are formatted before the backend is
/// called, the same for every seed. The backend shows the seed once, inside
/// its call, and the node built there goes into `slot`. The model learns which
/// group will be asked back, and nothing of the seed. A seed the model does
/// not put on screen is dropped by [`handle`], as every node is that has no
/// seed screen.
fn seed_show(
    model: &mut FirstRun,
    backend: &dyn FirstRunBackend,
    slot: &SeedSlot,
    texts: &Texts,
) -> Job {
    match model.apply(Event::SeedGate(SeedGateEvent::ShowPressed)) {
        Outcome::Moved(Effect::RevealSeed) => {}
        outcome @ (Outcome::Moved(_) | Outcome::Refused(_)) => return Job::after(outcome),
    }
    let spoken = SpokenWords::of(texts);
    let revealed = driver::reveal(backend, &mut |sheet| {
        slot.hold(seed_grid(&sheet, &spoken));
    });
    Job::after(model.apply(revealed))
}
