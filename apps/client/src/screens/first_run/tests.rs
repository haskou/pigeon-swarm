// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the first-run screens: one render test per state, one wiring test
//! per control, where a secret goes, the kinds of event the flow listens for,
//! and the planted payloads of every slot that shows untrusted text.
//!
//! Every test runs the real root of the flow over the scripted double of the
//! port, and presses a control by a real `submit` of its form.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dioxus::prelude::*;

use super::forms;
use super::handlers::Control;
use super::{BackendHandle, FirstRunFlow};
use crate::model::first_run::{
    CameFrom, CheckNotes, Existing, Finishing, FirstRun, FolderPage, GivingUp, MismatchStep, Names,
    NamesEntry, NamesPhase, NamesProgress, NodeFor, NodeForm, NodePhase, NodeStep, Protect,
    ProtectForm, ProtectNotice, Ready, ReadyFor, ReadyPhase, Restore, Reveal, SeedForm, SeedGate,
    SeedHistory, SeedShown, Session, Setup, Stage, Unlock, Welcome,
};
use crate::model::removed::Question;
use crate::port::chat::Findable;
use crate::port::deletion::{self, DeletionEnd, DeletionRefusal, LeftBehind as Rest, RemainsEnd};
use crate::port::doubles::{
    CHARACTER_SEVEN, Script, ScriptedBackend, account_number, group, node_address, reached_node,
};
use crate::port::first_run::{
    AfterPublish, CreateFault, DisplayName, FindFault, FirstRunBackend, GiveUp, GiveUpCause,
    GroupPlaces, Leftover, MemorySize, NamesFault, NodeEntry, NodeRefusal, OpenAppFault,
    ProtectRefusal, PublishFailure, PublishFault, RemovedBecause, RestoreFault, RestoreLeft,
    SeedFault, SeedProblem, SessionFault, Tier, UnlockFault, Unsendable, UsernameText,
};
use crate::port::password::BrokenRule;
use crate::port::username::{NodeFault, OwnName, UsernameFault};
use crate::screens::removed::deletion::ProfileFolder;
use crate::secret::PasswordRefusal;
use crate::test_probes::{Page, english};
use crate::text::first_run::start_line::StartLine;
use crate::text::{Catalogue, Key, Language, NoArgs};

mod device_state;
mod dialogs;
mod folder;
mod give_up;
mod language;
mod listeners;
mod new_folder;
mod node_account;
mod node_copy;
mod payloads;
mod render;
mod restore;
mod secrets;
mod seed_node;
mod unlock;
mod wiring;

/// The English text of `key`.
fn say(key: Key<NoArgs>) -> String {
    english().plain(key).to_string()
}

/// The node address the tests use. It names no real node.
const NODE: &str = "/dns4/node.test/tcp/4001/p2p/12D3KooWTestNode";

/// The account number the tests use, in the form the account library writes
/// one: four groups of four symbols of its alphabet, upper case, one space
/// between two groups. `tests/sdk_backend.rs` holds the real number to the
/// same form.
const NUMBER: &str = "3MY6 0AH1 K2P9 ZZ7Q";

/// The alphabet of an account number: digits and upper-case letters without
/// `I`, `L`, `O` and `U`.
const NUMBER_ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[test]
fn the_account_number_of_the_tests_has_the_form_of_a_real_one() {
    let groups: Vec<&str> = NUMBER.split(' ').collect();
    assert_eq!(NUMBER.len(), 19);
    assert_eq!(groups.len(), 4);
    for group in groups {
        assert_eq!(group.len(), 4, "{group}");
        assert!(
            group.chars().all(|symbol| NUMBER_ALPHABET.contains(symbol)),
            "{group}"
        );
    }
}

/// The flow in a page, over a scripted backend.
struct Run {
    /// The page.
    page: Page,
    /// The backend of the page: what it answers and what it saw.
    backend: Rc<ScriptedBackend>,
    /// The model as the page last drew it.
    seen: Rc<RefCell<FirstRun>>,
    /// How often the flow asked to close the window.
    closed: Rc<Cell<u32>>,
}

impl Run {
    /// The flow at `stage` with `session`, over a backend for which every call
    /// succeeds.
    fn at(stage: Stage, session: Session) -> Self {
        Self::with(stage, session, Script::all_good())
    }

    /// The flow at `stage` with `session`, over a backend that answers from
    /// `script`.
    fn with(stage: Stage, session: Session, script: Script) -> Self {
        Self::in_language(
            stage,
            session,
            script,
            crate::test_probes::catalogue().0,
            Language::DEFAULT,
        )
    }

    /// The flow at `stage` with `session`, drawn with the messages of
    /// `catalogue` in `language`.
    fn in_language(
        stage: Stage,
        session: Session,
        script: Script,
        catalogue: Rc<Catalogue>,
        language: Language,
    ) -> Self {
        let line = StartLine::of_system("linux");
        Self::on_system(stage, session, script, (catalogue, language), line)
    }

    /// As [`Run::in_language`], on the system whose start line is `line`.
    fn on_system(
        stage: Stage,
        session: Session,
        script: Script,
        words: (Rc<Catalogue>, Language),
        line: StartLine,
    ) -> Self {
        Self::in_folder(stage, session, script, words, line, ProfileFolder(None))
    }

    /// As [`Run::on_system`], with the profile in `folder`.
    fn in_folder(
        stage: Stage,
        session: Session,
        script: Script,
        (catalogue, language): (Rc<Catalogue>, Language),
        line: StartLine,
        folder: ProfileFolder,
    ) -> Self {
        let start = FirstRun::at(stage, session);
        let backend = Rc::new(ScriptedBackend::new(script));
        let seen = Rc::new(RefCell::new(start.clone()));
        let closed = Rc::new(Cell::new(0));
        let page = Page::open_in(catalogue, language, {
            let (backend, seen) = (Rc::clone(&backend), Rc::clone(&seen));
            let closed = Rc::clone(&closed);
            move || {
                let handle: Rc<dyn FirstRunBackend> = backend.clone();
                use_context_provider(|| BackendHandle(handle));
                use_context_provider(|| line);
                use_context_provider(|| folder.clone());
                let closed = Rc::clone(&closed);
                let on_close = use_callback(move |()| closed.set(closed.get() + 1));
                let model = use_signal(|| start.clone());
                seen.replace(model.read().clone());
                rsx! {
                    FirstRunFlow { model, on_close }
                }
            }
        });
        Self {
            page,
            backend,
            seen,
            closed,
        }
    }

    /// The controls that the page shows now.
    fn shown(&self) -> Vec<Control> {
        self.page
            .shown(&Control::ALL, |control| Some(control.form()))
    }

    /// The flow at its start.
    fn new() -> Self {
        Self::at(Stage::Welcome(Welcome::Idle), Session::new())
    }

    /// The flow with a seed on screen: the gate of `session`, and then a real
    /// press of "Show my seed".
    fn with_seed_shown(session: Session) -> Self {
        let mut run = Self::at(gate(), session);
        assert!(run.press(Control::SeedShow));
        assert!(
            matches!(run.stage(), Stage::SeedShown(_)),
            "{:?}",
            run.stage()
        );
        run
    }

    /// Presses `control`: a real submit of its form, with no field. Returns
    /// `true` when the page stopped the navigation.
    fn press(&mut self, control: Control) -> bool {
        self.page.submit(control.form(), &[])
    }

    /// Submits the form of `control` with `fields`.
    fn submit(&mut self, control: Control, fields: &[(&str, &str)]) -> bool {
        self.page.submit(control.form(), fields)
    }

    /// Takes the node at `text` through the node step: connects to it and uses
    /// it. Both presses must be taken.
    #[track_caller]
    fn take_node(&mut self, text: &str) {
        assert!(self.submit(Control::NodeConnect, &[(forms::NODE_ADDRESS, text)]));
        assert!(self.press(Control::NodeUse));
    }

    /// After a failed publication: connects to the node at `text` and uses it.
    #[track_caller]
    fn take_node_again(&mut self, text: &str) {
        assert!(self.submit(
            Control::FinishingNodeConnect,
            &[(forms::NODE_ADDRESS, text)]
        ));
        assert!(self.press(Control::FinishingNodeUse));
    }

    /// The model as the page last drew it.
    fn model(&self) -> FirstRun {
        self.seen.borrow().clone()
    }

    /// The stage of the model.
    fn stage(&self) -> Stage {
        self.model().stage().clone()
    }

    /// The session of the model.
    fn session(&self) -> Session {
        self.model().session().clone()
    }

    /// The page as markup.
    fn html(&self) -> String {
        self.page.html()
    }
}

/// A session after the node step.
fn with_node() -> Session {
    Session::new().node_set(node_address(NODE))
}

/// A session after the profile was made at `tier`.
fn created(tier: Tier) -> Session {
    with_node().tier_set(tier)
}

/// A session after the account was opened at `tier`.
fn opened(tier: Tier) -> Session {
    created(tier).account_number_set(account_number(NUMBER))
}

/// The node step with `text` in its field.
fn node_step(text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Node(NodeStep {
        form: node_form(text, NodePhase::Typing { problem }),
        purpose: NodeFor::NewAccount,
    })
}

/// The node step that shows the node at `text`, reached.
fn node_reached(text: &str) -> Stage {
    Stage::Node(NodeStep {
        form: node_form(text, NodePhase::Reached(reached_node(text))),
        purpose: NodeFor::NewAccount,
    })
}

/// The node form with `text` in its field, in `phase`.
fn node_form(text: &str, phase: NodePhase) -> NodeForm {
    NodeForm {
        entry: NodeEntry::typed(text.to_owned()),
        phase,
    }
}

/// The protect step with `notice`, no field shown and no question.
fn protect(notice: Option<ProtectNotice>) -> Stage {
    Stage::Protect(Protect::Editing(ProtectForm {
        notice,
        reveal: Reveal {
            password: false,
            repeat: false,
        },
        dialog: false,
    }))
}

/// The protect step while the key store cannot answer, with or without the
/// question "Use password only?".
fn protect_without_key_store(dialog: bool) -> Stage {
    Stage::Protect(Protect::Editing(ProtectForm {
        notice: Some(ProtectNotice::Refused(ProtectRefusal::KeyStoreTemporary)),
        reveal: Reveal {
            password: false,
            repeat: false,
        },
        dialog,
    }))
}

/// The gate with no fault.
const fn gate() -> Stage {
    Stage::SeedGate(SeedGate::Idle { fault: None })
}

/// The check step that asks for group 7.
fn check() -> Stage {
    Stage::CheckNotes(CheckNotes {
        group: group(7),
        malformed: false,
        reveal: false,
        asked: false,
    })
}

/// The creation that failed with `fault`.
const fn create_failed(fault: CreateFault, dialog: bool) -> Stage {
    Stage::Finishing(Finishing::CreateFailed { fault, dialog })
}

/// The publication that failed with `fault`, with `text` in the address field.
fn node_fault(fault: PublishFault, text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Finishing(Finishing::NodeFault {
        fault,
        form: node_form(text, NodePhase::Typing { problem }),
    })
}

/// An account signed for [`NODE`] and not confirmed, after `fault`.
fn not_confirmed(fault: Option<PublishFault>) -> Stage {
    Stage::Finishing(Finishing::NotConfirmed {
        fault,
        node: node_address(NODE),
        form: None,
    })
}

/// The form for another address of the node of [`not_confirmed`].
fn other_address(form: NodeForm) -> Stage {
    Stage::Finishing(Finishing::NotConfirmed {
        fault: None,
        node: node_address(NODE),
        form: Some(form),
    })
}

/// An account whose records can never be sent again.
fn unsendable(why: Unsendable) -> Stage {
    Stage::Finishing(Finishing::Unsendable {
        why,
        node: node_address(NODE),
    })
}

/// The page `page` of a folder that takes no new account.
const fn folder(page: FolderPage) -> Stage {
    Stage::Welcome(Welcome::Folder(page))
}

/// Every page of such a folder.
const FOLDER_PAGES: [FolderPage; 13] = [
    FolderPage::KeyFileAlone { waiting: true },
    FolderPage::KeyFileAlone { waiting: false },
    FolderPage::KeyFileKept,
    FolderPage::Deleting,
    FolderPage::Ended(RemainsEnd::OpenElsewhere),
    FolderPage::Ended(RemainsEnd::Left(deletion::LeftBehind::KeyStoreEntry)),
    FolderPage::Ended(RemainsEnd::Left(deletion::LeftBehind::KeyStoreNote)),
    FolderPage::Ended(RemainsEnd::Left(deletion::LeftBehind::DamagedNote)),
    FolderPage::Ended(RemainsEnd::NotFinished),
    FolderPage::UnusableKeyFile,
    FolderPage::DatabaseAlone,
    FolderPage::NotRead,
    FolderPage::Missing,
];

/// Everything the removal of an account that was never signed can leave.
const LEFTOVERS: [Leftover; 6] = [
    Leftover::Account,
    Leftover::KeyFile,
    Leftover::KeyStore(Rest::KeyStoreEntry),
    Leftover::KeyStore(Rest::KeyStoreNote),
    Leftover::KeyStore(Rest::DamagedNote),
    Leftover::NotRead,
];

/// A removal that left `left`.
const fn not_all_removed(left: Leftover) -> Stage {
    Stage::Finishing(Finishing::NotAllRemoved(left))
}

/// The answer of a publication that failed with `fault` and left `left`.
const fn publish_failure(fault: PublishFault, left: AfterPublish) -> PublishFailure {
    PublishFailure { fault, left }
}

/// Every state of an account that is not finished, but the ones of the form
/// for another address.
fn unfinished_states() -> Vec<(String, Stage, Session)> {
    let mut all: Vec<(String, Stage, Session)> = std::iter::once(None)
        .chain(PUBLISH_FAULTS.map(Some))
        .map(|fault| (format!("not confirmed {fault:?}"), not_confirmed(fault)))
        .chain(UNSENDABLE.map(|why| (format!("unsendable {why:?}"), unsendable(why))))
        .chain([
            (
                "sending again".to_owned(),
                Stage::Finishing(Finishing::SendingAgain {
                    node: node_address(NODE),
                }),
            ),
            (
                "opening what was sent".to_owned(),
                Stage::Finishing(Finishing::OpeningSent),
            ),
            (
                "never signed".to_owned(),
                Stage::Finishing(Finishing::NeverSigned),
            ),
            (
                "asking to remove".to_owned(),
                Stage::Finishing(Finishing::AskingToRemove { waiting: false }),
            ),
            (
                "asking to remove, just drawn".to_owned(),
                Stage::Finishing(Finishing::AskingToRemove { waiting: true }),
            ),
            ("removing".to_owned(), Stage::Finishing(Finishing::Removing)),
        ])
        .chain(LEFTOVERS.map(|left| (format!("left {left:?}"), not_all_removed(left))))
        .map(|(name, stage)| (name, stage, created(Tier::PasswordOnly)))
        .collect();
    for (name, phase) in [
        ("typing", NodePhase::Typing { problem: None }),
        (
            "refused",
            NodePhase::Typing {
                problem: Some(NodeRefusal::IdChanged),
            },
        ),
        ("checking", NodePhase::Checking),
        ("reached", NodePhase::Reached(reached_node(NODE))),
        ("saving", NodePhase::Saving(reached_node(NODE))),
    ] {
        all.push((
            format!("other address {name}"),
            other_address(node_form(NODE, phase)),
            created(Tier::PasswordOnly),
        ));
    }
    all
}

/// A session on the way to a restore, after the node step.
fn restoring() -> Session {
    with_node().setup_set(Setup::Restore)
}

/// The seed form with `problem` under its field.
const fn restore_form(problem: Option<SeedProblem>) -> Stage {
    Stage::Restore(Restore::Form(SeedForm {
        problem,
        removed: None,
        revealed: false,
    }))
}

/// The node step of a restore, before the seed or for another node.
fn node_for(purpose: NodeFor) -> Stage {
    Stage::Node(NodeStep {
        form: node_form("", NodePhase::Typing { problem: None }),
        purpose,
    })
}

/// Every reason a typed seed is not taken, with one and with two groups.
fn seed_problems() -> [SeedProblem; 7] {
    [
        SeedProblem::TooShort,
        SeedProblem::Character(CHARACTER_SEVEN),
        SeedProblem::TooLong,
        SeedProblem::BetweenForms,
        SeedProblem::Groups(GroupPlaces::new(vec![7])),
        SeedProblem::Groups(GroupPlaces::new(vec![2, 16])),
        SeedProblem::Unclassified,
    ]
}

/// Every reason a node gave no answer about an account.
const FIND_FAULTS: [FindFault; 6] = [
    FindFault::Unreachable,
    FindFault::AddressRefused,
    FindFault::Refused,
    FindFault::DeviceListMissing,
    FindFault::RecordsRefused,
    FindFault::Unclassified,
];

/// The states of the restore after the seed was read.
fn looked_states() -> Vec<(String, Stage, Session)> {
    let number = || account_number(NUMBER);
    let mut all = vec![
        Restore::Looking { number: number() },
        Restore::Found { number: number() },
        Restore::NoAccount { number: number() },
    ];
    all.extend(FIND_FAULTS.map(|fault| Restore::NodeProblem {
        number: number(),
        fault,
    }));
    all.into_iter()
        .map(|state| {
            let name = format!("restore {state:?}");
            (name, Stage::Restore(state), restoring())
        })
        .collect()
}

/// Every state on the way to a restore: its node steps, its protect step, the
/// seed and what the node said.
fn restore_states() -> Vec<(String, Stage, Session)> {
    let mut states = vec![
        (
            "node of a restore".to_owned(),
            node_for(NodeFor::Restore),
            restoring(),
        ),
        (
            "another node of a restore".to_owned(),
            node_for(NodeFor::RestoreElsewhere {
                number: account_number(NUMBER),
            }),
            restoring(),
        ),
        (
            "protect of a restore".to_owned(),
            protect(None),
            restoring(),
        ),
        ("restore form".to_owned(), restore_form(None), restoring()),
        (
            "restore form, shown".to_owned(),
            Stage::Restore(Restore::Form(SeedForm {
                problem: None,
                removed: None,
                revealed: true,
            })),
            restoring(),
        ),
        (
            "restore reading".to_owned(),
            Stage::Restore(Restore::Reading),
            restoring(),
        ),
    ];
    for problem in seed_problems() {
        states.push((
            format!("restore form {problem:?}"),
            restore_form(Some(problem)),
            restoring(),
        ));
    }
    states.extend(looked_states());
    states.extend(attempt_states());
    states
}

/// Every cause of a restore that did not end.
fn restore_faults() -> Vec<RestoreFault> {
    let mut all = vec![
        RestoreFault::DevicesChanged,
        RestoreFault::ListNotTaken,
        RestoreFault::DeviceNotListed,
        RestoreFault::DeviceRemoved,
        RestoreFault::RemovalNotShown,
        RestoreFault::ProfileExists,
        RestoreFault::OpenElsewhere,
        RestoreFault::OtherAccount,
        RestoreFault::Stuck,
        RestoreFault::LastStepRefused,
        RestoreFault::OtherNode {
            node: node_address(NODE),
            hours: 5,
        },
        RestoreFault::Memory,
        RestoreFault::KeyStoreTemporary,
        RestoreFault::KeyStoreUnusable,
        RestoreFault::NoProfile,
        RestoreFault::Unclassified,
    ];
    all.extend(FIND_FAULTS.map(RestoreFault::Node));
    all
}

/// The seed form after a restore that had stopped was removed.
const fn removed_form(because: RemovedBecause) -> Restore {
    Restore::Form(SeedForm {
        problem: None,
        removed: Some(because),
        revealed: false,
    })
}

/// A session on the way to the end of a restore that stopped. Its profile
/// exists, and nobody named the level.
fn finishing_a_restore() -> Session {
    with_node()
        .setup_set(Setup::StoppedRestore)
        .tier_set(Tier::Unrecognised)
}

/// The screen that says how to restore in a new folder, reached from `from`.
const fn new_folder_from(from: CameFrom) -> Restore {
    Restore::NewFolder { from }
}

/// The states on the way out of a restore that can never be finished.
fn give_up_states() -> Vec<(Restore, Session)> {
    let session = || finishing_a_restore().setup_set(Setup::GivingUp(GiveUpCause::Stuck));
    let ready = Question {
        waiting: false,
        ..Question::opened()
    };
    let refused = DeletionRefusal::Password(UnlockFault::WrongPasswordOrFactor);
    let mut all = vec![
        (Restore::Form(SeedForm::empty()), session()),
        (Restore::GiveUp(GivingUp::Checking), session()),
    ];
    for cause in [GiveUpCause::DeviceRemoved, GiveUpCause::Stuck] {
        let why = GiveUp { cause, contacts: 2 };
        let questions = [Question::opened(), ready, Question::again(0, refused)];
        all.extend(questions.map(|question| {
            let state = GivingUp::Asking { why, question };
            (Restore::GiveUp(state), finishing_a_restore())
        }));
        all.push((
            Restore::GiveUp(GivingUp::Running { why, attempt: 0 }),
            session(),
        ));
    }
    for end in [
        DeletionEnd::Left(Rest::KeyStoreEntry),
        DeletionEnd::Left(Rest::KeyStoreNote),
        DeletionEnd::Left(Rest::DamagedNote),
    ] {
        all.push((Restore::GiveUp(GivingUp::Ended(end)), with_node()));
    }
    // A part of the profile may still be there.
    all.push((
        Restore::GiveUp(GivingUp::Ended(DeletionEnd::NotFinished)),
        with_node().tier_set(Tier::Unrecognised),
    ));
    for because in [RemovedBecause::Deleted, RemovedBecause::GivenUp] {
        all.push((removed_form(because), restoring()));
    }
    // A try to give it up that ended for another reason keeps the offer.
    let fault = RestoreFault::Node(FindFault::Unreachable);
    let left = RestoreLeft::Kept;
    all.push((Restore::Failed { fault, left }, session()));
    all
}

/// The states of the restore itself, and of one that stopped half way.
fn attempt_states() -> Vec<(String, Stage, Session)> {
    let mut all = vec![
        (Restore::Stopped { listed: None }, finishing_a_restore()),
        (Restore::Form(SeedForm::empty()), finishing_a_restore()),
        (new_folder_from(CameFrom::ExistingAccount), Session::new()),
        (
            new_folder_from(CameFrom::Unlock(Unlock::fresh(None))),
            Session::new(),
        ),
        (
            new_folder_from(CameFrom::Folder(FolderPage::UnusableKeyFile)),
            Session::new(),
        ),
        (
            new_folder_from(CameFrom::Folder(FolderPage::DatabaseAlone)),
            Session::new(),
        ),
        (
            new_folder_from(CameFrom::Endless(RestoreFault::Stuck)),
            finishing_a_restore(),
        ),
        (Restore::Restoring, restoring()),
        (Restore::OpeningSession, restoring()),
        (
            Restore::SessionFailed(SessionFault::KeyStoreTemporary),
            restoring(),
        ),
        (
            Restore::SessionFailed(SessionFault::Unclassified),
            restoring(),
        ),
        (removed_form(RemovedBecause::NothingWasSent), restoring()),
        (removed_form(RemovedBecause::KeyRevoked), restoring()),
    ];
    all.extend(give_up_states());
    for fault in restore_faults() {
        for (left, session) in [
            (RestoreLeft::Nothing, restoring()),
            (RestoreLeft::Kept, finishing_a_restore()),
        ] {
            let fault = fault.clone();
            all.push((Restore::Failed { fault, left }, session));
        }
    }
    let mut states: Vec<_> = all
        .into_iter()
        .map(|(state, session)| {
            let name = format!("restore {state:?}, to {:?}", session.setup());
            (name, Stage::Restore(state), session)
        })
        .collect();
    states.push((
        "node of a stopped restore".to_owned(),
        node_for(NodeFor::StoppedRestore),
        finishing_a_restore(),
    ));
    for phase in [
        ReadyPhase::Shown,
        ReadyPhase::Opening,
        ReadyPhase::Failed(OpenAppFault::Unclassified),
    ] {
        states.push((
            format!("restored, {phase:?}"),
            restored_at(phase),
            opened(Tier::SystemLogin).setup_set(Setup::Restore),
        ));
    }
    states.push((
        "restored in the place of a deletion".to_owned(),
        ready_for(ReadyFor::NotGivenUp, ReadyPhase::Shown),
        opened(Tier::SystemLogin).setup_set(Setup::GivingUp(GiveUpCause::Stuck)),
    ));
    states
}

/// The last screen of a restored account, with the hand-over at `phase`.
fn restored_at(phase: ReadyPhase) -> Stage {
    ready_for(ReadyFor::RestoredAccount, phase)
}

/// The last screen of the restored account `account`.
fn ready_for(account: ReadyFor, phase: ReadyPhase) -> Stage {
    Stage::Ready(Ready {
        node: node_address(NODE),
        tier: Tier::SystemLogin,
        account_number: account_number(NUMBER),
        username: None,
        account,
        phase,
    })
}

/// What a person typed on the names form.
fn entry(display_name: &str, username: &str, findable: Findable) -> NamesEntry {
    NamesEntry {
        display_name: DisplayName::typed(display_name.to_owned()),
        username: UsernameText::typed(username.to_owned()),
        findable,
    }
}

/// The names step: the form, with what the last submit left.
fn names(fault: Option<NamesFault>, last: Option<NamesEntry>) -> Stage {
    Stage::Names(Names {
        phase: NamesPhase::Editing {
            fault: fault.map(Into::into),
            last,
        },
        published_name: None,
    })
}

/// The last screen at `tier`, as it first shows.
fn ready(tier: Tier) -> Stage {
    ready_at(tier, ReadyPhase::Shown)
}

/// The last screen of a password-only account that holds the username `held`.
fn ready_named(held: OwnName) -> Stage {
    let Stage::Ready(shown) = ready(Tier::PasswordOnly) else {
        panic!("the last screen");
    };
    let username = Some(held);
    Stage::Ready(Ready { username, ..shown })
}

/// The last screen at `tier`, with the hand-over at `phase`.
fn ready_at(tier: Tier, phase: ReadyPhase) -> Stage {
    Stage::Ready(Ready {
        node: node_address(NODE),
        tier,
        account_number: account_number(NUMBER),
        username: None,
        account: ReadyFor::NewAccount,
        phase,
    })
}

/// Every state the flow can draw, with a name for a failed assertion. The
/// seed screens are in the list without a seed: a seed is on screen only after
/// a press of "Show my seed", which the tests of the seed do.
fn every_state() -> Vec<(String, Stage, Session)> {
    let mut states = vec![
        (
            "welcome".to_owned(),
            Stage::Welcome(Welcome::Idle),
            Session::new(),
        ),
        (
            "welcome starting".to_owned(),
            Stage::Welcome(Welcome::Starting),
            Session::new(),
        ),
        (
            "welcome after an unfinished setup".to_owned(),
            Stage::Welcome(Welcome::Interrupted),
            Session::new(),
        ),
        (
            "welcome on a refused system".to_owned(),
            Stage::Welcome(Welcome::TargetRefused),
            Session::new(),
        ),
        (
            "existing".to_owned(),
            Stage::ExistingAccount(Existing::Choosing),
            Session::new(),
        ),
        (
            "existing looks at the folder".to_owned(),
            Stage::ExistingAccount(Existing::Looking),
            Session::new(),
        ),
        ("node".to_owned(), node_step("", None), Session::new()),
        (
            "node refused".to_owned(),
            node_step("not an address", Some(NodeRefusal::Malformed)),
            Session::new(),
        ),
        ("protect".to_owned(), protect(None), with_node()),
        (
            "protect question".to_owned(),
            protect_without_key_store(true),
            with_node(),
        ),
        (
            "protect reading the offer".to_owned(),
            Stage::Protect(Protect::Reading),
            with_node(),
        ),
        (
            "protect checking".to_owned(),
            Stage::Protect(Protect::Checking),
            with_node(),
        ),
        (
            "protect with the level offered".to_owned(),
            protect(None),
            with_node().offered_tier_set(Tier::SystemLogin),
        ),
        (
            "gate question".to_owned(),
            Stage::SeedGate(SeedGate::CancelAsked { fault: None }),
            with_node(),
        ),
        (
            "seed".to_owned(),
            Stage::SeedShown(SeedShown::Shown {
                group: group(7),
                new_seed: false,
            }),
            with_node(),
        ),
        (
            "seed question".to_owned(),
            Stage::SeedShown(SeedShown::CancelAsked {
                group: group(7),
                new_seed: true,
            }),
            with_node(),
        ),
    ];
    states.extend(states_after_the_seed());
    states.extend(states_of_every_variant());
    states.extend(restore_states());
    states.extend(unlock::every_unlock_state());
    states
}

/// The states from the check of the notes on, one of each kind.
fn states_after_the_seed() -> Vec<(String, Stage, Session)> {
    vec![
        ("check".to_owned(), check(), with_node()),
        (
            "check malformed".to_owned(),
            Stage::CheckNotes(CheckNotes {
                group: group(16),
                malformed: true,
                reveal: true,
                asked: false,
            }),
            with_node(),
        ),
        (
            "check question".to_owned(),
            Stage::CheckNotes(CheckNotes {
                group: group(7),
                malformed: false,
                reveal: false,
                asked: true,
            }),
            with_node(),
        ),
        (
            "mismatch".to_owned(),
            Stage::Mismatch(MismatchStep::Shown),
            with_node(),
        ),
        (
            "mismatch question".to_owned(),
            Stage::Mismatch(MismatchStep::CancelAsked),
            with_node(),
        ),
        (
            "creating".to_owned(),
            Stage::Finishing(Finishing::Creating),
            with_node(),
        ),
        (
            "publishing".to_owned(),
            Stage::Finishing(Finishing::Publishing),
            created(Tier::PasswordOnly),
        ),
        (
            "opening".to_owned(),
            Stage::Finishing(Finishing::Opening),
            created(Tier::SystemLogin),
        ),
        (
            "create question".to_owned(),
            create_failed(CreateFault::KeyStoreTemporary, true),
            with_node(),
        ),
        (
            "names publishing".to_owned(),
            Stage::Names(Names {
                phase: NamesPhase::Publishing {
                    progress: NamesProgress::Username,
                    entry: entry("Ada", "ada", Findable::ByName),
                },
                published_name: None,
            }),
            opened(Tier::SystemLogin),
        ),
    ]
}

/// The states of the node form that no fault of the publication or of the
/// step 1 draws: the wait, the node that answered, the one being saved, and the
/// node that answered on the retry.
fn node_form_states() -> Vec<(String, Stage, Session)> {
    let step = |phase| {
        Stage::Node(NodeStep {
            form: node_form(NODE, phase),
            purpose: NodeFor::NewAccount,
        })
    };
    vec![
        (
            "node checking".to_owned(),
            step(NodePhase::Checking),
            Session::new(),
        ),
        (
            "node reached".to_owned(),
            node_reached(NODE),
            Session::new(),
        ),
        (
            "node saving".to_owned(),
            step(NodePhase::Saving(reached_node(NODE))),
            Session::new(),
        ),
        (
            "publish node reached".to_owned(),
            Stage::Finishing(Finishing::NodeFault {
                fault: PublishFault::Unreachable,
                form: node_form(NODE, NodePhase::Reached(reached_node(NODE))),
            }),
            created(Tier::PasswordOnly),
        ),
    ]
}

/// The states that differ by one variant of a refusal, a fault, a history or
/// a level of protection.
fn states_of_every_variant() -> Vec<(String, Stage, Session)> {
    let mut states = Vec::new();
    for page in FOLDER_PAGES {
        states.push((format!("folder {page:?}"), folder(page), Session::new()));
    }
    for notice in protect_notices() {
        states.push((
            format!("protect {notice:?}"),
            protect(Some(notice)),
            with_node(),
        ));
    }
    for history in SEED_HISTORIES {
        states.push((
            format!("gate {history:?}"),
            gate(),
            with_node().seed_history_set(history),
        ));
    }
    for fault in SEED_FAULTS {
        states.push((
            format!("gate {fault:?}"),
            Stage::SeedGate(SeedGate::Idle { fault: Some(fault) }),
            with_node(),
        ));
    }
    for fault in CREATE_FAULTS {
        states.push((
            format!("create {fault:?}"),
            create_failed(fault, false),
            with_node(),
        ));
    }
    for fault in PUBLISH_FAULTS {
        states.push((
            format!("publish {fault:?}"),
            node_fault(fault, NODE, None),
            created(Tier::PasswordOnly),
        ));
    }
    states.extend(unfinished_states());
    states.extend(node_form_states());
    states.extend(node_account::states());
    for fault in SESSION_FAULTS {
        states.push((
            format!("open {fault:?}"),
            Stage::Finishing(Finishing::OpenFailed(fault)),
            created(Tier::SystemLogin),
        ));
    }
    for fault in NAMES_FAULTS {
        states.push((
            format!("names {fault:?}"),
            names(
                Some(fault),
                Some(entry("Ada", "ada", Findable::FullUsernameOnly)),
            ),
            opened(Tier::PasswordOnly),
        ));
    }
    for tier in TIERS {
        states.push((
            format!("names at {tier:?}"),
            names(None, None),
            opened(tier),
        ));
        states.push((format!("ready at {tier:?}"), ready(tier), opened(tier)));
        states.push((
            format!("ready, opening, at {tier:?}"),
            ready_at(tier, ReadyPhase::Opening),
            opened(tier),
        ));
        states.push((
            format!("ready, open failed, at {tier:?}"),
            ready_at(tier, ReadyPhase::Failed(OpenAppFault::Unclassified)),
            opened(tier),
        ));
    }
    states
}

/// Every refusal of a password by the backend.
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

/// Every notice about a password that was not handed on.
const KEPT_NOTICES: [ProtectNotice; 5] = [
    ProtectNotice::NotSent(PasswordRefusal::Mismatch),
    ProtectNotice::NotSent(PasswordRefusal::EdgeSpace),
    ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::TooShort)),
    ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::Character(
        CHARACTER_SEVEN,
    ))),
    ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::Refused)),
];

/// Every notice of the protect step.
fn protect_notices() -> Vec<ProtectNotice> {
    let mut notices = KEPT_NOTICES.to_vec();
    notices.extend(PROTECT_REFUSALS.map(ProtectNotice::Refused));
    notices
}

/// Every history of a seed.
const SEED_HISTORIES: [SeedHistory; 4] = [
    SeedHistory::First,
    SeedHistory::Discarded,
    SeedHistory::Interrupted,
    SeedHistory::LeftAtUnlock,
];

/// Every fault of the seed calls.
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
    PublishFault::Unreachable,
    PublishFault::Refused,
    PublishFault::AddressRefused,
    PublishFault::NotServedBack,
    PublishFault::Unclassified,
    PublishFault::RegistrationClosed,
    PublishFault::NodeFull,
];

/// Every reason the kept records can never be sent again.
const UNSENDABLE: [Unsendable; 3] = [
    Unsendable::RecordsDoNotMatch,
    Unsendable::DeviceRemoved,
    Unsendable::Damaged,
];

/// Every fault of the open that a screen shows. Without a password the unlock
/// gate asks for it in its place.
const SESSION_FAULTS: [SessionFault; 2] =
    [SessionFault::KeyStoreTemporary, SessionFault::Unclassified];

/// Every fault of the names step.
const NAMES_FAULTS: [NamesFault; 9] = [
    NamesFault::DisplayNameRefused,
    NamesFault::Username(UsernameFault::Character),
    NamesFault::Username(UsernameFault::TooSoon { hours: 7 }),
    NamesFault::Username(UsernameFault::Node(NodeFault::NameKept)),
    NamesFault::Username(UsernameFault::Node(NodeFault::NotAdmitted)),
    NamesFault::Username(UsernameFault::Unreachable),
    NamesFault::Unreachable,
    NamesFault::Refused,
    NamesFault::Unclassified,
];

/// Every level of protection.
const TIERS: [Tier; 4] = [
    Tier::Hardware,
    Tier::SystemLogin,
    Tier::PasswordOnly,
    Tier::Unrecognised,
];

#[test]
fn the_lists_of_variants_hold_every_variant() {
    // A new variant fails to compile here until it is in its list above.
    for refusal in PROTECT_REFUSALS {
        match refusal {
            ProtectRefusal::ProfileExists
            | ProtectRefusal::ProfileOpenElsewhere
            | ProtectRefusal::TargetRefused
            | ProtectRefusal::KeyStoreTemporary
            | ProtectRefusal::KeyStoreLost
            | ProtectRefusal::MemoryShort { .. }
            | ProtectRefusal::AllocFailed
            | ProtectRefusal::PasswordTooShort
            | ProtectRefusal::PasswordCharacter(_)
            | ProtectRefusal::PasswordRefused
            | ProtectRefusal::Unclassified => {}
        }
    }
    for fault in SEED_FAULTS {
        match fault {
            SeedFault::CouldNotMake
            | SeedFault::AlreadyShown
            | SeedFault::NotShown
            | SeedFault::NoSeed => {}
        }
    }
    for fault in CREATE_FAULTS {
        match fault {
            CreateFault::NotConfirmed
            | CreateFault::ProfileExists
            | CreateFault::ProfileOpenElsewhere
            | CreateFault::TargetRefused
            | CreateFault::IncompleteCreation
            | CreateFault::KeyStoreTemporary
            | CreateFault::KeyStoreLost
            | CreateFault::MemoryShort { .. }
            | CreateFault::AllocFailed
            | CreateFault::Unclassified => {}
        }
    }
    for fault in PUBLISH_FAULTS {
        match fault {
            PublishFault::Unreachable
            | PublishFault::Refused
            | PublishFault::AddressRefused
            | PublishFault::NotServedBack
            | PublishFault::RegistrationClosed
            | PublishFault::NodeFull
            | PublishFault::Unclassified => {}
        }
    }
    for why in UNSENDABLE {
        match why {
            Unsendable::RecordsDoNotMatch | Unsendable::DeviceRemoved | Unsendable::Damaged => {}
        }
    }
    for left in LEFTOVERS {
        match left {
            Leftover::Account
            | Leftover::KeyFile
            | Leftover::KeyStore(Rest::KeyStoreEntry | Rest::KeyStoreNote | Rest::DamagedNote)
            | Leftover::NotRead => {}
        }
    }
    for fault in NAMES_FAULTS {
        match fault {
            NamesFault::DisplayNameRefused
            | NamesFault::Username(_)
            | NamesFault::Unreachable
            | NamesFault::Refused
            | NamesFault::Unclassified => {}
        }
    }
    for tier in TIERS {
        match tier {
            Tier::Hardware | Tier::SystemLogin | Tier::PasswordOnly | Tier::Unrecognised => {}
        }
    }
    for history in SEED_HISTORIES {
        match history {
            SeedHistory::First
            | SeedHistory::Discarded
            | SeedHistory::Interrupted
            | SeedHistory::LeftAtUnlock => {}
        }
    }
    assert!(every_state().len() > 50);
}

#[test]
fn the_list_of_the_faults_of_the_open_holds_every_one_with_a_screen() {
    // As above: a new variant fails to compile until it is in its list, or
    // named here as one that no screen shows.
    for fault in SESSION_FAULTS {
        match fault {
            SessionFault::KeyStoreTemporary | SessionFault::Unclassified => {}
            SessionFault::PasswordGone => panic!("no screen shows {fault:?}"),
        }
    }
}

#[test]
fn the_list_of_folder_pages_holds_every_page() {
    // As above: a new page fails to compile until it is in its list.
    for page in FOLDER_PAGES {
        match page {
            FolderPage::KeyFileAlone { .. }
            | FolderPage::KeyFileKept
            | FolderPage::Deleting
            | FolderPage::Ended(
                RemainsEnd::OpenElsewhere | RemainsEnd::Left(_) | RemainsEnd::NotFinished,
            )
            | FolderPage::UnusableKeyFile
            | FolderPage::DatabaseAlone
            | FolderPage::NotRead
            | FolderPage::Missing => {}
        }
    }
}

#[test]
fn the_lists_of_a_restore_hold_every_variant() {
    // As above: a new variant fails to compile until it is in its list.
    for problem in seed_problems() {
        match problem {
            SeedProblem::TooShort
            | SeedProblem::Character(_)
            | SeedProblem::TooLong
            | SeedProblem::BetweenForms
            | SeedProblem::Groups(_)
            | SeedProblem::Unclassified => {}
        }
    }
    for fault in FIND_FAULTS {
        match fault {
            FindFault::Unreachable
            | FindFault::AddressRefused
            | FindFault::Refused
            | FindFault::DeviceListMissing
            | FindFault::RecordsRefused
            | FindFault::Unclassified => {}
        }
    }
    assert!(restore_states().len() > 20);
}
