// SPDX-License-Identifier: AGPL-3.0-only
//! First run: the screens that create an account, or restore the one of a
//! recovery seed.
//!
//! The flow is one component in one page, with no route and no history entry,
//! so nothing leaves it silently. [`FirstRunFlow`] is its root: it owns the
//! model, the place of the seed node and the two callbacks every control ends
//! in. A step view only draws the state it is handed. Its controls say which
//! [`Control`] was used and hand over the event of their form; the handler,
//! the driver task that follows it and the seed node all live in the root, so
//! none of them goes away when a step view does.
//!
//! The seed node is held by the root alone, in a value of its own scope: it
//! is no context value and no prop, so no component of the page can ask for
//! it. The root draws the seed screen itself, as a plain function that is
//! handed the node for that one draw.
//!
//! The page listens for `submit`, `toggle`, `copy`, `cut` and `keydown`, and
//! for nothing else: with any other listener the page script would send what
//! is typed in a password field before its form is submitted. `keydown` is
//! heard in an open dialog and, before one is open, by the Escape scope of the
//! seed gate, the shown seed, the check and the mismatch screens, which
//! presses the cancel control of the screen. `copy` and `cut` carry no data;
//! the page script lets only the Escape key through, so `keydown` carries no
//! character either. The root hears `copy` and `cut` on every screen and stops
//! them while a seed is on screen.

use std::rc::Rc;

use dioxus::html::SerializedFormData;
use dioxus::prelude::*;

use crate::components::action::ActionForm;
use crate::components::banner::TierBanner;
use crate::components::dialog::use_focus_return;
use crate::components::marker::{DevBuildNotice, MarkerKind, TodoMarker};
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::driver::{self, Carried};
use crate::model::first_run::strings::{self, NotBuilt, Notice, Tone};
use crate::model::first_run::{
    CameFrom, Effect, Event, Finishing, FinishingEvent, FirstRun, FolderEvent, MismatchStep,
    NodeFor, NodeStep, Outcome, Protect, Restore, SeedGate, SeedShown, Session, Stage, Welcome,
    WelcomeEvent,
};
use crate::port::first_run::{FirstRunBackend, Tier};
use crate::screens::node_copy::pasteboard;

pub mod another_store;
pub mod cancel_dialog;
pub mod check;
pub mod device_state;
pub mod existing;
pub mod finishing;
pub mod folder;
pub mod forms;
pub mod handlers;
pub mod mismatch;
pub mod names;
pub mod node;
pub mod node_list;
pub mod protect;
pub mod ready;
pub mod restore;
pub mod seed_gate;
pub mod seed_shown;
pub mod seed_slot;
pub mod unlock;
pub mod welcome;

#[cfg(test)]
mod tests;

use handlers::{Control, Toggle};
use seed_slot::SeedSlot;

/// The account backend, as the value of the root context.
///
/// It is a pointer to the one backend of the process, which has custody of the
/// seed that waits for its check. It is never copied by value and cannot be
/// printed.
#[derive(Clone)]
pub struct BackendHandle(pub Rc<dyn FirstRunBackend>);

/// What a handler leaves to do: an effect of the model and the secret that
/// travels with it. It cannot be printed or copied.
pub struct Job {
    /// What the driver must perform.
    pub effect: Effect,
    /// The secret the effect needs, if any.
    pub carried: Carried,
}

impl Job {
    /// Nothing to do.
    #[must_use]
    pub const fn nothing() -> Self {
        Self::of(Effect::None)
    }

    /// The effect `effect`, with no secret.
    #[must_use]
    pub const fn of(effect: Effect) -> Self {
        Self {
            effect,
            carried: Carried::Nothing,
        }
    }

    /// What follows an event that carried no secret: the effect of the model,
    /// or nothing when the model refused the event.
    #[must_use]
    pub fn after(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Moved(effect) => Self::of(effect),
            Outcome::Refused(_) => Self::nothing(),
        }
    }
}

/// The id of the root element of the flow.
pub const FLOW_ROOT: &str = "first-run";

/// The way from a control to the root of the flow. A step view gets it from
/// the context; it holds two callbacks and no state.
#[derive(Clone, Copy)]
pub(crate) struct Flow {
    /// A control was used: which one, and the data of its form.
    submit: Callback<(Control, Rc<FormData>)>,
    /// Show or Hide of a secret field was pressed.
    toggle: Callback<Toggle>,
    /// The question about a removal stood for the wait of its answer.
    stood: Callback<()>,
}

impl Flow {
    /// The submit of the form of `control`. The page never navigates.
    pub(crate) fn submit(self, control: Control, event: &FormEvent) {
        event.prevent_default();
        self.submit.call((control, event.data()));
    }

    /// The use of the control `control` that takes no field, as the key
    /// Escape does it in a dialog: the same handler as the submit of its form,
    /// with the data of an empty form.
    pub(crate) fn press(self, control: Control) {
        let form = FormData::new(SerializedFormData::new(String::new(), Vec::new()));
        self.submit.call((control, Rc::new(form)));
    }

    /// Show or Hide of the secret field `which`. The event carries no data.
    pub(crate) fn toggle(self, which: Toggle) {
        self.toggle.call(which);
    }

    /// Lets the answer that removes be pressed.
    pub(crate) fn question_stood(self) {
        self.stood.call(());
    }
}

/// The empty form of a control that takes no field. Its button sits anywhere
/// on the screen and names this form, so pressing it sends no field value.
#[component]
pub(crate) fn Act(control: Control) -> Element {
    let flow = use_context::<Flow>();
    rsx! {
        ActionForm { id: control.form(), onsubmit: move |event: FormEvent| flow.submit(control, &event) }
    }
}

/// A notice of the flow, drawn as its box.
#[component]
pub(crate) fn NoticeBox(notice: Notice) -> Element {
    let words = texts();
    let kind = match notice.tone {
        Tone::Info => NoteKind::Info,
        Tone::Warn => NoteKind::Warn,
        Tone::Danger => NoteKind::Danger,
    };
    rsx! {
        Note { kind, title: words.plain(notice.title), text: words.plain(notice.text) }
    }
}

/// The marker of a part that is not built yet.
#[component]
pub(crate) fn Unbuilt(
    part: NotBuilt,
    #[props(default)] kind: MarkerKind,
    #[props(default)] anchor: Option<&'static str>,
) -> Element {
    rsx! {
        TodoMarker { what: part.what, kind, anchor }
    }
}

/// The first-run flow from its start, as the window shows it.
#[component]
pub fn FirstRunScreen() -> Element {
    let model = use_signal(FirstRun::new);
    rsx! {
        FirstRunFlow { model }
    }
}

/// Starts what a handler left to do. What answers at once is done before this
/// returns, so a typed group is checked inside the handler of its form. The
/// rest runs as a task of the scope that calls this: the root of the flow.
pub(crate) fn start(mut model: Signal<FirstRun>, backend: &Rc<dyn FirstRunBackend>, job: Job) {
    let (effect, carried) = driver::run_sync(
        &mut |event: Event| model.write().apply(event),
        backend.as_ref(),
        job.effect,
        job.carried,
    );
    if effect == Effect::None {
        return;
    }
    spawn(driver::run(
        move |event: Event| model.write().apply(event),
        Rc::clone(backend),
        effect,
        carried,
    ));
}

/// The launch check: the flow looks at the profile folder once, so a folder
/// that holds an account opens on its unlock gate. Call it once, from the
/// root of the window; the check runs as a task of the calling scope, so it
/// writes the model after the first draw, never during one.
pub fn launch(mut model: Signal<FirstRun>, backend: Rc<dyn FirstRunBackend>) {
    spawn(async move {
        let job = Job::after(model.write().apply(Event::Welcome(WelcomeEvent::Launched)));
        start(model, &backend, job);
    });
}

/// `true` while a question covers the screen of `stage`: the one place that
/// knows which states draw a dialog. The step views draw the dialog from the
/// same state, and a render test holds the two in step.
const fn dialog_open(stage: &Stage) -> bool {
    match stage {
        Stage::SeedGate(SeedGate::CancelAsked { .. })
        | Stage::SeedShown(SeedShown::CancelAsked { .. })
        | Stage::Mismatch(MismatchStep::CancelAsked)
        | Stage::Finishing(Finishing::AskingToRemove { .. }) => true,
        Stage::CheckNotes(notes) => notes.asked,
        Stage::Unlock(unlock) => unlock.asks_about_the_old_store(),
        Stage::Protect(Protect::Editing(form)) => form.dialog,
        Stage::Finishing(Finishing::CreateFailed { dialog, .. }) => *dialog,
        Stage::Protect(Protect::Reading | Protect::Checking)
        | Stage::SeedGate(SeedGate::Idle { .. })
        | Stage::SeedShown(SeedShown::Shown { .. })
        | Stage::Mismatch(MismatchStep::Shown)
        | Stage::Finishing(
            Finishing::Creating
            | Finishing::Publishing
            | Finishing::Opening
            | Finishing::NodeFault { .. }
            | Finishing::NotConfirmed { .. }
            | Finishing::SendingAgain { .. }
            | Finishing::OpeningSent
            | Finishing::Unsendable { .. }
            | Finishing::NeverSigned
            | Finishing::Removing
            | Finishing::NotAllRemoved(_)
            | Finishing::OpenFailed(_),
        )
        | Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_) => false,
    }
}

/// The banner the protection `tier` asks for at the top of the window.
const fn banner(tier: Option<Tier>) -> Option<Notice> {
    match tier {
        Some(Tier::PasswordOnly) => Some(strings::PASSWORD_ONLY_BANNER),
        Some(Tier::Hardware | Tier::SystemLogin | Tier::Unrecognised) | None => None,
    }
}

/// The banner of the unlock gate, for the level `tier` its key file named or,
/// once the account is open, the level the opened account names.
/// It fails closed: a level that is not known before the password, or one
/// this build has no name for, gets the banner of a key protected by the
/// password alone, never less. Only a key file that names the system login or
/// the hardware goes without it.
pub(crate) const fn unlock_banner(tier: Option<Tier>) -> Option<Notice> {
    match tier {
        Some(Tier::Hardware | Tier::SystemLogin) => None,
        Some(Tier::PasswordOnly | Tier::Unrecognised) | None => Some(strings::PASSWORD_ONLY_BANNER),
    }
}

/// The banner of the window at `stage` with the session `session`. The node
/// step of an account the unlock opened keeps the banner of the gate, and so
/// does the way to a new folder from there: the folder is still the one of the
/// gate.
const fn window_banner(stage: &Stage, session: &Session) -> Option<Notice> {
    match stage {
        Stage::Unlock(unlock)
        | Stage::Restore(Restore::NewFolder {
            from: CameFrom::Unlock(unlock),
        }) => unlock_banner(unlock.tier),
        Stage::Node(NodeStep {
            purpose: NodeFor::OpenedAccount { .. },
            ..
        }) => unlock_banner(session.tier()),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_) => banner(session.tier()),
    }
}

/// The top row of the window: the banner `banner`, when there is one, and the
/// notice of a development build.
pub(crate) fn top_row(banner: Option<Notice>) -> Element {
    let words = texts();
    rsx! {
        div { class: "top-row",
            if let Some(notice) = banner {
                TierBanner { title: words.plain(notice.title), text: words.plain(notice.text) }
            }
            DevBuildNotice {}
        }
    }
}

/// The root of the first-run flow over the model `model`: one column that
/// fills the window. At the top a row of its own: the banner of a device that
/// is protected by its password alone (when there is one) and the development
/// notice. Under it the stage: the screen of the current stage, which scrolls
/// when it is taller than the room it has. A dialog covers the stage only.
/// Nothing lies over anything. `on_close` closes the window.
#[component]
pub fn FirstRunFlow(model: Signal<FirstRun>, #[props(default)] on_close: Callback<()>) -> Element {
    let mut model = model;
    let backend = use_context::<BackendHandle>().0;
    let pasteboard = pasteboard();
    // The place of the seed node. No signal, so writing it marks nothing
    // dirty; and no context value, so only this scope reaches it.
    let slot = use_hook(|| Rc::new(SeedSlot::empty()));
    // Which control opened the open dialog, so the focus goes back to it.
    let focus = use_focus_return(dialog_open(model.read().stage()));
    use_context_provider(|| focus);
    let submit = use_callback({
        let (backend, slot) = (Rc::clone(&backend), Rc::clone(&slot));
        move |(control, form): (Control, Rc<FormData>)| {
            focus.pressed(Some(control.form()));
            let job = handlers::handle(
                control,
                &mut model.write(),
                &form,
                backend.as_ref(),
                &slot,
                &texts(),
            );
            match job {
                Job {
                    effect: Effect::CopyNodeId { op, id },
                    ..
                } => {
                    let apply = move |event: Event| model.write().apply(event);
                    spawn(driver::copy_node_id(pasteboard.as_ref(), op, id, apply));
                }
                Job {
                    effect: Effect::CloseApp,
                    ..
                } => on_close.call(()),
                job => start(model, &backend, job),
            }
        }
    });
    let toggle = use_callback(move |which: Toggle| handlers::toggle(which, &mut model.write()));
    let stood = use_callback(move |()| {
        let at_the_start = matches!(model.peek().stage(), Stage::Welcome(_));
        model.write().apply(if at_the_start {
            Event::Welcome(WelcomeEvent::Folder(FolderEvent::QuestionStood))
        } else {
            Event::Finishing(FinishingEvent::QuestionStood)
        });
    });
    let flow = Flow {
        submit,
        toggle,
        stood,
    };
    use_context_provider(|| flow);

    let pasted_copy = backend.pasted_copy();
    let (stage, session, generation, copy) = {
        let state = model.read();
        (
            state.stage().clone(),
            state.session().clone(),
            state.forms().value(),
            state.node_copy().cloned(),
        )
    };
    // Copy and Cut of the whole page, while a seed is on screen. The event
    // comes up to this element from wherever the command started.
    let guard = move |event: ClipboardEvent| {
        if handlers::seed_on_screen(&model.peek()) {
            event.prevent_default();
        }
    };
    rsx! {
        div { id: FLOW_ROOT, class: "flow", oncopy: guard, oncut: guard,
            {top_row(window_banner(&stage, &session))}
            // The dialogs of the step views are placed in the stage, the
            // nearest positioned box: the window has no position of its own.
            div { class: "stage",
                main { class: "window",
                    match stage {
                        Stage::Welcome(Welcome::Folder(page)) => rsx! { folder::FolderView { page } },
                        Stage::Welcome(state) => rsx! { welcome::WelcomeView { state, deleted: session.deleted() } },
                        Stage::ExistingAccount(_) => rsx! { existing::ExistingView {} },
                        Stage::Node(state) => rsx! { node::NodeView { state, copy } },
                        Stage::Protect(state) => rsx! {
                            protect::ProtectView {
                                state,
                                generation,
                                offered: session.offered_tier(),
                                setup: session.setup(),
                            }
                        },
                        Stage::SeedGate(state) => rsx! {
                            seed_gate::SeedGateView { state, history: session.seed_history() }
                        },
                        // No component: the node is no prop and no context value.
                        Stage::SeedShown(state) => seed_shown::seed_shown_view(state, flow, slot.node()),
                        Stage::CheckNotes(state) => rsx! { check::CheckView { state, generation } },
                        Stage::Mismatch(state) => rsx! { mismatch::MismatchView { state } },
                        Stage::Finishing(state) => rsx! { finishing::FinishingView { state, copy } },
                        Stage::Names(state) => rsx! { names::NamesView { state } },
                        Stage::Ready(state) => rsx! { ready::ReadyView { state } },
                        Stage::Unlock(unlock) => rsx! {
                            div { class: "unlock-column",
                                unlock::UnlockView { unlock, generation, locked: session.lock_note() }
                                if node_list::shown_beside(unlock.state) {
                                    node_list::NodeListPanel {}
                                }
                            }
                        },
                        Stage::Restore(state) => rsx! {
                            restore::RestoreView {
                                state,
                                generation,
                                copy: pasted_copy,
                                setup: session.setup(),
                            }
                        },
                    }
                }
            }
        }
    }
}
