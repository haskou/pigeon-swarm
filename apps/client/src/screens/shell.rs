// SPDX-License-Identifier: AGPL-3.0-only
//! The shell: the app after the first run.
//!
//! [`ShellScreen`] is its root. It owns the shell model and starts two tasks
//! when it is first drawn: the driver of the open of the account, and the
//! pump that hands every event of the chat runtime to the model. Both belong
//! to the root, so they outlive every view under it, and they end with the
//! page: when the window closes, the page drops, and with it the chat
//! backend, whose drop stops the runtime and closes the account.
//!
//! Every control is the submit button of a form; the forms of
//! `handlers::FieldForm` carry fields. The page listens for `submit`,
//! for `copy` on the own card, which carries no data, and for `keydown` in an
//! open dialog, where the page script lets only the Escape key through, and for
//! `visible` on the end mark of a chat, which carries no text. A view
//! draws the state it is handed and says which control was pressed or which
//! form was sent; the handler runs in the root.

use std::rc::Rc;
use std::sync::Arc;
use std::time::SystemTime;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::LocalOffset;
#[cfg(test)]
use pigeon_platform::utc_offset::UtcOffset;

use crate::components::action::ActionForm;
use crate::components::banner::TierBanner;
use crate::components::dialog::{inert, use_focus_return};
use crate::components::marker::DevBuildNotice;
use crate::components::rail::Rail;
use crate::components::texts::{set_language, texts};
use crate::components::user_colour::UserColour;
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::PASSWORD_ONLY_BANNER;
use crate::model::shell::account::own_username;
use crate::model::shell::{EndPlace, Link, Main, Outcome, Page, Shell, ShellEffect, ShellEvent};
use crate::port::chat::ChatBackend;
use crate::port::first_run::{AccountNumber, NoNodes, NodeBackend, Tier};
use crate::port::language::{LanguageStore, RunOnlyLanguage};
use crate::port::username::TypedName;
use crate::screens::first_run::BackendHandle;
use crate::screens::node_copy::pasteboard;
use crate::shell_driver;
use crate::text::UserText;
use crate::text::shell::bar;

pub mod account;
pub mod add_modal;
pub mod alias_modal;
pub mod card_column;
pub mod compare;
pub mod conversation;
pub mod delete_modal;
pub mod delivery;
pub mod details;
pub mod devices;
pub mod forms;
pub mod handlers;
pub mod history;
pub mod home;
pub mod nodes;
pub mod notices;
pub mod parts;
pub mod profile;
pub mod request_modal;
pub mod request_panel;
pub mod requests;
pub mod settings;
pub mod side;
pub mod stream;
pub mod username;
pub mod who_is_this;

#[cfg(test)]
mod tests;

use handlers::{FieldForm, ShellControl};

/// The chat backend, as a value of the root context. Only the shell takes it
/// from there. It cannot be printed.
#[derive(Clone)]
pub struct ChatHandle(pub Rc<dyn ChatBackend>);

/// The place that keeps the choice of language, as a value of the root context.
/// Without one the shell keeps the choice for this run only.
#[derive(Clone)]
pub struct LanguageHandle(pub Rc<dyn LanguageStore>);

/// The source of the local UTC offset, as a value of the root context: the
/// clock and the day line of a message are drawn in local time through it, and
/// nothing else of the page reads the time zone. It cannot be printed.
#[derive(Clone)]
pub struct OffsetHandle(pub Arc<dyn LocalOffset>);

/// The clock that says which messages are of today, as a value of the root
/// context. Without one the clock of the device says it.
#[derive(Clone, Copy)]
pub struct NowHandle(pub fn() -> SystemTime);

/// A source that answers the same offset for every instant: the test double.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct FixedOffset(pub(crate) UtcOffset);

#[cfg(test)]
impl LocalOffset for FixedOffset {
    fn offset_at(&self, _instant: SystemTime) -> UtcOffset {
        self.0
    }
}

#[cfg(test)]
impl OffsetHandle {
    /// A source that answers `offset` for every instant.
    pub(crate) fn fixed(offset: UtcOffset) -> Self {
        Self(Arc::new(FixedOffset(offset)))
    }

    /// A source that answers UTC: the local time of a test is the stored one.
    pub(crate) fn utc() -> Self {
        Self::fixed(UtcOffset::UTC)
    }
}

/// The id of the root element of the shell.
pub const SHELL_ROOT: &str = "shell";

/// The way from a control to the root of the shell: two callbacks, no state.
#[derive(Clone, Copy)]
pub(crate) struct Desk {
    /// A control was pressed.
    press: Callback<ShellControl>,
    /// A form with a field was sent: which one, and its data.
    submit: Callback<(FieldForm, Rc<FormData>)>,
    /// The page said whether an end mark is in view.
    end: Callback<(EndPlace, bool)>,
}

impl Desk {
    /// The press of `control`.
    pub(crate) fn press(self, control: ShellControl) {
        self.press.call(control);
    }

    /// The end mark drawn with `place` came into view, or left it. No receipt
    /// and no log line follows from it.
    pub(crate) fn end_seen(self, place: EndPlace, in_view: bool) {
        self.end.call((place, in_view));
    }

    /// The submit of the form `form`. The page never navigates.
    pub(crate) fn submit(self, form: FieldForm, event: &FormEvent) {
        event.prevent_default();
        self.submit.call((form, event.data()));
    }
}

/// The empty form of a control with a fixed form id. Its button sits anywhere
/// on the screen and names this form.
#[component]
pub(crate) fn Fixed(control: ShellControl) -> Element {
    let desk = use_context::<Desk>();
    let Some(id) = control.form() else {
        return rsx! {};
    };
    rsx! {
        ActionForm { id, onsubmit: move |_| desk.press(control) }
    }
}

/// How the driver applies an event to the model `shell`. When the account is
/// locked, the model is the shell of a new window and `on_locked` goes back to
/// the unlock screen, with what the screen says about a draft.
fn applier(
    mut shell: Signal<Shell>,
    on_locked: Callback<LockNote>,
) -> impl FnMut(ShellEvent) -> Outcome {
    move |event| {
        let outcome = shell.write().apply(event);
        if let Outcome::Moved(ShellEffect::ReturnToUnlock { draft_dropped }) = outcome {
            on_locked.call(LockNote { draft_dropped });
        }
        outcome
    }
}

/// The node backend of the window: the one of the first run, which keeps
/// serving the node calls after the account is open. A window without one
/// (a screen drawn on its own) asks no node: every call answers that the node
/// is not reached.
fn nodes_of(handle: Option<BackendHandle>) -> Rc<dyn NodeBackend> {
    handle.map_or_else(
        || Rc::new(NoNodes) as Rc<dyn NodeBackend>,
        |handle| handle.0 as Rc<dyn NodeBackend>,
    )
}

/// Runs `effect`, and what follows it, as a task of the scope that calls
/// this: the root of the shell.
fn perform(
    shell: Signal<Shell>,
    on_locked: Callback<LockNote>,
    backend: &Rc<dyn ChatBackend>,
    nodes: &Rc<dyn NodeBackend>,
    effect: ShellEffect,
) {
    if effect == ShellEffect::None {
        return;
    }
    spawn(shell_driver::run(
        applier(shell, on_locked),
        Rc::clone(backend),
        Rc::clone(nodes),
        effect,
    ));
}

/// The shell from its start, over the chat backend of the root context.
/// `tier` is the protection of this device, for the banner of a device
/// protected by its password alone and for the Devices page. `number` is the
/// account number the first run gave, for the Account page; `typed_username` is
/// the username typed there, for the page that publishes it. `on_locked` runs
/// once the account is locked and the model holds nothing of it.
#[component]
pub fn ShellScreen(
    tier: Option<Tier>,
    #[props(default)] number: Option<AccountNumber>,
    #[props(default)] typed_username: Option<TypedName>,
    #[props(default)] on_locked: Callback<LockNote>,
) -> Element {
    let shell = use_signal(|| {
        Shell::new()
            .with_account_number(number)
            .with_typed_username(typed_username)
    });
    rsx! {
        ShellView { shell, tier, on_locked }
    }
}

/// The root of the shell over the model `shell`: one column that fills the
/// window. At the top the banner of a device protected by its password alone,
/// the banner of a saved node that another node answers for (each while it
/// holds) and the development notice; under it the left bar, the side column
/// and the main pane.
#[component]
pub fn ShellView(
    shell: Signal<Shell>,
    tier: Option<Tier>,
    #[props(default)] on_locked: Callback<LockNote>,
) -> Element {
    let mut shell = shell;
    let backend = use_context::<ChatHandle>().0;
    let offsets = use_context::<OffsetHandle>().0;
    let nodes = nodes_of(try_use_context::<BackendHandle>());
    let pasteboard = pasteboard();
    let languages = try_use_context::<LanguageHandle>().map_or_else(
        || Rc::new(RunOnlyLanguage) as Rc<dyn LanguageStore>,
        |handle| handle.0,
    );
    use_hook({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move || {
            // The account opens once, when the shell is first drawn.
            if shell.peek().link == Link::Opening {
                perform(shell, on_locked, &backend, &nodes, Shell::first_effect());
            }
            spawn(shell_driver::pump(
                applier(shell, on_locked),
                backend,
                nodes,
            ));
        }
    });
    // Which control opened the open dialog, so the focus goes back to it.
    let focus = use_focus_return(shell.read().dialog_open());
    use_context_provider(|| focus);
    let press = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |control: ShellControl| {
            focus.pressed(control.form());
            if let Some(language) = handlers::language_of(control) {
                let current = texts().language();
                let (kept, effect) =
                    handlers::choose_language(language, current, &*languages, &mut shell.write());
                if kept {
                    set_language(language);
                }
                perform(shell, on_locked, &backend, &nodes, effect);
                return;
            }
            let effect = handlers::handle(control, &mut shell.write());
            match effect {
                ShellEffect::CopyNodeId { op, id } => {
                    let apply = applier(shell, on_locked);
                    spawn(shell_driver::copy_node_id(
                        pasteboard.as_ref(),
                        op,
                        id,
                        apply,
                        Rc::clone(&backend),
                        Rc::clone(&nodes),
                    ));
                }
                effect => perform(shell, on_locked, &backend, &nodes, effect),
            }
        }
    });
    let submit = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |(form, data): (FieldForm, Rc<FormData>)| {
            focus.pressed(Some(form.form()));
            let effect = handlers::submit(form, &data, &mut shell.write());
            perform(shell, on_locked, &backend, &nodes, effect);
        }
    });
    let end = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |(place, in_view)| {
            let effect = handlers::end_seen(place, in_view, &mut shell.write());
            perform(shell, on_locked, &backend, &nodes, effect);
        }
    });
    use_context_provider(|| Desk { press, submit, end });

    let state = shell.read().clone();
    let now = try_use_context::<NowHandle>().map_or_else(SystemTime::now, |clock| (clock.0)());
    let today = side::day_of(&*offsets, now);
    let banner = matches!(tier, Some(Tier::PasswordOnly)).then_some(PASSWORD_ONLY_BANNER);
    let held = state.held();
    let empty = held.is_empty() && state.lists_known();
    let open_row = match &state.main {
        Main::Contact(details) => Some(details.account),
        Main::Conversation(chat) => Some(chat.with),
        Main::Home | Main::Requests(_) => None,
    };
    let details_row = open_row.and_then(|account| state.row(account).cloned());
    let covered = state.add.is_some();
    let own_for_contacts = state
        .me
        .as_ref()
        .map(|me| UserText::new(me.name_for_contacts().text().to_owned()));
    let behind_dialog = state.dialog_open();
    // These two dialogs say what they do: the status region of the page is theirs.
    let speaks = state.add.is_none() && state.alias.is_none();
    let on_nodes = state
        .settings
        .as_ref()
        .is_some_and(|settings| settings.page == Page::Nodes);
    let flush = matches!(
        (&state.main, &details_row),
        (Main::Conversation(_), Some(_)) | (Main::Requests(_), _)
    );
    let words = texts();
    rsx! {
        div { id: SHELL_ROOT, class: "shell",
            div { class: "top-row",
                if let Some(notice) = banner {
                    TierBanner { title: words.plain(notice.title), text: words.plain(notice.text) }
                }
                if let Some(name) = state.own_node.banner() {
                    notices::OtherNodeBanner {
                        name: UserText::new(name.to_owned()),
                        way: !on_nodes,
                        behind_dialog,
                    }
                }
                DevBuildNotice {}
            }
            div { class: "shell-body",
                if let Some(settings) = state.settings.clone() {
                    settings::SettingsPage { settings, pages: settings::Pages {
                        nodes: state.nodes.clone(),
                        node_copy: state.node_copy.clone(),
                        devices: state.devices.clone(),
                        number: state.account_number.clone(),
                        username: own_username(state.me.as_ref()),
                        profile: state.profile.clone(),
                        username_page: state.username.clone(),
                        tier,
                    } }
                } else {
                // Everything behind a dialog is inert: no focus, no press.
                div { class: "shell-columns", "inert": inert(behind_dialog),
                Rail {
                    form: ShellControl::Home.form().unwrap_or_default(),
                    label: words.plain(bar::HOME),
                    selected: state.main == Main::Home,
                }
                Fixed { control: ShellControl::Home }
                side::Side {
                    column: state.column(),
                    me: state.me.clone(),
                    link: state.link,
                    open: open_row,
                    today,
                    entry: rsx! {
                        requests::Entry {
                            requests: state.requests.clone(),
                            open: matches!(state.main, Main::Requests(_)),
                        }
                    },
                }
                // A conversation and the message requests run from edge to edge of
                // the main pane.
                main { class: if flush { "shell-main flush" } else { "shell-main" },
                    notices::OpenNotice { link: state.link }
                    notices::UnnamedNotice { messages: state.unnamed.clone(), cuts: state.cuts.clone() }
                    match (state.main.clone(), details_row) {
                        (Main::Contact(details), Some(row)) => rsx! {
                            details::DetailsView {
                                details,
                                row,
                                covered,
                                unalias: state.unalias,
                                own: own_for_contacts.clone(),
                            }
                        },
                        (Main::Conversation(chat), Some(row)) => rsx! {
                            conversation::ConversationView {
                                shown: conversation::shown_of(
                                    &state.drawn(&chat),
                                    offsets.as_ref(),
                                    state.drawn_local(&chat),
                                    state.pending_of(chat.with),
                                    &chat,
                                ),
                                me: side::name_or_you(state.me.as_ref()),
                                own: state.me.as_ref().map(|me| UserColour::of(me.account.bytes())),
                                composer: state.composer(chat.with),
                                emptied: state.deleted == Some(chat.with),
                                awaiting: state.awaits_answer(),
                                app_retries: state.app_retries(&row),
                                several_devices: state.active_devices.several(),
                                speaks,
                                chat,
                                row,
                            }
                        },
                        (Main::Requests(pane), _) => rsx! {
                            requests::RequestsView { pane, requests: state.requests.clone(), covered, today }
                        },
                        (Main::Home | Main::Contact(_) | Main::Conversation(_), _) => rsx! {
                            home::Home { me: state.me.clone(), empty }
                        },
                    }
                }
                }
                if let Some(flow) = state.add.clone() {
                    add_modal::AddModal { flow, card: state.card.clone(), own: own_for_contacts }
                }
                }
                if let Some(erase) = state.erase.clone() {
                    history::EraseModal { erase, rows: held.clone() }
                }
                if let Some(alias) = state.alias.clone() {
                    alias_modal::AliasModal { alias, rows: held.clone() }
                }
                if let Some(ask) = state.request_ask.clone() {
                    request_modal::RequestModal { ask, count: state.requests.rows().len() }
                }
                if let Some(removal) = state.removal.clone() {
                    delete_modal::DeleteModal { removal, rows: held.clone() }
                }
            }
        }
    }
}
