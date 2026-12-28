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
//! Every control is the submit button of a form; only the forms of
//! `handlers::FieldForm` carry fields. The page listens for `submit`,
//! for `copy` on the own card, which carries no data, and for `keydown` in an
//! open dialog, where the page script lets only the Escape key through, for
//! `visible` on the end mark of a chat, which carries no text, and on the secret
//! fields for the events that carry no text either. A view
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
use crate::model::first_run::strings::protection_banner;
use crate::model::shell::account::own_username;
use crate::model::shell::{
    EndPlace, Link, Main, Outcome, Page, Shell, ShellEffect, ShellEvent, Whose,
};
use crate::port::chat::{AccountKey, ChatBackend, ChatEvent, LinkState};
use crate::port::choice::{ChoiceStore, RunOnlyChoice};
use crate::port::first_run::{AccountNumber, NoNodes, NodeBackend, Tier};
use crate::port::language::{LanguageStore, RunOnlyLanguage};
use crate::port::senders::SenderPlace;
use crate::port::username::TypedName;
use crate::screens::first_run::BackendHandle;
use crate::screens::locking::LockingPage;
use crate::screens::node_copy::pasteboard;
use crate::shell_driver;
use crate::shell_secret::Asked;
use crate::text::UserText;
use crate::text::shell::bar;

pub mod accessibility;
pub mod account;
pub mod add_modal;
pub mod alias_modal;
pub mod card_column;
pub mod compare;
pub mod composer;
pub mod contact_devices;
pub mod conversation;
pub mod delete_modal;
pub mod delivery;
pub mod details;
pub mod device_name;
pub mod devices;
pub mod forms;
mod grouping;
pub mod handlers;
pub mod history;
pub mod home;
pub mod name_dialog;
pub mod news;
pub mod nodes;
pub mod notices;
pub mod parts;
pub mod password;
pub mod previews;
pub mod profile;
pub mod request_modal;
pub mod request_panel;
pub mod request_texts;
pub mod requests;
mod saved_nodes;
pub mod security;
pub mod settings;
pub mod side;
pub mod strangers;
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

/// The place that keeps whether the chat list shows the last messages, as a
/// value of the root context: it outlives a lock. Without one the choice is kept
/// for this shell only.
#[derive(Clone)]
pub struct PreviewsHandle(pub Rc<dyn ChoiceStore<bool>>);

/// The [`PreviewsHandle`] of the root context, or a place for this shell only.
pub(crate) fn use_previews() -> Rc<dyn ChoiceStore<bool>> {
    use_hook(|| {
        let place = try_consume_context().map(|PreviewsHandle(place)| place);
        kept_or(place, true)
    })
}

/// The place that keeps at which messages of a group a chat names the sender, as
/// a value of the root context: it outlives a lock. Without one the choice is
/// kept for this shell only.
#[derive(Clone)]
pub struct SendersHandle(pub Rc<dyn ChoiceStore<SenderPlace>>);

/// The [`SendersHandle`] of the root context, or a place for this shell only.
pub(crate) fn use_senders() -> Rc<dyn ChoiceStore<SenderPlace>> {
    use_hook(|| {
        let place = try_consume_context().map(|SendersHandle(place)| place);
        kept_or(place, SenderPlace::DEFAULT)
    })
}

/// The place `kept`, or one for this shell only that starts with `value`.
fn kept_or<T: Copy + 'static>(
    kept: Option<Rc<dyn ChoiceStore<T>>>,
    value: T,
) -> Rc<dyn ChoiceStore<T>> {
    kept.unwrap_or_else(|| Rc::new(RunOnlyChoice::new(value)))
}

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
    /// The page said whether the message field of a form is empty: the contact
    /// and the generation of the form.
    field: Callback<(AccountKey, u32, bool)>,
}

impl Desk {
    /// The press of `control`.
    pub(crate) fn press(self, control: ShellControl) {
        self.press.call(control);
    }

    /// The end mark drawn with `place` came into view, or left it. What follows
    /// from it stays on this device: no receipt and no log line.
    pub(crate) fn end_seen(self, place: EndPlace, in_view: bool) {
        self.end.call((place, in_view));
    }

    /// The message field of the form drawn for `with` at `generation` is empty,
    /// or is not. What is typed in it is not said.
    pub(crate) fn field_seen(self, with: AccountKey, generation: u32, empty: bool) {
        self.field.call((with, generation, empty));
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

/// What the app is told of a lock.
#[derive(Clone, Copy)]
struct Locks {
    /// The account begins to close, by a press or by a removal: told in the same
    /// call, so nothing of the account stays on the window over the shell.
    started: Callback<()>,
    /// The account is closed: the app goes back to the unlock screen, with what
    /// the screen says about the lock.
    ended: Callback<LockNote>,
}

/// How the driver applies an event to the model `shell`. The app is told of a
/// lock through `locks`.
fn applier(mut shell: Signal<Shell>, locks: Locks) -> impl FnMut(ShellEvent) -> Outcome {
    move |event| {
        let outcome = shell.write().apply(event);
        if outcome == Outcome::Moved(ShellEffect::Lock) {
            locks.started.call(());
        }
        if let Outcome::Moved(ShellEffect::ReturnToUnlock {
            draft_dropped,
            send_unanswered,
            removed,
            password,
            own_name,
        }) = &outcome
        {
            locks.ended.call(LockNote {
                draft_dropped: *draft_dropped,
                send_unanswered: *send_unanswered,
                removed: *removed,
                password: *password,
                name: own_name.clone(),
            });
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

/// Runs what `asked` says, and what follows it, as a task of the scope that
/// calls this: the root of the shell. A task that finds the app locking drops
/// the secret it was to hand to the port.
fn perform(
    shell: Signal<Shell>,
    locks: Locks,
    backend: &Rc<dyn ChatBackend>,
    nodes: &Rc<dyn NodeBackend>,
    asked: impl Into<Asked>,
) {
    let asked: Asked = asked.into();
    if asked.effect == ShellEffect::None {
        return;
    }
    let (backend, nodes) = (Rc::clone(backend), Rc::clone(nodes));
    spawn(async move {
        if asked.carries() && shell.peek().is_locking() {
            return;
        }
        shell_driver::run(applier(shell, locks), backend, nodes, asked).await;
    });
}

/// The shell from its start, over the chat backend of the root context.
/// `tier` is the protection of this device, for the banner of the protection
/// and for two pages of the settings. `number`
/// is the account number the first run gave, for the same; `typed_username` is
/// the username typed there, for the page that publishes it. `removed` says
/// that this device was removed from the account: the shell locks. `on_lock`
/// runs with the first step of a lock, and `on_locked` once the account is
/// locked and the model holds nothing of it.
#[component]
pub fn ShellScreen(
    tier: Option<Tier>,
    #[props(default)] removed: bool,
    #[props(default)] number: Option<AccountNumber>,
    #[props(default)] typed_username: Option<TypedName>,
    #[props(default)] on_lock: Callback<()>,
    #[props(default)] on_locked: Callback<LockNote>,
) -> Element {
    let previews = use_previews();
    let senders = use_senders();
    let shell = use_signal(|| {
        Shell::new()
            .with_previews(previews.value())
            .with_senders(senders.value())
            .with_account_number(number)
            .with_typed_username(typed_username)
    });
    rsx! {
        ShellView { shell, tier, removed, on_lock, on_locked }
    }
}

/// Runs `lock` once, when it is first drawn: this device was removed from the
/// account.
#[component]
fn LockNow(lock: Callback<()>) -> Element {
    // After the draw: the lock writes the model.
    use_hook(|| spawn(async move { lock.call(()) }));
    rsx! {}
}

/// The root of the shell over the model `shell`: one column that fills the
/// window. At the top the banner that the protection of this device asks for,
/// the banner of a saved node that another node answers for (each while it
/// holds) and the development notice; under it the left bar, the side column
/// and the main pane. While the account closes after a lock, the page of the
/// lock is in the place of all of it.
#[component]
pub fn ShellView(
    shell: Signal<Shell>,
    tier: Option<Tier>,
    #[props(default)] removed: bool,
    #[props(default)] on_lock: Callback<()>,
    #[props(default)] on_locked: Callback<LockNote>,
) -> Element {
    let mut shell = shell;
    let locks = Locks {
        started: on_lock,
        ended: on_locked,
    };
    let backend = use_context::<ChatHandle>().0;
    let pasted_copy = backend.pasted_copy();
    let offsets = use_context::<OffsetHandle>().0;
    let nodes = nodes_of(try_use_context::<BackendHandle>());
    let pasteboard = pasteboard();
    let languages = try_use_context::<LanguageHandle>().map_or_else(
        || Rc::new(RunOnlyLanguage) as Rc<dyn LanguageStore>,
        |handle| handle.0,
    );
    let previews = use_previews();
    let senders = use_senders();
    use_hook({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move || {
            // The account opens once, when the shell is first drawn. On a
            // device that was removed nothing starts.
            if shell.peek().link == Link::Opening && !removed {
                perform(shell, locks, &backend, &nodes, Shell::first_effect());
            }
            spawn(shell_driver::pump(applier(shell, locks), backend, nodes));
        }
    });
    contact_devices::use_over_page(shell, locks, &backend, &nodes);
    let lock_now = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |()| {
            let removal = ShellEvent::Runtime(ChatEvent::Link(LinkState::DeviceRemoved));
            let outcome = applier(shell, locks)(removal);
            if let Outcome::Moved(effect) = outcome {
                perform(shell, locks, &backend, &nodes, effect);
            }
        }
    });
    // Which control opened the open dialog, so the focus goes back to it.
    let focus = use_focus_return(shell.read().dialog_open());
    use_context_provider(|| focus);
    let press = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |control: ShellControl| {
            focus.pressed(control.opener());
            if let Some(language) = handlers::language_of(control) {
                let (kept, effect) =
                    handlers::choose_language(language, &*languages, &mut shell.write());
                if kept {
                    set_language(language);
                }
                perform(shell, locks, &backend, &nodes, effect);
                return;
            }
            let effect = match control {
                ShellControl::Previews => handlers::switch_previews(&*previews, &mut shell.write()),
                ShellControl::Senders(place) => {
                    handlers::choose_senders(place, &*senders, &mut shell.write())
                }
                control => handlers::handle(control, &mut shell.write()),
            };
            match effect {
                ShellEffect::CopyNodeId { op, id } => {
                    let apply = applier(shell, locks);
                    spawn(shell_driver::copy_node_id(
                        pasteboard.as_ref(),
                        op,
                        id,
                        apply,
                        Rc::clone(&backend),
                        Rc::clone(&nodes),
                    ));
                }
                effect => {
                    // The handler applied the press, not the applier.
                    if effect == ShellEffect::Lock {
                        locks.started.call(());
                    }
                    perform(shell, locks, &backend, &nodes, effect);
                }
            }
        }
    });
    let submit = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |(form, data): (FieldForm, Rc<FormData>)| {
            focus.pressed(Some(form.form()));
            let asked = handlers::submit(form, &data, &mut shell.write(), backend.as_ref());
            perform(shell, locks, &backend, &nodes, asked);
        }
    });
    let end = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |(place, in_view)| {
            let effect = handlers::end_seen(place, in_view, &mut shell.write());
            perform(shell, locks, &backend, &nodes, effect);
        }
    });
    let field = use_callback({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move |(with, generation, empty)| {
            let effect = handlers::field_seen(with, generation, empty, &mut shell.write());
            perform(shell, locks, &backend, &nodes, effect);
        }
    });
    use_context_provider(|| Desk {
        press,
        submit,
        end,
        field,
    });
    // The time between two spoken texts about messages that come. A wait that
    // is not the one of the open chat any more is refused by the model.
    let wait = use_memo(move || shell.read().spoken_wait());
    use_effect({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move || {
            if let Some(op) = wait() {
                let (backend, nodes) = (Rc::clone(&backend), Rc::clone(&nodes));
                spawn(shell_driver::end_the_wait(
                    applier(shell, locks),
                    backend,
                    nodes,
                    op,
                ));
            }
        }
    });
    // The time after a press that a question held, apart from the wait above.
    let held = use_memo(move || shell.read().held_wait());
    use_effect({
        let backend = Rc::clone(&backend);
        let nodes = Rc::clone(&nodes);
        move || {
            if let Some(op) = held() {
                let (backend, nodes) = (Rc::clone(&backend), Rc::clone(&nodes));
                spawn(shell_driver::end_the_hold(
                    applier(shell, locks),
                    backend,
                    nodes,
                    op,
                ));
            }
        }
    });
    contact_devices::use_settling(shell, locks, &backend, &nodes);
    card_column::use_own_card(shell);

    let state = shell.read().clone();
    password::use_password_news(state.unsure_unseen());
    if state.is_locking() {
        // A removal found while the account closes is told to the model too: the
        // unlock screen says it, and this page does not.
        return rsx! {
            if removed {
                LockNow { lock: lock_now }
            }
            LockingPage {}
        };
    }
    let now = try_use_context::<NowHandle>().map_or_else(SystemTime::now, |clock| (clock.0)());
    let today = side::day_of(&*offsets, now);
    let held = state.held();
    let empty = held.is_empty() && state.lists_known();
    let open_row = match state.main() {
        Main::Contact(details) => Some(details.account),
        Main::Conversation(chat) => Some(chat.with()),
        Main::Home | Main::Requests(_) => None,
    };
    let details_row = open_row.and_then(|account| state.row(account).cloned());
    let covered = state.add.is_some();
    let own_for_contacts = state
        .me
        .as_ref()
        .and_then(|me| {
            let name = me.name_for_contacts().map(|name| name.text().to_owned());
            name.or_else(|| Some(state.account_number.as_ref()?.text().to_owned()))
        })
        .map(UserText::new);
    let behind_dialog = state.dialog_open();
    let lacks = state.node_lacks_account();
    // A dialog that says what it does has the status region of the page.
    let speaks = !state.dialog_speaks();
    let says = state.name_note_says();
    let on_nodes = state
        .settings
        .as_ref()
        .is_some_and(|settings| settings.page == Page::Nodes);
    let flush = matches!(
        (state.main(), &details_row),
        (Main::Conversation(_), Some(_)) | (Main::Requests(_), _)
    );
    let words = texts();
    rsx! {
        div { id: SHELL_ROOT, class: "shell",
            if removed {
                LockNow { lock: lock_now }
            }
            div { class: "top-row",
                if let Some(notice) = protection_banner(tier) {
                    TierBanner { title: words.plain(notice.title), text: words.plain(notice.text) }
                }
                if let Some(name) = state.own_node.banner() {
                    notices::OtherNodeBanner {
                        name: UserText::new(name.to_owned()),
                        way: !on_nodes,
                        behind_dialog,
                    }
                }
                if lacks {
                    notices::NodeAccountBanner { way: !on_nodes, behind_dialog }
                }
                DevBuildNotice {}
            }
            // One form of the way to the Nodes page for every notice that has it.
            if !on_nodes && notices::lead_to_nodes(&state) {
                Fixed { control: ShellControl::BannerNodes }
            }
            // One form of the lock for each way to it: the user menu, the menu of
            // the settings and a dialog that waits. Outside every layer that is
            // inert.
            Fixed { control: ShellControl::Lock }
            div { class: "shell-body",
                if let Some(settings) = state.settings.clone() {
                    settings::SettingsPage { settings, pages: settings::Pages {
                        nodes: state.nodes.clone(),
                        node_copy: state.node_copy.clone(),
                        devices: state.devices.clone(),
                        device_naming: state.device_naming,
                        security: state.security.clone(),
                        password: state.password.clone(),
                        number: state.account_number.clone(),
                        username: own_username(state.me.as_ref()),
                        profile: state.profile.clone(),
                        username_page: state.username.clone(),
                        strangers: state.strangers.clone(),
                        previews: state.previews,
                        senders: state.senders,
                        tier,
                        pasted_copy,
                    } }
                } else {
                // Everything behind a dialog is inert: no focus, no press.
                div { class: "shell-columns", "inert": inert(behind_dialog),
                Rail {
                    form: ShellControl::Home.form().unwrap_or_default(),
                    label: words.plain(bar::HOME),
                    selected: *state.main() == Main::Home,
                }
                Fixed { control: ShellControl::Home }
                side::Side {
                    column: state.column(),
                    me: state.me.clone(),
                    link: state.link,
                    open: open_row,
                    today,
                    previews: state.previews.value,
                    entry: rsx! {
                        requests::Entry {
                            requests: state.requests.clone(),
                            open: matches!(state.main(), Main::Requests(_)),
                        }
                    },
                }
                // A conversation and the message requests run from edge to edge of
                // the main pane.
                main { class: if flush { "shell-main flush" } else { "shell-main" },
                    notices::LinkNotice { link: state.link, lacks }
                    password::UnsureNotice { change: state.password.state.clone() }
                    notices::UnnamedNotice { messages: state.unnamed.clone(), cuts: state.cuts.clone() }
                    match (state.main().clone(), details_row) {
                        (Main::Contact(details), Some(row)) => rsx! {
                            details::DetailsView {
                                details,
                                paused: state.refused_for_keys(&row),
                                shared: state.names.warns(Whose::Contact, row.account, &row.name),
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
                                    &state.left_unsent(&chat),
                                    state.pending_of(chat.with()),
                                    &chat,
                                ),
                                devices: contact_devices::views_of(&chat, offsets.as_ref()),
                                me: side::name_or_you(state.me.as_ref()),
                                own: state.me.as_ref().map(|me| UserColour::of(me.account.bytes())),
                                composer: state.composer(chat.with()),
                                unread: state.unread(chat.with()),
                                senders: state.senders.value,
                                unsaved: state.unsaved_notice(&chat),
                                emptied: state.deleted == Some(chat.with()),
                                added_by: state.facts(chat.with()).added_by,
                                awaiting: state.awaits_answer(),
                                app_retries: state.app_retries(&row),
                                several_devices: state.active_devices.several(),
                                speaks,
                                gate: state.gate(&chat, &row),
                                mark: state.names.mark(&row),
                                shared: state.names.warns(Whose::Contact, row.account, &row.name),
                                chat,
                                row,
                            }
                        },
                        (Main::Requests(pane), _) => rsx! {
                            requests::RequestsView {
                                shared: state.chosen_shares_a_name(&pane),
                                pane,
                                requests: state.requests.clone(),
                                strangers: state.strangers.clone(),
                                deletable: !held.is_empty(),
                                covered,
                                speaks,
                                today,
                                own: own_for_contacts.clone(),
                            }
                        },
                        (Main::Home | Main::Contact(_) | Main::Conversation(_), _) => rsx! {
                            home::Home { me: state.me.clone(), empty }
                        },
                    }
                }
                }
                if let Some(flow) = state.add.clone() {
                    add_modal::AddModal {
                        flow,
                        card: state.card.clone(),
                        own: own_for_contacts,
                        compares: state.add_compares().is_some(),
                        says,
                        shared: state.added_shares_a_name(),
                    }
                }
                }
                if let Some(erase) = state.erase.clone() {
                    history::EraseModal { erase, rows: held.clone(), says }
                }
                if let Some(alias) = state.alias.clone() {
                    alias_modal::AliasModal { alias, rows: held.clone() }
                }
                if let Some(ask) = state.request_ask.clone() {
                    request_modal::RequestModal { ask, says }
                }
                if let Some(removal) = state.removal.clone() {
                    delete_modal::DeleteModal { removal, rows: held.clone(), says }
                }
            }
        }
    }
}
