// SPDX-License-Identifier: AGPL-3.0-only
//! The settings pages: the privacy page with the card of the message requests
//! (`strangers`), the one of the last messages in the chat list (`previews`)
//! and its message history card, the language page, the accessibility page
//! (`accessibility`), the Nodes page (`nodes`),
//! the Account page (`account`) with the page of the own username over it
//! (`username`), the Devices page (`devices`), and the Security and recovery
//! page (`security`), which draws its own title.
//!
//! Seven pages exist; the other page of the menu is a not-built marker. The
//! privacy card shows how full the history is, and one form with the choice
//! (keep every message, or the newest ones of each chat) and the number. The
//! form is read when Save is pressed, so a number out of range is refused on
//! the page, under the field, and nothing is asked of the account library. A
//! retention that deletes messages asks first.
//!
//! The number field is hidden by the style sheet while "Keep every message"
//! is chosen; with no style sheet it is always shown.

use dioxus::prelude::*;

use super::accessibility::AccessibilityView;
use super::account::AccountView;
use super::device_name::DeviceNameDialog;
use super::devices::DevicesView;
use super::handlers::{FieldForm, KEEP_ALL, KEEP_CHOICE, KEEP_NEWEST, ShellControl};
use super::nodes::{
    NEWS_ID, NodesView, QuestionDialog, WithoutDialog, form_open, title_takes_focus,
};
use super::previews::PreviewsCard;
use super::profile::form_open as profile_form_open;
use super::security::{SecurityView, Title};
use super::strangers::StrangersCard;
use super::username::{UsernameDialog, UsernameView};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog, Opener, inert};
use crate::components::field::{Field, FieldState};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::marker::Unbuilt;
use crate::components::note::NoticeBox;
use crate::components::radio::{ChoiceCard, RadioCard};
use crate::components::texts::texts;
use crate::model::node_copy::NodeCopy;
use crate::model::shell::account::OwnUsername;
use crate::model::shell::strings::SETTINGS_PAGES;
use crate::model::shell::strings::history::keep_fault;
use crate::model::shell::strings::language as language_strings;
use crate::model::shell::{
    Choice, DeviceNaming, DevicesPage, KeepPage, LanguageNote, NodesPage, Page, PasswordPage,
    ProfilePage, Read, Save, SecurityPage, StoredChoice, Strangers, UsernamePage,
};
use crate::port::first_run::{AccountNumber, Tier};
use crate::port::pasted_seed::PastedCopy;
use crate::port::senders::SenderPlace;
use crate::port::space::{KEEP_MAX, KEEP_MIN};
use crate::text::Language;
use crate::text::UserText;
use crate::text::arguments::{Figured, Limits, Percent};
use crate::text::history::{erase, keep, settings as page};
use crate::text::profile::page as profile_key;
use crate::text::shell::accessibility;
use crate::text::shell::language as choice;
use crate::text::shell::nodes as node_key;
use crate::text::shell::side;
use crate::text::username::page as username_key;

/// The space used from which the meter turns orange: the person is told in
/// colour and in words that the history is nearly full.
const NEARLY_FULL_FROM: u8 = 90;

/// The id of the marker of the page of the menu that is not built.
const PAGES_MARKER: &str = "shell-settings-pages-marker";

/// The limits of the number of messages to keep, as the texts take them.
const LIMITS: Limits = Limits {
    min: KEEP_MIN as u64,
    max: KEEP_MAX as u64,
};

/// What the pages of the settings show, besides the state of the settings
/// itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Pages {
    /// The Nodes page.
    pub nodes: NodesPage,
    /// The last press of a Copy button of the Nodes page.
    pub node_copy: Option<NodeCopy>,
    /// The Devices page.
    pub devices: DevicesPage,
    /// The change of the name of an own device, for the same page.
    pub device_naming: DeviceNaming,
    /// The Security and recovery page.
    pub security: SecurityPage,
    /// The change of the password, for the same page.
    pub password: PasswordPage,
    /// The account number, for the Account page and the Security and recovery
    /// page.
    pub number: Option<AccountNumber>,
    /// The own username, for the Account page.
    pub username: OwnUsername,
    /// The own profile, for the Account page.
    pub profile: ProfilePage,
    /// The page of the own username, over the Account page.
    pub username_page: UsernamePage,
    /// The setting that refuses strangers, for the privacy page.
    pub strangers: Strangers,
    /// Whether the chat list shows the last messages, for the privacy page.
    pub previews: StoredChoice<bool>,
    /// Where a chat names the sender, for the accessibility page.
    pub senders: StoredChoice<SenderPlace>,
    /// The protection of this device, for the Devices page and the Security and
    /// recovery page.
    pub tier: Option<Tier>,
    /// What happens to a pasted seed, for the check of the paper copy.
    pub pasted_copy: PastedCopy,
}

/// The settings page over the whole shell, with the state `settings` of its
/// pages.
#[component]
pub fn SettingsPage(settings: KeepPage, pages: Pages) -> Element {
    let Pages {
        nodes,
        node_copy,
        devices,
        device_naming,
        security,
        password,
        number,
        username,
        profile,
        username_page,
        strangers,
        previews,
        senders,
        tier,
        pasted_copy,
    } = pages;
    let words = texts();
    let confirming = match settings.save {
        Save::Confirming(keep) => Some(keep.rows()),
        Save::Idle | Save::Saving { .. } | Save::Saved(_) | Save::Failed(_) => None,
    };
    let behind_dialog = settings.dialog_open(&nodes, device_naming, &username_page);
    let page = settings.page;
    let question = nodes.dialog.clone();
    let can_remove = nodes.can_remove();
    let without = nodes.without().map(|(node, why)| (node.clone(), why));
    let takes_focus = page == Page::Nodes && title_takes_focus(&nodes);
    let title = match settings.page {
        Page::Account if username_page.open => Some(username_key::TITLE),
        Page::Account if profile_form_open(&profile) => Some(profile_key::EDIT_TITLE),
        Page::Account => Some(page::MENU_ACCOUNT),
        Page::Devices => Some(page::MENU_DEVICES),
        Page::Security => None,
        Page::Privacy => Some(page::MENU_PRIVACY),
        Page::Language => Some(choice::PAGE_TITLE),
        Page::Accessibility => Some(accessibility::TITLE),
        Page::Nodes if form_open(&nodes) => Some(node_key::USE_ANOTHER),
        Page::Nodes => Some(node_key::TITLE),
    };
    rsx! {
        div { class: "settings",
            aside { class: "settings-menu", "inert": inert(behind_dialog),
                Menu { current: settings.page }
                div { class: "settings-foot",
                    Button {
                        kind: ButtonKind::Ghost,
                        label: words.plain(page::BACK),
                        form: ShellControl::SettingsBack.form(),
                    }
                    Button {
                        kind: ButtonKind::Ghost,
                        label: words.plain(side::USER_MENU_LOCK),
                        form: ShellControl::Lock.form(),
                        icon: IconName::Lock,
                    }
                }
                Fixed { control: ShellControl::SettingsBack }
            }
            main { class: "settings-main", "inert": inert(behind_dialog),
                if let Some(title) = title {
                    // Drawn again when it takes the focus: a new element gets it.
                    for key in [takes_focus] {
                        Title {
                            key: "{key}",
                            text: words.plain(title),
                            takes_focus,
                            described: takes_focus.then_some(NEWS_ID),
                        }
                    }
                }
                match settings.page {
                    Page::Account if username_page.open => rsx! {
                        UsernameView { page: username_page.clone() }
                    },
                    Page::Account => rsx! {
                        AccountView { number, username, profile }
                    },
                    Page::Devices => rsx! {
                        DevicesView { devices: devices.clone(), naming: device_naming, tier }
                    },
                    Page::Security => rsx! {
                        SecurityView { page: security, password, tier, number, copy: pasted_copy }
                    },
                    Page::Privacy => rsx! {
                        StrangersCard { strangers }
                        PreviewsCard { previews }
                        Card { settings }
                    },
                    Page::Language => rsx! {
                        LanguageCard { note: settings.language }
                    },
                    Page::Accessibility => rsx! {
                        AccessibilityView { senders }
                    },
                    Page::Nodes => rsx! {
                        NodesView { page: nodes, copy: node_copy.clone() }
                    },
                }
            }
            if let Some(count) = confirming {
                Confirm { count }
            }
            // Beside the page it covers, never inside it: what is inert takes
            // no press, no focus and no key.
            if page == Page::Account {
                UsernameDialog { page: username_page }
            }
            if page == Page::Devices {
                DeviceNameDialog { devices, naming: device_naming, tier }
            }
            if page == Page::Nodes {
                if let Some((node, why)) = without {
                    WithoutDialog { node, why }
                } else if let Some(question) = question {
                    QuestionDialog { question, can_remove, copy: node_copy }
                }
            }
        }
    }
}

/// The menu: the pages that exist are links, the networks are not built yet.
#[component]
fn Menu(current: Page) -> Element {
    let words = texts();
    rsx! {
        nav { class: "settings-items",
            p { class: "settings-heading", "{words.plain(choice::MENU_HEADING)}" }
            PageItem {
                label: words.plain(page::MENU_ACCOUNT),
                control: ShellControl::PageAccount,
                on: current == Page::Account,
            }
            PageItem {
                label: words.plain(page::MENU_DEVICES),
                control: ShellControl::PageDevices,
                on: current == Page::Devices,
            }
            PageItem {
                label: words.plain(page::MENU_SECURITY),
                control: ShellControl::PageSecurity,
                on: current == Page::Security,
            }
            PageItem {
                label: words.plain(page::MENU_PRIVACY),
                control: ShellControl::PagePrivacy,
                on: current == Page::Privacy,
            }
            PageItem {
                label: words.plain(choice::MENU_LANGUAGE),
                control: ShellControl::PageLanguage,
                on: current == Page::Language,
            }
            PageItem {
                label: words.plain(accessibility::TITLE),
                control: ShellControl::PageAccessibility,
                on: current == Page::Accessibility,
            }
            // Not built yet: the networks.
            div { class: "settings-unbuilt",
                button {
                    r#type: "button",
                    class: "settings-item",
                    "aria-disabled": "true",
                    "aria-describedby": PAGES_MARKER,
                    "{words.plain(page::MENU_NETWORKS)}"
                }
                Unbuilt { part: SETTINGS_PAGES, anchor: PAGES_MARKER }
            }
            PageItem {
                label: words.plain(page::MENU_NODE),
                control: ShellControl::PageNodes,
                on: current == Page::Nodes,
            }
        }
        Fixed { control: ShellControl::PageAccount }
        Fixed { control: ShellControl::PageDevices }
        Fixed { control: ShellControl::PageSecurity }
        Fixed { control: ShellControl::PagePrivacy }
        Fixed { control: ShellControl::PageLanguage }
        Fixed { control: ShellControl::PageAccessibility }
        Fixed { control: ShellControl::PageNodes }
    }
}

/// An item of the menu whose page exists: it submits the form of its control.
#[component]
fn PageItem(label: crate::text::Message, control: ShellControl, on: bool) -> Element {
    let class = if on {
        "settings-item page on"
    } else {
        "settings-item page"
    };
    rsx! {
        button {
            r#type: "submit",
            form: control.form(),
            class,
            "aria-current": if on { "page" } else { "false" },
            "{label}"
        }
    }
}

/// The language page: the two languages, each in its own language, the lines
/// that say when the app opens in which, and the line or the notice that
/// follows a choice. A press on a card changes the language at once.
#[component]
fn LanguageCard(note: LanguageNote) -> Element {
    let words = texts();
    let current = words.language();
    rsx! {
        p { class: "settings-card-text", "{words.plain(choice::INTRO)}" }
        section { class: "settings-card",
            h2 { class: "settings-card-title", id: "language-card-title", "{words.plain(choice::CARD)}" }
            match note {
                LanguageNote::Saved(language) => rsx! {
                    p { class: "keep-saved", role: "note",
                        Icon { name: IconName::Check, size: IconSize::Px17 }
                        span { "{words.plain(language_strings::saved(language))}" }
                    }
                },
                LanguageNote::NotChanged => rsx! {
                    NoticeBox { notice: language_strings::NOT_CHANGED }
                },
                LanguageNote::None => rsx! {},
            }
            div { role: "radiogroup", "aria-labelledby": "language-card-title",
                ChoiceCard {
                    form: ShellControl::ChooseEnglish.form().unwrap_or_default(),
                    title: words.plain(choice::ENGLISH_TITLE),
                    text: words.plain(choice::ENGLISH_TEXT),
                    chosen: current == Language::ENGLISH,
                }
                ChoiceCard {
                    form: ShellControl::ChooseSpanish.form().unwrap_or_default(),
                    title: words.plain(choice::SPANISH_TITLE),
                    text: words.plain(choice::SPANISH_TEXT),
                    chosen: current == Language::SPANISH,
                }
            }
            div { class: "language-notes",
                p { class: "language-note", "{words.plain(choice::START)}" }
                p { class: "language-note", "{words.plain(choice::DEVICE)}" }
                p { class: "language-note", "{words.plain(choice::NOT_TRANSLATED)}" }
            }
        }
        Fixed { control: ShellControl::ChooseEnglish }
        Fixed { control: ShellControl::ChooseSpanish }
    }
}

/// The message history card.
#[component]
fn Card(settings: KeepPage) -> Element {
    let words = texts();
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(keep::CARD)}" }
            p { class: "settings-card-text", "{words.plain(keep::INTRO)}" }
            Meter { read: settings.read }
            KeepForm { settings }
        }
    }
}

/// How full the history is.
#[component]
fn Meter(read: Read) -> Element {
    let words = texts();
    match read {
        Read::NotAsked | Read::Loading(_) => rsx! {
            p { class: "meter-note", "{words.plain(keep::SPACE_LOADING)}" }
        },
        Read::Failed(_) => rsx! {
            p { class: "meter-note", role: "note", "{words.plain(keep::SPACE_FAILED)}" }
        },
        Read::Loaded(space) => {
            let percent = space.fullness.percent();
            let class = if percent >= NEARLY_FULL_FROM {
                "meter warn"
            } else {
                "meter"
            };
            let used = words.words(
                keep::SPACE_USED,
                &Percent {
                    percent: u64::from(percent),
                },
            );
            rsx! {
                div { class: "meter-head",
                    span { class: "meter-title", id: "meter-title", "{words.plain(keep::SPACE_TITLE)}" }
                    span { class: "meter-used", "{used}" }
                }
                progress {
                    class,
                    "aria-labelledby": "meter-title",
                    max: "100",
                    value: "{percent}",
                }
                p { class: "meter-note", "{words.plain(keep::SPACE_TEXT)}" }
            }
        }
    }
}

/// What tells one drawing of the form from the next: what it shows, and never
/// that the space is read again, so a choice made meanwhile stays.
pub(super) fn form_key(settings: &KeepPage) -> Option<String> {
    let form = settings.shown_form()?;
    Some(format!("{:?}-{}-{}", form.choice, form.typed, form.invalid))
}

/// The form: the choice, the number, Save, and how the last Save went. Nothing
/// before the setting is read.
#[component]
fn KeepForm(settings: KeepPage) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let Some(form) = settings.shown_form() else {
        return rsx! {};
    };
    let loaded = matches!(settings.read, Read::Loaded(_));
    let saving = matches!(settings.save, Save::Saving { .. });
    let (help, state) = if form.invalid {
        (words.words(keep::RANGE, &LIMITS), FieldState::Error)
    } else {
        (words.words(keep::HELP, &LIMITS), FieldState::Ready)
    };
    let newest = form.choice == Choice::Newest;
    let key = form_key(&settings);
    let saved = match settings.save {
        Save::Saved(Some(keep)) => Some(words.words(
            keep::SAVED,
            &Figured {
                count: u64::from(keep.rows()),
            },
        )),
        Save::Saved(None) => Some(words.plain(keep::ALL_SAVED)),
        Save::Idle | Save::Confirming(_) | Save::Saving { .. } | Save::Failed(_) => None,
    };
    rsx! {
        for key in key {
            form {
                key: "{key}",
                id: FieldForm::Keep.form(),
                class: "keep-form",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Keep, &event),
                RadioCard {
                    name: KEEP_CHOICE,
                    value: KEEP_ALL,
                    title: words.plain(keep::ALL_TITLE),
                    text: words.plain(keep::ALL_TEXT),
                    chosen: !newest,
                }
                RadioCard {
                    name: KEEP_CHOICE,
                    value: KEEP_NEWEST,
                    title: words.plain(keep::NEWEST_TITLE),
                    text: words.plain(keep::NEWEST_TEXT),
                    chosen: newest,
                }
                div { class: "keep-count",
                    Field {
                        name: FieldForm::Keep.field(),
                        label: words.plain(keep::FIELD),
                        help: help.clone(),
                        value: UserText::new(form.typed.clone()),
                        state,
                    }
                    p { class: "field-help", "{words.plain(keep::FREE_NOTE)}" }
                }
                Opener {
                    form: FieldForm::Keep.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(keep::SAVE),
                    busy: saving || !loaded,
                }
            }
        }
        if let Some(saved) = saved {
            p { class: "keep-saved", role: "note",
                Icon { name: IconName::Check, size: IconSize::Px17 }
                span { "{saved}" }
            }
        }
        if let Save::Failed(fault) = settings.save {
            NoticeBox { notice: keep_fault(fault) }
        }
    }
}

/// The confirmation of a retention that deletes older messages.
#[component]
fn Confirm(count: u32) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let cancel = ShellControl::KeepCancel.form().unwrap_or_default();
    rsx! {
        Dialog {
            title: words.words(keep::CONFIRM_TITLE, &Figured { count: u64::from(count) }),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::KeepCancel),
            actions: rsx! {
                ActionButton {
                    form: cancel,
                    kind: ButtonKind::Neutral,
                    label: words.plain(erase::CANCEL),
                    autofocus: true,
                }
                ActionButton {
                    form: ShellControl::KeepConfirm.form().unwrap_or_default(),
                    kind: ButtonKind::Danger,
                    label: words.plain(keep::CONFIRM),
                }
            },
            p { "{words.plain(keep::CONFIRM_BODY)}" }
            p { class: "erase-note", "{words.plain(keep::CONFIRM_NOTE)}" }
        }
        Fixed { control: ShellControl::KeepCancel }
        Fixed { control: ShellControl::KeepConfirm }
    }
}
