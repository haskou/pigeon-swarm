// SPDX-License-Identifier: AGPL-3.0-only
//! The controls of the shell and what each one does.
//!
//! A control without a field is the submit button of a form with no field,
//! so a press carries nothing and the handler reads no form data. The four
//! forms with a field (the search, the pasted card, the typed number, the
//! composer) are read once, by name, through `values()`. A control of a part that is not
//! built yet does nothing: its marker says that it is not built. The contact
//! a row stands for is held here, in the control, never in the page.

use dioxus::prelude::FormData;

use super::forms;
use crate::model::shell::{Outcome, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent, Way};
use crate::port::chat::{
    AccountKey, HistoryPosition, MessageText, PastedCard, SearchText, TypedNumber,
};

/// A control of the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellControl {
    /// "Home" in the left bar.
    Home,
    /// "Try again" after an open that failed.
    RetryStart,
    /// "Add a contact" on the home.
    AddContact,
    /// "New message" in the side column.
    NewMessage,
    /// "Share my invite" on the home.
    ShareInvite,
    /// "Publish my username" on the home.
    PublishUsername,
    /// The settings button of the user bar.
    UserSettings,
    /// The row of a contact in the side column: its conversation.
    OpenChat(AccountKey),
    /// The segment "Username" of the add flow.
    WayUsername,
    /// The segment "Contact card" of the add flow.
    WayCard,
    /// A result of a search.
    Pick(AccountKey),
    /// "Back" in the add flow.
    Back,
    /// "Add" of a result or of a card read.
    AddConfirm,
    /// The close of the add flow: its cross and its backdrop.
    CloseAdd,
    /// "Try again" after the own card could not be made.
    RetryCard,
    /// The own card was copied. Heard through `copy`, not a form.
    CardCopied,
    /// "Verify" or "Type the number": opens the comparison.
    Compare,
    /// "Not now": closes the comparison.
    NotNow,
    /// "Send a message".
    SendMessage,
    /// "Scan a code".
    Scan,
    /// "Keys and devices" in the details.
    KeysDevices,
    /// "Confirm {name}" in the details of a contact held by username.
    HeldConfirm,
    /// "Rename" in the details.
    Rename,
    /// "Block" in the details.
    Block,
    /// "Delete" in the details.
    Delete,
    /// "Chat details" in the head of a conversation.
    ChatDetails,
    /// "Show older messages" over the messages of a conversation.
    Older,
    /// "Show more contacts" under the rows of the side column.
    MoreContacts,
    /// "Try again" under the own message at a place of the history.
    Retry(HistoryPosition),
    /// "Try again" under the own message of a send that was not sent.
    RetryPending(SendTicket),
}

impl ShellControl {
    /// Every control with a form of a fixed id.
    pub const FIXED: [Self; 25] = [
        Self::Home,
        Self::RetryStart,
        Self::AddContact,
        Self::NewMessage,
        Self::ShareInvite,
        Self::PublishUsername,
        Self::UserSettings,
        Self::WayUsername,
        Self::WayCard,
        Self::Back,
        Self::AddConfirm,
        Self::CloseAdd,
        Self::RetryCard,
        Self::Compare,
        Self::NotNow,
        Self::SendMessage,
        Self::Scan,
        Self::KeysDevices,
        Self::HeldConfirm,
        Self::Rename,
        Self::Block,
        Self::Delete,
        Self::ChatDetails,
        Self::Older,
        Self::MoreContacts,
    ];

    /// The id of the form of the control; a row has a form of its own,
    /// numbered by its place in its list, and the copy has no form.
    #[must_use]
    pub const fn form(self) -> Option<&'static str> {
        match self {
            Self::Home => Some("shell-home"),
            Self::RetryStart => Some("shell-retry-start"),
            Self::AddContact => Some("shell-add-contact"),
            Self::NewMessage => Some("shell-new-message"),
            Self::ShareInvite => Some("shell-share-invite"),
            Self::PublishUsername => Some("shell-publish-username"),
            Self::UserSettings => Some("shell-user-settings"),
            Self::WayUsername => Some("shell-way-username"),
            Self::WayCard => Some("shell-way-card"),
            Self::Back => Some("shell-add-back"),
            Self::AddConfirm => Some("shell-add-confirm"),
            Self::CloseAdd => Some("shell-add-close"),
            Self::RetryCard => Some("shell-card-retry"),
            Self::Compare => Some("shell-compare"),
            Self::NotNow => Some("shell-compare-not-now"),
            Self::SendMessage => Some("shell-send-message"),
            Self::Scan => Some("shell-scan"),
            Self::KeysDevices => Some("shell-keys-devices"),
            Self::HeldConfirm => Some("shell-held-confirm"),
            Self::Rename => Some("shell-rename"),
            Self::Block => Some("shell-block"),
            Self::Delete => Some("shell-delete"),
            Self::ChatDetails => Some("shell-chat-details"),
            Self::Older => Some("shell-older"),
            Self::MoreContacts => Some("shell-more-contacts"),
            Self::OpenChat(_)
            | Self::Pick(_)
            | Self::CardCopied
            | Self::Retry(_)
            | Self::RetryPending(_) => None,
        }
    }
}

/// A form with a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldForm {
    /// The search by name.
    Search,
    /// The pasted card.
    Paste,
    /// The typed safety number.
    Number,
    /// The composer of the conversation with this contact. The form is drawn
    /// for one contact, and a submit says which: never the page.
    Message(AccountKey),
}

impl FieldForm {
    /// The id of the form.
    #[must_use]
    pub const fn form(self) -> &'static str {
        match self {
            Self::Search => "shell-search",
            Self::Paste => "shell-paste",
            Self::Number => "shell-number",
            Self::Message(_) => "shell-message",
        }
    }

    /// The name of its field.
    #[must_use]
    pub const fn field(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Paste => "card",
            Self::Number => "number",
            Self::Message(_) => "text",
        }
    }
}

/// The id of the form of the chat row at `place` in the list.
#[must_use]
pub fn row_form(place: usize) -> String {
    format!("shell-chat-row-{place}")
}

/// The id of the form of the result at `place` of a search.
#[must_use]
pub fn found_form(place: usize) -> String {
    format!("shell-found-{place}")
}

/// The id of the form of "Try again" under the own message at `at`.
#[must_use]
pub fn retry_form(at: HistoryPosition) -> String {
    format!("shell-retry-{}", at.value())
}

/// The id of the form of "Try again" under the own message of the send of
/// `ticket` that was not sent.
#[must_use]
pub fn retry_pending_form(ticket: SendTicket) -> String {
    format!("shell-retry-pending-{}", ticket.value())
}

/// The event of the model for `control`, or `None` for a control of a part
/// that is not built.
const fn event_of(control: ShellControl) -> Option<UserEvent> {
    let event = match control {
        ShellControl::Home => UserEvent::HomePressed,
        ShellControl::RetryStart => UserEvent::RetryStartPressed,
        // "Share my invite" opens the add flow, whose column shows the own
        // contact card; the QR code of it is a marker there.
        ShellControl::AddContact | ShellControl::NewMessage | ShellControl::ShareInvite => {
            UserEvent::AddPressed
        }
        ShellControl::OpenChat(account) => UserEvent::ChatPressed(account),
        ShellControl::WayUsername => UserEvent::WayPressed(Way::Username),
        ShellControl::WayCard => UserEvent::WayPressed(Way::Card),
        ShellControl::Pick(account) => UserEvent::ResultPressed(account),
        ShellControl::Back => UserEvent::BackPressed,
        ShellControl::AddConfirm => UserEvent::AddConfirmed,
        ShellControl::CloseAdd => UserEvent::CloseAddPressed,
        ShellControl::RetryCard => UserEvent::RetryCardPressed,
        ShellControl::CardCopied => UserEvent::CardCopied,
        ShellControl::Compare => UserEvent::ComparePressed,
        ShellControl::NotNow => UserEvent::CompareCancelled,
        ShellControl::SendMessage => UserEvent::SendMessagePressed,
        ShellControl::ChatDetails => UserEvent::DetailsPressed,
        ShellControl::Older => UserEvent::OlderPressed,
        ShellControl::MoreContacts => UserEvent::MoreContactsPressed,
        ShellControl::Retry(at) => UserEvent::RetryPressed(at),
        ShellControl::RetryPending(ticket) => UserEvent::RetryPendingPressed(ticket),
        // Not built yet: publish the username.
        ShellControl::PublishUsername
        // Not built yet: the user settings.
        | ShellControl::UserSettings
        // Not built yet: scan a code.
        | ShellControl::Scan
        // Not built yet: the keys and devices of a contact.
        | ShellControl::KeysDevices
        // Not built yet: confirm a contact held by username.
        | ShellControl::HeldConfirm
        // Not built yet: rename a contact.
        | ShellControl::Rename
        // Not built yet: block a contact.
        | ShellControl::Block
        // Not built yet: delete a contact.
        | ShellControl::Delete => return None,
    };
    Some(event)
}

/// What the press of `control` does to `shell`, and the effect the driver
/// performs after it.
pub fn handle(control: ShellControl, shell: &mut Shell) -> ShellEffect {
    event_of(control).map_or(ShellEffect::None, |event| apply(shell, event))
}

/// What the submit of the form `form`, which carried `data`, does to
/// `shell`, and the effect the driver performs after it.
pub fn submit(form: FieldForm, data: &FormData, shell: &mut Shell) -> ShellEffect {
    let text = forms::take(data, form.field());
    let event = match form {
        FieldForm::Search => UserEvent::SearchSubmitted(SearchText::new(text)),
        FieldForm::Paste => UserEvent::CardSubmitted(PastedCard::new(text)),
        FieldForm::Number => UserEvent::NumberSubmitted(TypedNumber::new(text)),
        FieldForm::Message(to) => UserEvent::SendSubmitted {
            to,
            text: MessageText::new(text),
        },
    };
    apply(shell, event)
}

/// Hands `event` to the model.
fn apply(shell: &mut Shell, event: UserEvent) -> ShellEffect {
    match shell.apply(ShellEvent::User(event)) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(_) => ShellEffect::None,
    }
}
