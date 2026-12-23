// SPDX-License-Identifier: AGPL-3.0-only
//! The controls of the shell and what each one does.
//!
//! A control without a field is the submit button of a form with no field,
//! so a press carries nothing and the handler reads no form data. The forms
//! with a field ([`FieldForm`]) are read once, by name, through `values()`. A
//! control of a part that is not built yet does nothing: its marker says that
//! it is not built. The contact a row stands for is held here, in the control,
//! never in the page.

use dioxus::prelude::FormData;

use super::forms;
use super::profile::BIO;
use crate::components::checkbox::TICKED;
use crate::model::node_copy::NodeBox;
use crate::model::shell::{
    Choice, EndPlace, MessageKey, Outcome, Page, SendTicket, Shell, ShellEffect, ShellEvent,
    UserEvent, Way, WayOn,
};
use crate::port::chat::{
    AccountKey, Findable, HistoryPosition, LocalNameText, MessageText, PastedCard, RowKey,
    SearchText, TypedNumber,
};
use crate::port::first_run::{DisplayName, NodeEntry};
use crate::port::language::LanguageStore;
use crate::port::profile::{BioText, ProfileEntry};
use crate::port::username::TypedName;
pub use crate::screens::first_run::forms::FINDABLE;
use crate::screens::first_run::forms::{DISPLAY_NAME, USERNAME};
use crate::text::Language;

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
    /// "Publish my username" on the home and on the Account page.
    PublishUsername,
    /// "User settings" in the user menu.
    UserSettings,
    /// "Lock" in the user menu.
    Lock,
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
    /// "Set alias" in the details: the dialog for the contact.
    SetAlias,
    /// The cross, the backdrop and "Cancel" of the alias of a contact.
    AliasCancel,
    /// "Remove alias" in the details: the alias goes.
    RemoveAlias,
    /// "Block" in the details.
    Block,
    /// "Delete" in the details: the confirmation for the contact.
    Delete,
    /// The cross, the backdrop and "Cancel" of the deletion of a contact.
    DeleteCancel,
    /// "Delete contact": the deletion of the contact is confirmed.
    DeleteConfirm,
    /// "Message requests" in the side column.
    Requests,
    /// "Try again" after the requests could not be read.
    RequestsRetry,
    /// The row of a message request.
    OpenRequest(AccountKey),
    /// "Accept" on a request: its confirmation.
    RequestAccept,
    /// "Delete" on a request: its confirmation.
    RequestDelete,
    /// "Delete all" over the requests: its confirmation.
    RequestDeleteAll,
    /// The cross, the backdrop and "Cancel" of a dialog of the requests.
    RequestCancel,
    /// The button that does what a dialog of the requests asks.
    RequestConfirm,
    /// "Chat details" in the head of a conversation.
    ChatDetails,
    /// "Show older messages" over the messages of a conversation.
    Older,
    /// "Show more of it" under a message that is not drawn whole.
    MoreText(MessageKey),
    /// "Show more contacts" under the rows of the side column.
    MoreContacts,
    /// "Try again" under a stored own message.
    Retry(RowKey),
    /// "Try again" under the own message of a send that was not sent.
    RetryPending(SendTicket),
    /// "Delete chat history" in the details, and "Delete the history of this
    /// chat" on the notice of a full chat.
    EraseThis,
    /// "Delete the history of a chat" on the notice of a full history.
    ErasePick,
    /// A chat of the list of the deletion.
    EraseChat(AccountKey),
    /// The cross, the backdrop and "Cancel" of the deletion.
    EraseCancel,
    /// "Delete history": the deletion is confirmed.
    EraseConfirm,
    /// "Choose how many messages to keep" on the notice of a full history.
    KeepFewer,
    /// "Back to chats" on the settings page.
    SettingsBack,
    /// "Delete older messages": the retention is confirmed.
    KeepConfirm,
    /// The cross, the backdrop and "Cancel" of the confirmation of the
    /// retention.
    KeepCancel,
    /// "My account" in the menu of the settings.
    PageAccount,
    /// "Devices" in the menu of the settings.
    PageDevices,
    /// "Privacy" in the menu of the settings.
    PagePrivacy,
    /// "Language" in the menu of the settings.
    PageLanguage,
    /// "Nodes" in the menu of the settings.
    PageNodes,
    /// "Nodes" on the banner that says another node answered.
    BannerNodes,
    /// "Use another node as entry" on the Nodes page.
    NodeChange,
    /// "Back" and "Cancel" on the form of the Nodes page.
    NodeLeave,
    /// "Save and use this node" on the node that was reached.
    NodeUse,
    /// "Use the new node" on the entry node that answered with another id.
    NodeNew,
    /// "Keep the saved ID", the cross and the backdrop of the question about
    /// the new node.
    NodeKeep,
    /// "Copy" beside the whole node ID in this box of the Nodes page or of its
    /// question.
    NodeIdCopy(NodeBox),
    /// "Try again" on the Devices page, after the devices could not be read.
    DevicesRetry,
    /// "Link a device" on the Devices page.
    LinkDevice,
    /// "Remove" on the row of a device that is not this one.
    RemoveDevice,
    /// "Edit profile" on the Account page.
    ProfileEdit,
    /// "Cancel" on the form that edits the profile.
    ProfileCancel,
    /// "Try again" on the Account page, after the profile could not be read.
    ProfileRetry,
    /// "Change banner" on the form that edits the profile.
    ChangeBanner,
    /// "Change picture" on the form that edits the profile.
    ChangePicture,
    /// "Remove picture" on the form that edits the profile.
    RemovePicture,
    /// "Change username" on the Account page and on the form that edits the
    /// profile.
    ChangeUsername,
    /// "Cancel" on the page of the own username.
    UsernameCancel,
    /// "Try again" after the own username could not be read.
    UsernameRetry,
    /// The safe answer of a dialog of the own username: its cross, its backdrop
    /// and "Cancel", "Keep it published", "Close" or "Done".
    UsernameDismiss,
    /// "Stop publishing" or "Change username" in the question.
    UsernameConfirm,
    /// "Try again" after the node did not take a change of the username.
    UsernameAgain,
    /// "Only with my full username", when the node has no room for the name.
    UsernameFullOnly,
    /// "Choose another name".
    UsernameOther,
    /// "Take … back": the old username is published again.
    UsernameTakeBack,
    /// The card of English on the language page.
    ChooseEnglish,
    /// The card of Spanish on the language page.
    ChooseSpanish,
}

impl ShellControl {
    /// Every control with a form of a fixed id.
    pub const FIXED: [Self; 81] = [
        Self::Home,
        Self::RetryStart,
        Self::AddContact,
        Self::NewMessage,
        Self::ShareInvite,
        Self::PublishUsername,
        Self::UserSettings,
        Self::Lock,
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
        Self::SetAlias,
        Self::AliasCancel,
        Self::RemoveAlias,
        Self::Block,
        Self::Delete,
        Self::DeleteCancel,
        Self::DeleteConfirm,
        Self::Requests,
        Self::RequestsRetry,
        Self::RequestAccept,
        Self::RequestDelete,
        Self::RequestDeleteAll,
        Self::RequestCancel,
        Self::RequestConfirm,
        Self::ChatDetails,
        Self::Older,
        Self::MoreContacts,
        Self::EraseThis,
        Self::ErasePick,
        Self::EraseCancel,
        Self::EraseConfirm,
        Self::KeepFewer,
        Self::SettingsBack,
        Self::KeepConfirm,
        Self::KeepCancel,
        Self::PageAccount,
        Self::PageDevices,
        Self::PagePrivacy,
        Self::PageLanguage,
        Self::PageNodes,
        Self::BannerNodes,
        Self::NodeChange,
        Self::NodeLeave,
        Self::NodeUse,
        Self::NodeNew,
        Self::NodeKeep,
        Self::NodeIdCopy(NodeBox::Reached),
        Self::NodeIdCopy(NodeBox::Saved),
        Self::NodeIdCopy(NodeBox::Answered),
        Self::NodeIdCopy(NodeBox::QuestionSaved),
        Self::NodeIdCopy(NodeBox::QuestionNew),
        Self::DevicesRetry,
        Self::LinkDevice,
        Self::RemoveDevice,
        Self::ProfileEdit,
        Self::ProfileCancel,
        Self::ProfileRetry,
        Self::ChangeBanner,
        Self::ChangePicture,
        Self::RemovePicture,
        Self::ChangeUsername,
        Self::UsernameCancel,
        Self::UsernameRetry,
        Self::UsernameDismiss,
        Self::UsernameConfirm,
        Self::UsernameAgain,
        Self::UsernameFullOnly,
        Self::UsernameOther,
        Self::UsernameTakeBack,
        Self::ChooseEnglish,
        Self::ChooseSpanish,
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
            Self::Lock => Some("shell-lock"),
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
            Self::SetAlias => Some("shell-alias-set"),
            Self::AliasCancel => Some("shell-alias-cancel"),
            Self::RemoveAlias => Some("shell-remove-alias"),
            Self::Block => Some("shell-block"),
            Self::Delete => Some("shell-delete"),
            Self::DeleteCancel => Some("shell-delete-cancel"),
            Self::DeleteConfirm => Some("shell-delete-confirm"),
            Self::Requests => Some("shell-requests"),
            Self::RequestsRetry => Some("shell-requests-retry"),
            Self::RequestAccept => Some("shell-request-accept"),
            Self::RequestDelete => Some("shell-request-delete"),
            Self::RequestDeleteAll => Some("shell-request-delete-all"),
            Self::RequestCancel => Some("shell-request-cancel"),
            Self::RequestConfirm => Some("shell-request-confirm"),
            Self::ChatDetails => Some("shell-chat-details"),
            Self::Older => Some("shell-older"),
            Self::MoreContacts => Some("shell-more-contacts"),
            Self::EraseThis => Some("shell-erase-this"),
            Self::ErasePick => Some("shell-erase-pick"),
            Self::EraseCancel => Some("shell-erase-cancel"),
            Self::EraseConfirm => Some("shell-erase-confirm"),
            Self::KeepFewer => Some("shell-keep-fewer"),
            Self::SettingsBack => Some("shell-settings-back"),
            Self::KeepConfirm => Some("shell-keep-confirm"),
            Self::KeepCancel => Some("shell-keep-cancel"),
            Self::PageAccount => Some("shell-page-account"),
            Self::PageDevices => Some("shell-page-devices"),
            Self::PagePrivacy => Some("shell-page-privacy"),
            Self::PageLanguage => Some("shell-page-language"),
            Self::PageNodes => Some("shell-page-nodes"),
            Self::BannerNodes => Some("shell-banner-nodes"),
            Self::NodeChange => Some("shell-node-change"),
            Self::NodeLeave => Some("shell-node-leave"),
            Self::NodeUse => Some("shell-node-use"),
            Self::NodeNew => Some("shell-node-new"),
            Self::NodeKeep => Some("shell-node-keep"),
            Self::NodeIdCopy(NodeBox::Reached) => Some("shell-node-copy-reached"),
            Self::NodeIdCopy(NodeBox::Saved) => Some("shell-node-copy-saved"),
            Self::NodeIdCopy(NodeBox::Answered) => Some("shell-node-copy-answered"),
            Self::NodeIdCopy(NodeBox::QuestionSaved) => Some("shell-node-copy-question-saved"),
            Self::NodeIdCopy(NodeBox::QuestionNew) => Some("shell-node-copy-question-new"),
            Self::DevicesRetry => Some("shell-devices-retry"),
            Self::LinkDevice => Some("shell-devices-link"),
            Self::RemoveDevice => Some("shell-devices-remove"),
            Self::ProfileEdit => Some("shell-profile-edit"),
            Self::ProfileCancel => Some("shell-profile-cancel"),
            Self::ProfileRetry => Some("shell-profile-retry"),
            Self::ChangeBanner => Some("shell-profile-banner"),
            Self::ChangePicture => Some("shell-profile-picture"),
            Self::RemovePicture => Some("shell-profile-picture-remove"),
            Self::ChangeUsername => Some("shell-profile-username"),
            Self::UsernameCancel => Some("shell-username-cancel"),
            Self::UsernameRetry => Some("shell-username-retry"),
            Self::UsernameDismiss => Some("shell-username-dismiss"),
            Self::UsernameConfirm => Some("shell-username-confirm"),
            Self::UsernameAgain => Some("shell-username-again"),
            Self::UsernameFullOnly => Some("shell-username-full-only"),
            Self::UsernameOther => Some("shell-username-other"),
            Self::UsernameTakeBack => Some("shell-username-take-back"),
            Self::ChooseEnglish => Some("shell-language-english"),
            Self::ChooseSpanish => Some("shell-language-spanish"),
            Self::OpenChat(_)
            | Self::OpenRequest(_)
            | Self::Pick(_)
            | Self::CardCopied
            | Self::MoreText(_)
            | Self::Retry(_)
            | Self::RetryPending(_)
            | Self::EraseChat(_) => None,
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
    /// The alias the user gives a contact.
    Alias,
    /// The composer of the conversation with this contact. The form is drawn
    /// for one contact, and a submit says which: never the page.
    Message(AccountKey),
    /// The message history card of the settings: the radio choice and the
    /// number of messages each chat keeps.
    Keep,
    /// The node typed on the Nodes page.
    Node,
    /// The box of the question about the new node: ticked when the owner told
    /// the person that the id changed.
    UseNew,
    /// The form that edits the own profile: the display name and the bio.
    Profile,
    /// The own username: the name and who can find the person by it.
    Username,
}

/// The value a submit of the username form carries for the choice `findable`.
#[must_use]
pub const fn findable_value(findable: Findable) -> &'static str {
    match findable {
        Findable::NotPublished => "not-published",
        Findable::FullUsernameOnly => "full-username",
        Findable::ByName => "by-name",
    }
}

/// The choice that a submit of the username form carried, or `None` when it
/// carried none: no choice is ever made for the person.
fn findable_of(sent: &str) -> Option<Findable> {
    [
        Findable::NotPublished,
        Findable::FullUsernameOnly,
        Findable::ByName,
    ]
    .into_iter()
    .find(|findable| findable_value(*findable) == sent)
}

/// The name of the radio group of the retention form.
pub const KEEP_CHOICE: &str = "keep";

/// The value of the radio card that keeps only the newest messages.
pub const KEEP_NEWEST: &str = "newest";

/// The value of the radio card that keeps every message.
pub const KEEP_ALL: &str = "all";

impl FieldForm {
    /// The id of the form.
    #[must_use]
    pub const fn form(self) -> &'static str {
        match self {
            Self::Search => "shell-search",
            Self::Paste => "shell-paste",
            Self::Number => "shell-number",
            Self::Alias => "shell-alias-form",
            Self::Message(_) => "shell-message",
            Self::Keep => "shell-keep",
            Self::Node => "shell-node",
            Self::UseNew => "shell-node-confirm",
            Self::Profile => "shell-profile",
            Self::Username => "shell-username",
        }
    }

    /// The name of its field.
    #[must_use]
    pub const fn field(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Paste => "card",
            Self::Number => "number",
            Self::Alias => "name",
            Self::Message(_) => "text",
            Self::Keep => "count",
            Self::Node => "node",
            Self::UseNew => "ticked",
            Self::Profile => DISPLAY_NAME,
            Self::Username => USERNAME,
        }
    }
}

/// The id of the form of the chat row at `place` in the list.
#[must_use]
pub fn row_form(place: usize) -> String {
    format!("shell-chat-row-{place}")
}

/// The id of the form of the message request at `place` in the list.
#[must_use]
pub fn request_form(place: usize) -> String {
    format!("shell-request-row-{place}")
}

/// The id of the form of the chat at `place` in the list of the deletion.
#[must_use]
pub fn erase_chat_form(place: usize) -> String {
    format!("shell-erase-chat-{place}")
}

/// The id of the form of the result at `place` of a search.
#[must_use]
pub fn found_form(place: usize) -> String {
    format!("shell-found-{place}")
}

/// The id of the form of "Show more of it" under the message `key`, whose place
/// in the history is `at` when it is stored: its key never reaches the page.
#[must_use]
pub fn more_form(key: MessageKey, at: Option<HistoryPosition>) -> String {
    match key {
        MessageKey::Stored(_) => {
            format!("shell-more-{}", at.map_or(0, HistoryPosition::value))
        }
        MessageKey::Session(number) => format!("shell-more-session-{number}"),
        MessageKey::Pending(ticket) => format!("shell-more-pending-{}", ticket.value()),
    }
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
        // contact card as a QR code and as text.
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
        ShellControl::Requests => UserEvent::RequestsPressed,
        ShellControl::RequestsRetry => UserEvent::RequestsRetryPressed,
        ShellControl::OpenRequest(account) => UserEvent::RequestPressed(account),
        ShellControl::RequestAccept => UserEvent::RequestAcceptPressed,
        ShellControl::RequestDelete => UserEvent::RequestDeletePressed,
        ShellControl::RequestDeleteAll => UserEvent::RequestDeleteAllPressed,
        ShellControl::RequestCancel => UserEvent::RequestCancelled,
        ShellControl::RequestConfirm => UserEvent::RequestConfirmed,
        ShellControl::ChatDetails => UserEvent::DetailsPressed,
        ShellControl::Older => UserEvent::OlderPressed,
        ShellControl::MoreText(message) => UserEvent::MorePressed(message),
        ShellControl::MoreContacts => UserEvent::MoreContactsPressed,
        ShellControl::Retry(row) => UserEvent::RetryPressed(row),
        ShellControl::RetryPending(ticket) => UserEvent::RetryPendingPressed(ticket),
        ShellControl::EraseThis => UserEvent::EraseThisPressed,
        ShellControl::ErasePick => UserEvent::ErasePickPressed,
        ShellControl::EraseChat(account) => UserEvent::EraseChatPicked(account),
        ShellControl::EraseCancel => UserEvent::EraseCancelled,
        ShellControl::EraseConfirm => UserEvent::EraseConfirmed,
        ShellControl::SetAlias => UserEvent::AliasPressed,
        ShellControl::AliasCancel => UserEvent::AliasCancelled,
        ShellControl::RemoveAlias => UserEvent::RemoveAliasPressed,
        ShellControl::Delete => UserEvent::DeletePressed,
        ShellControl::DeleteCancel => UserEvent::DeleteCancelled,
        ShellControl::DeleteConfirm => UserEvent::DeleteConfirmed,
        // The notice of a full history leads to the same page as the
        // "User settings" row.
        ShellControl::UserSettings | ShellControl::KeepFewer => UserEvent::SettingsPressed,
        ShellControl::Lock => UserEvent::LockPressed,
        ShellControl::SettingsBack => UserEvent::SettingsClosed,
        ShellControl::KeepConfirm => UserEvent::KeepConfirmed,
        ShellControl::KeepCancel => UserEvent::KeepCancelled,
        ShellControl::PageAccount => UserEvent::SettingsPagePressed(Page::Account),
        ShellControl::PageDevices => UserEvent::SettingsPagePressed(Page::Devices),
        ShellControl::PagePrivacy => UserEvent::SettingsPagePressed(Page::Privacy),
        ShellControl::PageLanguage => UserEvent::SettingsPagePressed(Page::Language),
        ShellControl::PageNodes => UserEvent::SettingsPagePressed(Page::Nodes),
        ShellControl::BannerNodes => UserEvent::NodesPressed,
        ShellControl::NodeChange => UserEvent::NodeChangePressed,
        ShellControl::NodeLeave => UserEvent::NodeLeft,
        ShellControl::NodeUse => UserEvent::NodeUsePressed,
        ShellControl::NodeNew => UserEvent::NodeNewPressed,
        ShellControl::NodeKeep => UserEvent::NodeKeepPressed,
        ShellControl::NodeIdCopy(place) => UserEvent::NodeCopyPressed(place),
        ShellControl::DevicesRetry => UserEvent::DevicesRetryPressed,
        ShellControl::ProfileEdit => UserEvent::ProfileEditPressed,
        ShellControl::ProfileCancel => UserEvent::ProfileCancelled,
        ShellControl::ProfileRetry => UserEvent::ProfileRetryPressed,
        ShellControl::PublishUsername | ShellControl::ChangeUsername => UserEvent::UsernamePressed,
        ShellControl::UsernameCancel => UserEvent::UsernameLeft,
        ShellControl::UsernameRetry => UserEvent::UsernameRetryPressed,
        ShellControl::UsernameDismiss => UserEvent::UsernameDismissed,
        ShellControl::UsernameConfirm => UserEvent::UsernameConfirmed,
        ShellControl::UsernameAgain => UserEvent::UsernameWayPressed(WayOn::Again),
        ShellControl::UsernameFullOnly => UserEvent::UsernameWayPressed(WayOn::FullOnly),
        ShellControl::UsernameOther => UserEvent::UsernameWayPressed(WayOn::OtherName),
        ShellControl::UsernameTakeBack => UserEvent::UsernameWayPressed(WayOn::TakeBack),
        // A choice of language goes through the place that keeps it first:
        // `choose_language` takes it.
        ShellControl::ChooseEnglish
        | ShellControl::ChooseSpanish
        // Not built yet: scan a code.
        | ShellControl::Scan
        // Not built yet: the keys and devices of a contact.
        | ShellControl::KeysDevices
        // Not built yet: confirm a contact held by username.
        | ShellControl::HeldConfirm
        // Not built yet: block a contact.
        | ShellControl::Block
        // Not built yet: choose, change and remove a picture.
        | ShellControl::ChangeBanner
        | ShellControl::ChangePicture
        | ShellControl::RemovePicture
        // Not built yet: link a device, and remove one.
        | ShellControl::LinkDevice
        | ShellControl::RemoveDevice => return None,
    };
    Some(event)
}

/// The language a control of the language page chooses.
#[must_use]
pub fn language_of(control: ShellControl) -> Option<Language> {
    match control {
        ShellControl::ChooseEnglish => Some(Language::ENGLISH),
        ShellControl::ChooseSpanish => Some(Language::SPANISH),
        _ => None,
    }
}

/// The choice of `language` while the window is in `current`: the place that
/// keeps the choice writes it first, and the model is told how that went.
/// Gives whether the window changes language now: only after a write that
/// worked, so a failed write leaves the window as it is. The language already
/// in use asks for no write. Gives also the effect the driver performs after
/// it: a read of the chats that is due can start here.
pub fn choose_language(
    language: Language,
    current: Language,
    store: &dyn LanguageStore,
    shell: &mut Shell,
) -> (bool, ShellEffect) {
    if language == current {
        return (false, ShellEffect::None);
    }
    let kept = store.keep(language).is_ok();
    let effect = apply(shell, UserEvent::LanguageKept { language, kept });
    (kept, effect)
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
        FieldForm::Alias => UserEvent::AliasSubmitted(LocalNameText::new(text)),
        FieldForm::Message(to) => UserEvent::SendSubmitted {
            to,
            text: MessageText::new(text),
        },
        FieldForm::Keep => UserEvent::KeepSubmitted {
            choice: choice_of(&forms::take(data, KEEP_CHOICE)),
            typed: text,
        },
        FieldForm::Node => UserEvent::NodeSubmitted(NodeEntry::typed(text)),
        FieldForm::UseNew => UserEvent::NodeNewConfirmed {
            ticked: text == TICKED,
        },
        FieldForm::Profile => UserEvent::ProfileSubmitted(ProfileEntry {
            name: DisplayName::typed(text),
            bio: BioText::typed(forms::take(data, BIO)),
        }),
        FieldForm::Username => UserEvent::UsernameSubmitted {
            typed: TypedName::new(text),
            findable: findable_of(&forms::take(data, FINDABLE)),
        },
    };
    apply(shell, event)
}

/// The choice a retention form sent: only the radio card of the newest
/// messages chooses them; anything else keeps every message.
fn choice_of(sent: &str) -> Choice {
    if sent == KEEP_NEWEST {
        Choice::Newest
    } else {
        Choice::All
    }
}

/// The page said whether the end mark drawn with `place` is in view. What it
/// asks for is a read that waited for the shell to be idle.
pub fn end_seen(place: EndPlace, in_view: bool, shell: &mut Shell) -> ShellEffect {
    hand(shell, ShellEvent::End { place, in_view })
}

/// Hands the press `event` to the model.
fn apply(shell: &mut Shell, event: UserEvent) -> ShellEffect {
    hand(shell, ShellEvent::User(event))
}

/// Hands `event` to the model. A refused one asks for nothing.
fn hand(shell: &mut Shell, event: ShellEvent) -> ShellEffect {
    match shell.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(_) => ShellEffect::None,
    }
}
