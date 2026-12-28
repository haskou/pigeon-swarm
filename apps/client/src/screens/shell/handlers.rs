// SPDX-License-Identifier: AGPL-3.0-only
//! The controls of the shell and what each one does.
//!
//! A control without a field is the submit button of a form with no field,
//! so a press carries nothing and the handler reads no form data. The forms
//! with a field ([`FieldForm`]) are read once, by name, through `values()`. A
//! control of a part that is not built yet does nothing: its marker says that
//! it is not built. The two forms with a secret field are read with
//! [`take_seed`] and [`take_change`], as the first run reads its own, and their
//! texts go on beside the effect ([`Asked`]). The contact a row stands for is held here, in the
//! control, never in the page.

use dioxus::prelude::FormData;

use super::forms;
use super::profile::BIO;
use crate::components::checkbox::TICKED;
use crate::model::account_at::WithoutPress;
use crate::model::node_copy::NodeBox;
use crate::model::shell::{
    Choice, DeviceNamePress, EndPlace, MessageKey, NodePlace, Outcome, Page, PasswordField,
    RemovalPress, SendTicket, Shell, ShellEffect, ShellEvent, UserEvent, Way, WayOn,
};
use crate::port::chat::{
    AccountKey, DeviceLineId, DeviceLineKind, HistoryPosition, LocalNameText, MessageText,
    PastedCard, RowKey, SearchText, TypedNumber,
};
use crate::port::first_run::{DisplayName, NodeEntry};
use crate::port::language::LanguageStore;
use crate::port::password::PasswordRules;
use crate::port::previews::PreviewStore;
use crate::port::profile::{BioText, ProfileEntry};
use crate::port::senders::{SenderPlace, SenderStore};
use crate::port::username::TypedName;
use crate::screens::first_run::forms::{
    CURRENT_PASSWORD, DISPLAY_NAME, FINDABLE, RECOVERY_SEED, USERNAME, findable_of, take_change,
    take_seed,
};
use crate::secret::{self, ChangeEntry};
use crate::shell_secret::{Asked, ShellCarried};
use crate::text::Language;

/// A control of the setting that refuses strangers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrangersPress {
    /// "Privacy settings" under the list of requests: the page of the setting.
    Open,
    /// The switch.
    Switch,
    /// "On", while the setting cannot be read.
    On,
    /// "Off", while the setting cannot be read.
    Off,
}

/// A control that asks to delete many message requests at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteManyPress {
    /// "Delete all" over the requests.
    All,
    /// "Delete what cannot be read" under them.
    Unreadable,
}

/// A control of an own message that was not sent, by the key of its text or by
/// the ticket of its send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsentPress {
    /// "Try again" under one that this window tried to send.
    RetryPending(SendTicket),
    /// "Try again" under one of an earlier run.
    Retry(RowKey),
    /// "Delete message".
    Delete(RowKey),
}

/// A control of the questions of the Nodes page, or one that opens a
/// question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionPress {
    /// "Use the new node" on the entry node that answered with another id.
    New,
    /// "Keep the saved ID", the cross and the backdrop of the question about
    /// the new node.
    KeepSaved,
    /// "Cancel", the cross and the backdrop of the question about a node that
    /// does not have the account.
    StopWithout,
    /// A control of the removal of a saved node.
    Removal(RemovalPress),
}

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
    /// "Lock Pigeon Swarm", in the user menu, in the menu of the settings and in a
    /// dialog that cannot be closed.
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
    /// "Try again" after the messages of a request could not be read.
    RequestTextsRetry,
    /// One that deletes many requests: its confirmation.
    RequestDeleteMany(DeleteManyPress),
    /// The cross, the backdrop and "Cancel" of a dialog of the requests.
    RequestCancel,
    /// The button that does what a dialog of the requests asks.
    RequestConfirm,
    /// "Chat details" in the head of a conversation.
    ChatDetails,
    /// "Show older messages" over the messages of a conversation.
    Older,
    /// The button over the end of a conversation: its newest message.
    Newest,
    /// "Show more of it" under a message that is not drawn whole.
    MoreText(MessageKey),
    /// "Got it" on the line about the devices of the contact with this number.
    DeviceLineSeen(DeviceLineId),
    /// "Show more contacts" under the rows of the side column.
    MoreContacts,
    /// "Try again" under a stored own message.
    Retry(RowKey),
    /// A press on an own message whose text waits on this device.
    Unsent(UnsentPress),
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
    /// One about the setting that refuses strangers.
    Strangers(StrangersPress),
    /// The switch of the last messages in the chat list.
    Previews,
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
    /// "Security and recovery" in the menu of the settings.
    PageSecurity,
    /// "Privacy" in the menu of the settings.
    PagePrivacy,
    /// "Language" in the menu of the settings.
    PageLanguage,
    /// "Accessibility" in the menu of the settings.
    PageAccessibility,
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
    /// A control of the questions of the Nodes page.
    NodeQuestion(QuestionPress),
    /// "Copy" beside the whole node ID in this box of the Nodes page or of its
    /// question.
    NodeIdCopy(NodeBox),
    /// A control of the Devices page.
    Devices(DevicesPress),
    /// "Manage devices" on the Security and recovery page.
    SecurityDevices,
    /// "Check my paper copy" on the Security and recovery page.
    PaperOpen,
    /// "Back" on the form of the paper copy, and "Done" after a match.
    PaperBack,
    /// Show or Hide on the field of the paper copy. Heard through `toggle`, not
    /// a form.
    PaperReveal,
    /// "Change password" on the Security and recovery page.
    PasswordOpen,
    /// "Back" on the form that changes the password, and while the change runs.
    PasswordBack,
    /// "Done" after a change of the password, and on the notice of one that is
    /// not confirmed.
    PasswordDone,
    /// Show or Hide on this field of the form that changes the password. Heard
    /// through `toggle`, not a form.
    PasswordReveal(PasswordField),
    /// "I think my account was compromised", in a form that sends nothing.
    CompromisedOpen,
    /// "Back" on the page for an account that may be compromised.
    CompromisedBack,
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
    /// A way on after a change of the username that did not end.
    UsernameWay(WayOn),
    /// The card of English on the language page.
    ChooseEnglish,
    /// The card of Spanish on the language page.
    ChooseSpanish,
    /// A card of the accessibility page: where a chat names the sender.
    Senders(SenderPlace),
}

/// A control of the Devices page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicesPress {
    /// "Try again", after the devices could not be read.
    Retry,
    /// "Link a device".
    Link,
    /// "Remove" on the row of a device that is not this one.
    Remove,
    /// One about the name of a device.
    Name(DeviceNamePress),
}

impl ShellControl {
    /// Every control with a form of a fixed id.
    pub const FIXED: [Self; 109] = [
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
        Self::RequestTextsRetry,
        Self::Strangers(StrangersPress::Open),
        Self::RequestDeleteMany(DeleteManyPress::All),
        Self::RequestDeleteMany(DeleteManyPress::Unreadable),
        Self::RequestCancel,
        Self::RequestConfirm,
        Self::ChatDetails,
        Self::Older,
        Self::Newest,
        Self::MoreContacts,
        Self::EraseThis,
        Self::ErasePick,
        Self::EraseCancel,
        Self::EraseConfirm,
        Self::KeepFewer,
        Self::Strangers(StrangersPress::Switch),
        Self::Strangers(StrangersPress::On),
        Self::Strangers(StrangersPress::Off),
        Self::Previews,
        Self::SettingsBack,
        Self::KeepConfirm,
        Self::KeepCancel,
        Self::PageAccount,
        Self::PageDevices,
        Self::PageSecurity,
        Self::PagePrivacy,
        Self::PageLanguage,
        Self::PageAccessibility,
        Self::PageNodes,
        Self::BannerNodes,
        Self::NodeChange,
        Self::NodeLeave,
        Self::NodeUse,
        Self::NodeQuestion(QuestionPress::New),
        Self::NodeQuestion(QuestionPress::KeepSaved),
        Self::NodeQuestion(QuestionPress::StopWithout),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Ask(NodePlace::First))),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Ask(NodePlace::Second))),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Ask(NodePlace::Third))),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Ask(NodePlace::Fourth))),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Keep)),
        Self::NodeQuestion(QuestionPress::Removal(RemovalPress::Confirm)),
        Self::NodeIdCopy(NodeBox::Reached),
        Self::NodeIdCopy(NodeBox::Saved),
        Self::NodeIdCopy(NodeBox::Answered),
        Self::NodeIdCopy(NodeBox::QuestionSaved),
        Self::NodeIdCopy(NodeBox::QuestionNew),
        Self::Devices(DevicesPress::Retry),
        Self::Devices(DevicesPress::Link),
        Self::Devices(DevicesPress::Remove),
        Self::Devices(DevicesPress::Name(DeviceNamePress::Cancel)),
        Self::SecurityDevices,
        Self::PaperOpen,
        Self::PaperBack,
        Self::PasswordOpen,
        Self::PasswordBack,
        Self::PasswordDone,
        Self::CompromisedOpen,
        Self::CompromisedBack,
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
        Self::UsernameWay(WayOn::Again),
        Self::UsernameWay(WayOn::FullOnly),
        Self::UsernameWay(WayOn::OtherName),
        Self::UsernameWay(WayOn::TakeBack),
        Self::ChooseEnglish,
        Self::ChooseSpanish,
        Self::Senders(SenderPlace::Each),
        Self::Senders(SenderPlace::First),
        Self::Senders(SenderPlace::Last),
    ];

    /// The id of the form of the control; a row has a form of its own,
    /// numbered by its place in its list, and the copy and the Show of a secret
    /// field have no form.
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
            Self::RequestTextsRetry => Some("shell-request-texts-retry"),
            Self::RequestDeleteMany(press) => Some(delete_many_form(press)),
            Self::RequestCancel => Some("shell-request-cancel"),
            Self::RequestConfirm => Some("shell-request-confirm"),
            Self::ChatDetails => Some("shell-chat-details"),
            Self::Older => Some("shell-older"),
            Self::Newest => Some("shell-newest"),
            Self::MoreContacts => Some("shell-more-contacts"),
            Self::EraseThis => Some("shell-erase-this"),
            Self::ErasePick => Some("shell-erase-pick"),
            Self::EraseCancel => Some("shell-erase-cancel"),
            Self::EraseConfirm => Some("shell-erase-confirm"),
            Self::KeepFewer => Some("shell-keep-fewer"),
            Self::Strangers(press) => Some(strangers_form(press)),
            Self::Previews => Some("shell-previews-switch"),
            Self::SettingsBack => Some("shell-settings-back"),
            Self::KeepConfirm => Some("shell-keep-confirm"),
            Self::KeepCancel => Some("shell-keep-cancel"),
            Self::PageAccount => Some("shell-page-account"),
            Self::PageDevices => Some("shell-page-devices"),
            Self::PageSecurity => Some("shell-page-security"),
            Self::PagePrivacy => Some("shell-page-privacy"),
            Self::PageLanguage => Some("shell-page-language"),
            Self::PageAccessibility => Some("shell-page-accessibility"),
            Self::PageNodes => Some("shell-page-nodes"),
            Self::BannerNodes => Some("shell-banner-nodes"),
            Self::NodeChange => Some("shell-node-change"),
            Self::NodeLeave => Some("shell-node-leave"),
            Self::NodeUse => Some("shell-node-use"),
            Self::NodeQuestion(press) => Some(node_question_form(press)),
            Self::NodeIdCopy(node_box) => Some(node_copy_form(node_box)),
            Self::Devices(press) => devices_form(press),
            Self::SecurityDevices => Some("shell-security-devices"),
            Self::PaperOpen => Some("shell-paper-open"),
            Self::PaperBack => Some("shell-paper-back"),
            Self::PasswordOpen => Some("shell-password-open"),
            Self::PasswordBack => Some("shell-password-back"),
            Self::PasswordDone => Some("shell-password-done"),
            Self::CompromisedOpen => Some("shell-compromised-open"),
            Self::CompromisedBack => Some("shell-compromised-back"),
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
            Self::UsernameWay(way) => Some(username_way_form(way)),
            Self::ChooseEnglish => Some("shell-language-english"),
            Self::ChooseSpanish => Some("shell-language-spanish"),
            Self::Senders(place) => Some(senders_form(place)),
            Self::OpenChat(_)
            | Self::OpenRequest(_)
            | Self::Pick(_)
            | Self::CardCopied
            | Self::PaperReveal
            | Self::PasswordReveal(_)
            | Self::MoreText(_)
            | Self::DeviceLineSeen(_)
            | Self::Retry(_)
            | Self::Unsent(_)
            | Self::EraseChat(_) => None,
        }
    }

    /// What the focus memory of the dialogs knows the control by when it opens
    /// one: its form. The rows of the own devices share one word, and the page
    /// remembers which row it was.
    #[must_use]
    pub const fn opener(self) -> Option<&'static str> {
        match self {
            Self::Devices(DevicesPress::Name(DeviceNamePress::Ask(_))) => {
                Some("shell-device-name-ask")
            }
            other => other.form(),
        }
    }
}

/// The id of the form of `press`. The buttons of a row have forms of their own,
/// numbered by the place of the row.
const fn devices_form(press: DevicesPress) -> Option<&'static str> {
    match press {
        DevicesPress::Retry => Some("shell-devices-retry"),
        DevicesPress::Link => Some("shell-devices-link"),
        DevicesPress::Remove => Some("shell-devices-remove"),
        DevicesPress::Name(DeviceNamePress::Cancel) => Some("shell-device-name-cancel"),
        DevicesPress::Name(DeviceNamePress::Ask(_) | DeviceNamePress::Clear(_)) => None,
    }
}

/// The id of the form of `press`.
const fn delete_many_form(press: DeleteManyPress) -> &'static str {
    match press {
        DeleteManyPress::All => "shell-request-delete-all",
        DeleteManyPress::Unreadable => "shell-request-delete-unreadable",
    }
}

/// The id of the form of `press`.
const fn strangers_form(press: StrangersPress) -> &'static str {
    match press {
        StrangersPress::Open => "shell-strangers-open",
        StrangersPress::Switch => "shell-strangers-switch",
        StrangersPress::On => "shell-strangers-on",
        StrangersPress::Off => "shell-strangers-off",
    }
}

/// The id of the form of the way on `way`.
const fn username_way_form(way: WayOn) -> &'static str {
    match way {
        WayOn::Again => "shell-username-again",
        WayOn::FullOnly => "shell-username-full-only",
        WayOn::OtherName => "shell-username-other",
        WayOn::TakeBack => "shell-username-take-back",
    }
}

/// The id of the form of `press`.
const fn node_question_form(press: QuestionPress) -> &'static str {
    match press {
        QuestionPress::New => "shell-node-new",
        QuestionPress::KeepSaved => "shell-node-keep",
        QuestionPress::StopWithout => "shell-node-without-cancel",
        QuestionPress::Removal(RemovalPress::Ask(place)) => match place {
            NodePlace::First => "shell-node-remove-1",
            NodePlace::Second => "shell-node-remove-2",
            NodePlace::Third => "shell-node-remove-3",
            NodePlace::Fourth => "shell-node-remove-4",
        },
        QuestionPress::Removal(RemovalPress::Keep) => "shell-node-remove-keep",
        QuestionPress::Removal(RemovalPress::Confirm) => "shell-node-remove-confirm",
    }
}

/// The id of the form that copies the node ID of `node_box`.
const fn node_copy_form(node_box: NodeBox) -> &'static str {
    match node_box {
        NodeBox::Reached => "shell-node-copy-reached",
        NodeBox::Saved => "shell-node-copy-saved",
        NodeBox::Answered => "shell-node-copy-answered",
        NodeBox::QuestionSaved => "shell-node-copy-question-saved",
        NodeBox::QuestionNew => "shell-node-copy-question-new",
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
    /// The name the person gives an own device.
    DeviceName,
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
    /// The box of the question about a node that does not have the account.
    UseWithout,
    /// The form that edits the own profile: the display name and the bio.
    Profile,
    /// The own username: the name and who can find the person by it.
    Username,
    /// The seed from the paper copy.
    PaperCopy,
    /// The change of the password: the current one, and the new one twice.
    Password,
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
            Self::DeviceName => "shell-device-name-form",
            Self::Message(_) => "shell-message",
            Self::Keep => "shell-keep",
            Self::Node => "shell-node",
            Self::UseNew => "shell-node-confirm",
            Self::UseWithout => "shell-node-without-use",
            Self::Profile => "shell-profile",
            Self::Username => "shell-username",
            Self::PaperCopy => "shell-paper",
            Self::Password => "shell-password",
        }
    }

    /// The name of its field, or of its first one.
    #[must_use]
    pub const fn field(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Paste => "card",
            Self::Number => "number",
            Self::Alias | Self::DeviceName => "name",
            Self::Message(_) => "text",
            Self::Keep => "count",
            Self::Node => "node",
            Self::UseNew | Self::UseWithout => "ticked",
            Self::Profile => DISPLAY_NAME,
            Self::Username => USERNAME,
            Self::PaperCopy => RECOVERY_SEED,
            Self::Password => CURRENT_PASSWORD,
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

/// The id of the form of "Show more of it" under the message `key`. `place` is its
/// place in the history when it is stored, and among the messages that were not
/// sent when it is one of an earlier run: their keys never reach the page.
#[must_use]
pub fn more_form(key: MessageKey, place: Option<u64>) -> String {
    match key {
        MessageKey::Stored(_) => format!("shell-more-{}", place.unwrap_or(0)),
        MessageKey::Unsent(_) => format!("shell-more-unsent-{}", place.unwrap_or(0)),
        MessageKey::Session(number) => format!("shell-more-session-{number}"),
        MessageKey::Pending(ticket) => format!("shell-more-pending-{}", ticket.value()),
        MessageKey::Request(place) => format!("shell-more-request-{place}"),
    }
}

/// The id of the form of "Got it" on the line of `kind` about the devices of a
/// contact.
#[must_use]
pub const fn device_line_form(kind: DeviceLineKind) -> &'static str {
    match kind {
        DeviceLineKind::Removed => "shell-devices-removed-seen",
        DeviceLineKind::Added => "shell-devices-added-seen",
    }
}

/// The id of the form of "Give a name" and "Change name" on the row `place` of
/// the own devices.
#[must_use]
pub fn device_name_form(place: usize) -> String {
    format!("shell-device-name-{place}")
}

/// The id of the form of "Remove name" on the row `place` of the own devices.
#[must_use]
pub fn clear_device_name_form(place: usize) -> String {
    format!("shell-device-name-clear-{place}")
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

/// The id of the form of "Delete message" under the own message of the send of
/// `ticket` that was not sent.
#[must_use]
pub fn delete_pending_form(ticket: SendTicket) -> String {
    format!("shell-delete-pending-{}", ticket.value())
}

/// The id of the form of "Try again" under the message at `place` among the ones
/// of an earlier run that were not sent.
#[must_use]
pub fn retry_unsent_form(place: u64) -> String {
    format!("shell-retry-unsent-{place}")
}

/// The id of the form of "Delete message" under the message at `place` among the
/// ones of an earlier run that were not sent.
#[must_use]
pub fn delete_unsent_form(place: u64) -> String {
    format!("shell-delete-unsent-{place}")
}

/// The event of the model for `press`.
const fn unsent_event(press: UnsentPress) -> UserEvent {
    match press {
        UnsentPress::RetryPending(ticket) => UserEvent::RetryPendingPressed(ticket),
        UnsentPress::Retry(row) => UserEvent::RetryUnsentPressed(row),
        UnsentPress::Delete(row) => UserEvent::DeleteUnsentPressed(row),
    }
}

/// The event of the model for `press`, or `None` for a part that is not built.
const fn devices_event(press: DevicesPress) -> Option<UserEvent> {
    match press {
        DevicesPress::Retry => Some(UserEvent::DevicesRetryPressed),
        DevicesPress::Name(press) => Some(UserEvent::DeviceName(press)),
        // Not built yet: link a device, and remove one.
        DevicesPress::Link | DevicesPress::Remove => None,
    }
}

/// The event of the model for `press`.
const fn delete_many_event(press: DeleteManyPress) -> UserEvent {
    match press {
        DeleteManyPress::All => UserEvent::RequestDeleteAllPressed,
        DeleteManyPress::Unreadable => UserEvent::RequestDeleteUnreadablePressed,
    }
}

/// The event of the model for `press`. The setting is on the page that the
/// "User settings" row opens.
const fn strangers_event(press: StrangersPress) -> UserEvent {
    match press {
        StrangersPress::Open => UserEvent::SettingsPressed,
        StrangersPress::Switch => UserEvent::StrangersSwitched,
        StrangersPress::On => UserEvent::StrangersChosen(true),
        StrangersPress::Off => UserEvent::StrangersChosen(false),
    }
}

/// The event of the model for `press`.
const fn node_question_event(press: QuestionPress) -> UserEvent {
    match press {
        QuestionPress::New => UserEvent::NodeNewPressed,
        QuestionPress::KeepSaved => UserEvent::NodeKeepPressed,
        QuestionPress::StopWithout => UserEvent::NodeWithout(WithoutPress::Stopped),
        QuestionPress::Removal(press) => UserEvent::NodeRemoval(press),
    }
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
        ShellControl::RequestTextsRetry => UserEvent::RequestTextsRetryPressed,
        ShellControl::RequestDeleteMany(press) => delete_many_event(press),
        ShellControl::RequestCancel => UserEvent::RequestCancelled,
        ShellControl::RequestConfirm => UserEvent::RequestConfirmed,
        ShellControl::ChatDetails => UserEvent::DetailsPressed,
        ShellControl::Older => UserEvent::OlderPressed,
        ShellControl::Newest => UserEvent::NewestPressed,
        ShellControl::MoreText(message) => UserEvent::MorePressed(message),
        ShellControl::DeviceLineSeen(line) => UserEvent::DeviceLineSeen(line),
        ShellControl::MoreContacts => UserEvent::MoreContactsPressed,
        ShellControl::Retry(row) => UserEvent::RetryPressed(row),
        ShellControl::Unsent(press) => unsent_event(press),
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
        ShellControl::Strangers(press) => strangers_event(press),
        ShellControl::Lock => UserEvent::LockPressed,
        ShellControl::SettingsBack => UserEvent::SettingsClosed,
        ShellControl::KeepConfirm => UserEvent::KeepConfirmed,
        ShellControl::KeepCancel => UserEvent::KeepCancelled,
        ShellControl::PageAccount => UserEvent::SettingsPagePressed(Page::Account),
        // "Manage devices" is the way of the menu, so the devices are read.
        ShellControl::PageDevices | ShellControl::SecurityDevices => {
            UserEvent::SettingsPagePressed(Page::Devices)
        }
        ShellControl::PageSecurity => UserEvent::SettingsPagePressed(Page::Security),
        ShellControl::PagePrivacy => UserEvent::SettingsPagePressed(Page::Privacy),
        ShellControl::PageLanguage => UserEvent::SettingsPagePressed(Page::Language),
        ShellControl::PageAccessibility => UserEvent::SettingsPagePressed(Page::Accessibility),
        ShellControl::PageNodes => UserEvent::SettingsPagePressed(Page::Nodes),
        ShellControl::BannerNodes => UserEvent::NodesPressed,
        ShellControl::NodeChange => UserEvent::NodeChangePressed,
        ShellControl::NodeLeave => UserEvent::NodeLeft,
        ShellControl::NodeUse => UserEvent::NodeUsePressed,
        ShellControl::NodeQuestion(press) => node_question_event(press),
        ShellControl::NodeIdCopy(place) => UserEvent::NodeCopyPressed(place),
        ShellControl::Devices(press) => return devices_event(press),
        ShellControl::PaperOpen => UserEvent::PaperOpenPressed,
        ShellControl::PaperBack => UserEvent::PaperLeft,
        ShellControl::PaperReveal => UserEvent::PaperRevealToggled,
        ShellControl::PasswordOpen => UserEvent::PasswordOpenPressed,
        ShellControl::PasswordBack => UserEvent::PasswordLeft,
        ShellControl::PasswordDone => UserEvent::PasswordEndRead,
        ShellControl::PasswordReveal(field) => UserEvent::PasswordRevealToggled(field),
        ShellControl::CompromisedOpen => UserEvent::CompromisedPressed,
        ShellControl::CompromisedBack => UserEvent::CompromisedLeft,
        ShellControl::ProfileEdit => UserEvent::ProfileEditPressed,
        ShellControl::ProfileCancel => UserEvent::ProfileCancelled,
        ShellControl::ProfileRetry => UserEvent::ProfileRetryPressed,
        ShellControl::PublishUsername | ShellControl::ChangeUsername => UserEvent::UsernamePressed,
        ShellControl::UsernameCancel => UserEvent::UsernameLeft,
        ShellControl::UsernameRetry => UserEvent::UsernameRetryPressed,
        ShellControl::UsernameDismiss => UserEvent::UsernameDismissed,
        ShellControl::UsernameConfirm => UserEvent::UsernameConfirmed,
        ShellControl::UsernameWay(way) => UserEvent::UsernameWayPressed(way),
        // The place that keeps a choice writes it first: `choose_language`,
        // `choose_senders` and `switch_previews` take these.
        ShellControl::ChooseEnglish
        | ShellControl::ChooseSpanish
        | ShellControl::Senders(_)
        | ShellControl::Previews
        // Not built yet: scan a code.
        | ShellControl::Scan
        // Not built yet: the keys and devices of a contact.
        | ShellControl::KeysDevices
        // Not built yet: block a contact.
        | ShellControl::Block
        // Not built yet: choose, change and remove a picture.
        | ShellControl::ChangeBanner
        | ShellControl::ChangePicture
        | ShellControl::RemovePicture => return None,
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

/// The choice of `language`: the place that keeps the choice writes it first,
/// and the model is told how that went. The language in use is written like any
/// other: it may be the one of the system, with nothing saved. Gives whether the
/// window takes the language now: only after a write that worked, so a failed
/// write leaves the window as it is. Gives also the effect the driver performs
/// after it: a read of the chats that is due can start here.
pub fn choose_language(
    language: Language,
    store: &dyn LanguageStore,
    shell: &mut Shell,
) -> (bool, ShellEffect) {
    let kept = store.keep(language).is_ok();
    let effect = apply(shell, UserEvent::LanguageKept { language, kept });
    (kept, effect)
}

/// The id of the form of the card that names the sender at `place`.
const fn senders_form(place: SenderPlace) -> &'static str {
    match place {
        SenderPlace::Each => "shell-senders-each",
        SenderPlace::First => "shell-senders-first",
        SenderPlace::Last => "shell-senders-last",
    }
}

/// The choice of `place` for the names in a chat: `store` writes it first, and
/// the model is told how that went. Gives the effect the driver performs after
/// it, as [`choose_language`].
pub fn choose_senders(
    place: SenderPlace,
    store: &dyn SenderStore,
    shell: &mut Shell,
) -> ShellEffect {
    let kept = store.keep(place).is_ok();
    apply(shell, UserEvent::SendersKept { place, kept })
}

/// The press of the switch of the last messages in the chat list: `store` writes
/// the other choice first, and the model is told how that went. Gives the effect
/// the driver performs after it, as [`choose_language`].
pub fn switch_previews(store: &dyn PreviewStore, shell: &mut Shell) -> ShellEffect {
    let shown = !shell.previews.shown;
    let kept = store.keep(shown).is_ok();
    apply(shell, UserEvent::PreviewsKept { shown, kept })
}

/// What the press of `control` does to `shell`, and the effect the driver
/// performs after it.
pub fn handle(control: ShellControl, shell: &mut Shell) -> ShellEffect {
    event_of(control).map_or(ShellEffect::None, |event| apply(shell, event))
}

/// What the submit of the form `form`, which carried `data`, does to
/// `shell`, and what the driver performs after it. `rules` judges a new
/// password before it goes on.
pub fn submit(
    form: FieldForm,
    data: &FormData,
    shell: &mut Shell,
    rules: &dyn PasswordRules,
) -> Asked {
    let text = || forms::take(data, form.field());
    let event = match form {
        FieldForm::Search => UserEvent::SearchSubmitted(SearchText::new(text())),
        FieldForm::Paste => UserEvent::CardSubmitted(PastedCard::new(text())),
        FieldForm::Number => UserEvent::NumberSubmitted(TypedNumber::new(text())),
        FieldForm::Alias => UserEvent::AliasSubmitted(LocalNameText::new(text())),
        FieldForm::DeviceName => UserEvent::DeviceNameSubmitted(LocalNameText::new(text())),
        FieldForm::Message(to) => UserEvent::SendSubmitted {
            to,
            text: MessageText::new(text()),
        },
        FieldForm::Keep => UserEvent::KeepSubmitted {
            choice: choice_of(&forms::take(data, KEEP_CHOICE)),
            typed: text(),
        },
        FieldForm::Node => UserEvent::NodeSubmitted(NodeEntry::typed(text())),
        FieldForm::UseNew => UserEvent::NodeNewConfirmed {
            ticked: text() == TICKED,
        },
        FieldForm::UseWithout => UserEvent::NodeWithout(WithoutPress::Used {
            ticked: text() == TICKED,
        }),
        FieldForm::Profile => UserEvent::ProfileSubmitted(ProfileEntry {
            name: DisplayName::typed(text()),
            bio: BioText::typed(forms::take(data, BIO)),
        }),
        FieldForm::Username => UserEvent::UsernameSubmitted {
            typed: TypedName::new(text()),
            findable: findable_of(&forms::take(data, FINDABLE)),
        },
        FieldForm::PaperCopy => return submit_paper(data, shell),
        FieldForm::Password => return submit_password(data, shell, rules),
    };
    apply(shell, event).into()
}

/// The submit of the form of the paper copy: the typed seed goes on only beside
/// the effect that takes it. When the model refuses the submit, it is dropped
/// here.
fn submit_paper(data: &FormData, shell: &mut Shell) -> Asked {
    let typed = take_seed(data);
    match apply(shell, UserEvent::PaperSent) {
        effect @ ShellEffect::CheckPaperCopy { .. } => Asked {
            effect,
            carried: ShellCarried::Seed(typed),
        },
        other => other.into(),
    }
}

/// The submit of the form that changes the password. The two new ones are
/// compared here, `rules` judges them and one of them is dropped: the model
/// learns how they look. The current and the new one go on only beside the
/// effect that takes them; after any other answer of the model they are dropped
/// here.
fn submit_password(data: &FormData, shell: &mut Shell, rules: &dyn PasswordRules) -> Asked {
    let (current, new) = take_change(data);
    let verdict = secret::judge(&new, rules);
    let new = secret::accept(new);
    match apply(shell, UserEvent::PasswordSent(verdict)) {
        effect @ ShellEffect::ChangePassword { .. } => Asked {
            effect,
            carried: ShellCarried::Passwords(ChangeEntry::new(current, new)),
        },
        other => other.into(),
    }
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

/// The page said whether the message field of the form drawn for `with` at the
/// generation `form` is empty.
pub fn field_seen(with: AccountKey, form: u32, empty: bool, shell: &mut Shell) -> ShellEffect {
    hand(shell, ShellEvent::Field { with, form, empty })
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
