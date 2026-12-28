// SPDX-License-Identifier: AGPL-3.0-only
//! The test double of the chat port. It exists in test builds only: no window
//! and no product code runs on it.
//!
//! [`ChatDouble`] answers every call from a [`ChatScript`] the test wrote,
//! hands out the events of its queue one by one and keeps the list of the
//! calls it saw. When it is dropped it says so in a [`DropRecord`], with the
//! number of calls it had seen by then, so a test can prove that no call came
//! after the drop.
//!
//! A double made by [`ChatDouble::bounded`] also keeps the messages of each
//! chat and refuses a send once a chat is full, as the account library does.

mod contact_devices;
mod contacts;
mod history;
mod kept;
mod names;
mod requests;
mod session;
mod stored;
mod talk;

pub(crate) use contact_devices::device_line;
pub(crate) use names::{named, names_of};
pub(crate) use requests::{ACCEPT_FAULTS, REQUEST_DELETE_FAULTS, STRANGERS_FAULTS, TEXTS_FAULTS};

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use crate::port::account_at::AccountAt;
use crate::port::chat::{
    AcceptFault, Accepted, DeviceLine, DeviceLineId, DeviceLinesFault, NotEnded,
    RequestDeleteFault, RequestKey, RequestLine, RequestList, RequestSet, RequestText,
    RequestTexts, RequestTrust, RequestsDeleted, StrangersFault, TextsFault, UnreadableKey,
};
use crate::port::chat::{
    AccountHex, AccountKey, AddAnswer, AddFault, Added, AddedBy, AliasFault, CardFault, CardFound,
    CardText, ChatEvent, ChatPage, ChatRowLine, ContactFacts, ContactLine, ContactName,
    ContactPage, ContactsCursor, DeleteFault, FindFault, Findable, Found, HasWritten, KnownNames,
    LastMessage, ListFault, LocalNameText, Me, NodesChange, NumberFault, PasteFault, PastedCard,
    SafetyNumber, SearchText, StartFault, StartReport, StoredRequests, Trust, TypedNumber,
};
use crate::port::chat::{
    DeleteUnsentFault, Delivery, Direction, HistoryFault, HistoryPosition, HistorySlice, Line,
    MessageText, RowKey, SendFault, SendOutcome, ShownFault, StoreFault, Told,
};
use crate::port::deletion::DeletionFault;
use crate::port::devices::{
    DeviceFingerprintText, DeviceNameFault, DeviceRow, DeviceState, DevicesFault, OwnDeviceId,
    OwnDevices,
};
use crate::port::first_run::{AccountNumber, NodeRefusal, ReachedNode, SavedNode};
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::password::{BrokenRule, ChangeFault, PasswordChanged};
use crate::port::pasted_seed::PastedCopy;
use crate::port::profile::{
    PictureState, ProfileBio, ProfileEntry, ProfileFault, ProfileName, ProfileView,
};
use crate::port::space::{ClearFault, Fullness, KeepFault, KeepNewest, Space, SpaceFault};
use crate::port::username::{
    FullNameText, HeldNow, NameCheck, OwnName, Standing, UsernameFault, UsernameWrite, Written,
};
use crate::secret::{ChangeEntry, SecretText};
use kept::KeptChats;

use super::later::Later;

/// The account key with every byte `byte`.
pub(crate) const fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
}

/// The hex of the account key with every byte `byte`.
pub(crate) fn hex(byte: u8) -> AccountHex {
    AccountHex::new(format!("{byte:02x}").repeat(32))
}

/// A contact with the chosen name `name`, the key of `byte`, not verified.
pub(crate) fn contact(byte: u8, name: &str) -> ContactLine {
    ContactLine {
        account: key(byte),
        name: ContactName::chosen(name.to_owned()),
        hex: hex(byte),
        number: account_number(byte),
        trust: Trust::NotVerified,
        facts: ContactFacts {
            added_by: AddedBy::Card,
            has_written: HasWritten::Yes,
        },
        chosen: None,
    }
}

/// The contact `byte` named `name`, added as `added_by`, that `has_written`.
pub(crate) fn known_as(
    byte: u8,
    name: &str,
    added_by: AddedBy,
    has_written: HasWritten,
) -> ContactLine {
    ContactLine {
        facts: ContactFacts {
            added_by,
            has_written,
        },
        ..contact(byte, name)
    }
}

/// The contact `byte` named `name`, added by username, no message of which is
/// stored.
pub(crate) fn by_username(byte: u8, name: &str) -> ContactLine {
    known_as(byte, name, AddedBy::Username, HasWritten::NoneStored)
}

/// The chat with `contact` whose newest message is `text`, written by
/// `direction` and stored at `time_ms`; an own one was sent and confirmed.
pub(crate) fn chat_row(
    contact: ContactLine,
    direction: Direction,
    text: &str,
    time_ms: u64,
) -> ChatRowLine {
    ChatRowLine {
        contact,
        last: LastMessage {
            time_ms,
            direction,
            preview: MessageText::new(text.to_owned()),
            cut: false,
            delivery: match direction {
                Direction::Sent => Some(Delivery::Sent),
                Direction::Received => None,
            },
        },
        unread: 0,
    }
}

/// The account number of the scripts for the account of `byte`.
pub(crate) fn account_number(byte: u8) -> AccountNumber {
    let group = format!("{byte:02X}{byte:02X}");
    super::account_number(&format!("{group} {group} {group} {group}"))
}

/// A request of the account of `byte` with the name `name`, first seen
/// `first_seen_ms` after 1970, its number not compared.
pub(crate) fn request(byte: u8, name: Option<&str>, first_seen_ms: u64) -> RequestLine {
    RequestLine {
        account: key(byte),
        number: account_number(byte),
        name: name.map(|name| ContactName::chosen(name.to_owned())),
        first_seen_ms,
        trust: RequestTrust::NotCompared,
    }
}

/// The list with the requests `rows`, every one readable.
pub(crate) const fn request_list(rows: Vec<RequestLine>) -> RequestList {
    RequestList {
        rows,
        unreadable: 0,
        deletable: Vec::new(),
    }
}

/// The list with the requests `rows` and `unreadable` more that cannot be read,
/// of which `deletable` can be deleted.
pub(crate) fn unreadable_list(
    rows: Vec<RequestLine>,
    unreadable: usize,
    deletable: usize,
) -> RequestList {
    RequestList {
        rows,
        unreadable,
        deletable: std::iter::repeat_with(UnreadableKey::unique)
            .take(deletable)
            .collect(),
    }
}

/// What this device kept of a request: `texts`, each with when it arrived in
/// milliseconds after 1970, and none missing.
pub(crate) fn request_texts(texts: &[(u64, &str)]) -> RequestTexts {
    RequestTexts {
        texts: texts
            .iter()
            .map(|(time_ms, text)| RequestText {
                time_ms: *time_ms,
                text: MessageText::new((*text).to_owned()),
            })
            .collect(),
        not_kept: false,
    }
}

/// The position `place` of a history.
pub(crate) const fn at(place: u64) -> HistoryPosition {
    HistoryPosition::new(place)
}

/// The key of the message the tests store at `place`.
pub(crate) fn row(place: u64) -> RowKey {
    let mut bytes = [0; 16];
    bytes[0] = 0xA5;
    bytes[8..].copy_from_slice(&place.to_be_bytes());
    RowKey::new(bytes)
}

/// `state` as the runtime gives it out with `number`: one that can still
/// change by itself when a copy waits for a node.
pub(crate) const fn told(number: u64, state: Delivery) -> Told {
    Told {
        state,
        number,
        open: state.waits(),
    }
}

/// The own message at `place` with `text`, now `told`.
pub(crate) fn own_line(place: u64, text: &str, told: Told) -> Line {
    Line {
        delivery: Some(told),
        ..line(place, Direction::Sent, text, 0)
    }
}

/// The message at `place`, written by `direction`, with `text`, stored at
/// `time_ms`; an own one was sent and confirmed.
pub(crate) fn line(place: u64, direction: Direction, text: &str, time_ms: u64) -> Line {
    Line {
        at: at(place),
        row: row(place),
        direction,
        time_ms,
        text: MessageText::new(text.to_owned()),
        delivery: match direction {
            Direction::Sent => Some(told(0, Delivery::Sent)),
            Direction::Received => None,
        },
        sending: false,
    }
}

/// A page with `lines`.
pub(crate) fn slice(lines: Vec<Line>) -> HistorySlice {
    HistorySlice {
        lines,
        ..HistorySlice::default()
    }
}

/// A send stored at `place`, taken by a node.
pub(crate) fn sent_at(place: u64, text: &str) -> SendOutcome {
    SendOutcome {
        row: row(place),
        warned: false,
        slice: slice(vec![line(place, Direction::Sent, text, 0)]),
    }
}

/// The key of the own account in the scripts: no contact of a test has it.
pub(crate) const OWN: AccountKey = key(0xEE);

/// The own person with the display name `name` and the username `username`,
/// findable by name.
pub(crate) fn me(name: &str, username: &str) -> Me {
    Me {
        account: OWN,
        hex: hex(0xEE),
        name: Some(ContactName::chosen(name.to_owned())),
        username: Some(own_name(username, Findable::ByName)),
    }
}

/// The own username `name` that the node confirmed, found as `findable` says.
/// It has a second part only while it is published, and another name can be
/// published.
pub(crate) fn own_name(name: &str, findable: Findable) -> OwnName {
    OwnName {
        name: name.to_owned(),
        full: (findable != Findable::NotPublished)
            .then(|| FullNameText::new(format!("{name}#7K2M-91QF-H3TD-X8RB"))),
        findable,
        standing: Standing::Confirmed,
        rename_allowed: true,
        kept: None,
        check: check_of(name),
    }
}

/// The check of the username `name`: other letter case and wide letters name it
/// too, as in the account library.
fn check_of(name: &str) -> NameCheck {
    let name = name.to_owned();
    NameCheck::new(move |typed| {
        let narrow = |letter: char| match letter {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(letter) - 0xfee0).unwrap_or(letter),
            _ => letter,
        };
        let typed: String = typed.chars().map(narrow).collect();
        typed.eq_ignore_ascii_case(&name)
    })
}

/// A result of a search: the key of `byte`, the username `username`.
pub(crate) fn found(byte: u8, username: &str) -> Found {
    Found {
        account: key(byte),
        username: ContactName::chosen(username.to_owned()),
        number: account_number(byte),
    }
}

/// A card read for the key of `byte`.
pub(crate) fn card_found(byte: u8) -> CardFound {
    CardFound {
        account: key(byte),
        number: account_number(byte),
    }
}

/// The safety number `00000 11111 … 11111`.
pub(crate) fn number() -> SafetyNumber {
    let digits: String = (0..12)
        .map(|group| (group % 10).to_string().repeat(5))
        .collect();
    SafetyNumber::from_digits(&digits).unwrap_or_else(|| unreachable!("60 digits"))
}

/// The contact of `byte` named `name`, just added from a card, not verified.
pub(crate) fn added(byte: u8, name: &str) -> Added {
    Added {
        contact: contact(byte, name),
        username: None,
        number: number(),
        removed: 0,
        nodes_changed: NodesChange::None,
    }
}

/// The fingerprint of the tests whose four groups are `digit` written four
/// times: `1111-1111-1111-1111` for 1.
pub(crate) fn fingerprint(digit: u8) -> DeviceFingerprintText {
    let group = digit.to_string().repeat(4);
    DeviceFingerprintText::new(format!("{group}-{group}-{group}-{group}"))
}

/// A device row with the number and the fingerprint of `digit` in `state`,
/// `this_device` or not, with no name.
pub(crate) fn device(digit: u8, state: DeviceState, this_device: bool) -> DeviceRow {
    DeviceRow {
        id: OwnDeviceId::new(u64::from(digit)),
        name: None,
        fingerprint: fingerprint(digit),
        state,
        this_device,
    }
}

/// The row `row` with the name `name`.
pub(crate) fn named_device(row: DeviceRow, name: &str) -> DeviceRow {
    DeviceRow {
        name: Some(LocalNameText::new(name.to_owned())),
        ..row
    }
}

/// The devices `rows`, while no removal of a device waits.
pub(crate) const fn own_devices(rows: Vec<DeviceRow>) -> OwnDevices {
    OwnDevices {
        rows,
        waits: Vec::new(),
    }
}

/// A published profile with no picture, named `name`, with the bio `bio`.
pub(crate) fn profile(name: &str, bio: &str) -> ProfileView {
    ProfileView {
        name: ProfileName::new(name.to_owned()),
        bio: ProfileBio::new(bio.to_owned()),
        avatar: PictureState::Absent,
        banner: PictureState::Absent,
        published: true,
    }
}

/// The call of a double that does not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Waits {
    /// Every call answers.
    None,
    /// `own_person`: a store that is still read.
    Stored,
    /// `page`: a history that is still read.
    Page,
    /// `start`: an open that is still running.
    Start,
    /// `lock`: an account that is still closing, until
    /// [`ChatDouble::end_the_lock`].
    Lock,
    /// `check_paper_copy`: a check that is still running, until
    /// [`ChatDouble::end_the_check`].
    Paper,
    /// `change_password`: a change that is still running, until
    /// [`ChatDouble::end_the_change`].
    Change,
    /// `account_at`: a node that is still asked, until
    /// [`ChatDouble::end_the_ask`].
    Ask,
    /// `mark_shown`: a mark that waits behind another call of the account
    /// library, until [`ChatDouble::end_the_mark`].
    Shown,
    /// `delete_profile`: a deletion that is still running, until
    /// [`ChatDouble::end_the_deletion`].
    Deletion,
    /// `send`: a text that is still being stored, until
    /// [`ChatDouble::end_the_store`].
    Storing,
    /// Every send: a stored text whose send still runs, until
    /// [`ChatDouble::end_the_send`].
    Sent,
}

/// What a [`ChatDouble`] answers.
#[derive(Debug, Clone)]
pub(crate) struct ChatScript {
    /// The answer of `start`.
    pub(crate) start: Result<StartReport, StartFault>,
    /// The answer of `contacts`.
    pub(crate) contacts: Result<ContactPage, ListFault>,
    /// The answer of `chats`.
    pub(crate) chats: Result<ChatPage, ListFault>,
    /// The events `next_event` hands out, in order. When it is empty,
    /// `next_event` answers `None` (the runtime ended), or never answers when
    /// `hold` is set (a runtime that is still running).
    pub(crate) events: VecDeque<ChatEvent>,
    /// `next_event` waits forever once the queue is empty.
    pub(crate) hold: bool,
    /// The call that does not answer.
    pub(crate) waits: Waits,
    /// The answer of `own_card`.
    pub(crate) card: Result<CardText, CardFault>,
    /// The answer of `search`.
    pub(crate) search: Result<Vec<Found>, FindFault>,
    /// The answer of `read_card`.
    pub(crate) read: Result<CardFound, PasteFault>,
    /// The answer of `add_found` and `add_card`.
    pub(crate) add: Result<AddAnswer, AddFault>,
    /// The answer of `safety_number`.
    pub(crate) number: Result<SafetyNumber, NumberFault>,
    /// The answer of `verify`.
    pub(crate) verify: Result<Trust, NumberFault>,
    /// The answer of `page`.
    pub(crate) page: Result<HistorySlice, HistoryFault>,
    /// The first answer of `send`: the key of the stored text.
    pub(crate) stored: Result<RowKey, StoreFault>,
    /// The answer of every send of a stored text.
    pub(crate) send: Result<SendOutcome, SendFault>,
    /// The answer of `delete_unsent`.
    pub(crate) delete_unsent: Result<(), DeleteUnsentFault>,
    /// The answer of `delivery`.
    pub(crate) delivery: Vec<(RowKey, Told)>,
    /// The answer of `mark_shown`.
    pub(crate) shown: Result<(), ShownFault>,
    /// The answer of `delete_history`.
    pub(crate) delete: Result<(), ClearFault>,
    /// The answer of `delete_contact`.
    pub(crate) delete_contact: Result<(), DeleteFault>,
    /// The answer of `contact_devices`.
    pub(crate) contact_devices: Result<Vec<DeviceLine>, DeviceLinesFault>,
    /// The answer of `end_contact_devices`.
    pub(crate) devices_ended: Result<(), NotEnded>,
    /// The answer of `requests`.
    pub(crate) requests: Result<RequestList, ListFault>,
    /// The answer of `accept_request`.
    pub(crate) accept: Result<Accepted, AcceptFault>,
    /// The answer of `delete_request`.
    pub(crate) delete_request: Result<(), RequestDeleteFault>,
    /// The answer of `delete_requests`.
    pub(crate) delete_requests: Result<RequestsDeleted, RequestDeleteFault>,
    /// The answer of `request_texts` for each account; an account with none
    /// has a request with no message.
    pub(crate) request_texts: HashMap<AccountKey, Result<RequestTexts, TextsFault>>,
    /// The answer of `refuses_strangers`. A set that works changes it.
    pub(crate) refuses_strangers: Result<bool, StrangersFault>,
    /// The answer of `set_refuse_strangers`.
    pub(crate) set_refuse_strangers: Result<(), StrangersFault>,
    /// The answer of `set_alias`.
    pub(crate) alias: Result<(), AliasFault>,
    /// The answer of `clear_alias`.
    pub(crate) unalias: Result<(), AliasFault>,
    /// The answer of `history_space`.
    pub(crate) space: Result<Space, SpaceFault>,
    /// The answer of `set_keep`.
    pub(crate) keep: Result<(), KeepFault>,
    /// The answer of `own_devices`.
    pub(crate) devices: Result<OwnDevices, DevicesFault>,
    /// The answer of `name_own_device`.
    pub(crate) device_name: Result<(), DeviceNameFault>,
    /// The answer of `kept_node`.
    pub(crate) kept_node: Result<Option<SavedNode>, NodeRefusal>,
    /// The answer of `keep_node`.
    pub(crate) keep_node: Result<(), NodeRefusal>,
    /// The answer of `account_at`.
    pub(crate) account_at: AccountAt,
    /// The answer of `own_profile`.
    pub(crate) own_profile: Result<Option<ProfileView>, ProfileFault>,
    /// The answer of `publish_profile`.
    pub(crate) published: Result<ProfileView, ProfileFault>,
    /// The answer of `own_username`.
    pub(crate) username: Result<Option<OwnName>, UsernameFault>,
    /// The answer of `write_username`.
    pub(crate) written: Written,
    /// The answer of `check_paper_copy`.
    pub(crate) paper: Result<PaperCopy, PaperFault>,
    /// The answer of `pasted_copy`.
    pub(crate) pasted_copy: PastedCopy,
    /// The answer of `broken_rule`.
    pub(crate) rule: Option<BrokenRule>,
    /// The answer of `change_password`.
    pub(crate) change: Result<PasswordChanged, ChangeFault>,
    /// The answer of `contact_profile`.
    pub(crate) contact_profile: Result<Option<ProfileView>, ProfileFault>,
    /// The answer of `own_person`.
    pub(crate) person: Option<Me>,
    /// The answer of `known_names`; `None` for the names of the lists of this
    /// script.
    pub(crate) names: Option<Arc<KnownNames>>,
    /// The answer of `stored_requests`.
    pub(crate) stored_requests: StoredRequests,
    /// The answer of `delete_profile`.
    pub(crate) deletion: Result<(), DeletionFault>,
}

impl ChatScript {
    /// A runtime that opens for "Sam Rivera" with no contact and no event.
    pub(crate) fn opened() -> Self {
        Self {
            start: Ok(StartReport {
                me: me("Sam Rivera", "sam"),
                contacts: ContactPage::default(),
                chats: Ok(Box::default()),
            }),
            contacts: Ok(ContactPage::default()),
            chats: Ok(ChatPage::default()),
            events: VecDeque::new(),
            hold: false,
            waits: Waits::None,
            card: Ok(CardText::new("02ab".to_owned())),
            search: Ok(vec![found(5, "ana")]),
            read: Ok(card_found(7)),
            add: Ok(added(5, "Ana").into()),
            number: Ok(number()),
            verify: Ok(Trust::Verified),
            page: Ok(HistorySlice::default()),
            stored: Ok(row(0)),
            send: Ok(sent_at(0, "hola")),
            delete_unsent: Ok(()),
            delivery: Vec::new(),
            shown: Ok(()),
            delete: Ok(()),
            delete_contact: Ok(()),
            contact_devices: Ok(Vec::new()),
            devices_ended: Ok(()),
            requests: Ok(RequestList::default()),
            accept: Ok(Accepted::default()),
            delete_request: Ok(()),
            delete_requests: Ok(RequestsDeleted::default()),
            request_texts: HashMap::new(),
            refuses_strangers: Ok(false),
            set_refuse_strangers: Ok(()),
            alias: Ok(()),
            unalias: Ok(()),
            space: Ok(Space {
                fullness: Fullness::of(0, 100),
                keep: None,
            }),
            keep: Ok(()),
            devices: Ok(own_devices(vec![device(1, DeviceState::Active, true)])),
            device_name: Ok(()),
            kept_node: Ok(None),
            keep_node: Ok(()),
            account_at: AccountAt::Held,
            own_profile: Ok(Some(profile("Sam Rivera", "Coffee, long walks."))),
            published: Ok(profile("Sam Rivera", "Coffee, long walks.")),
            username: Ok(Some(own_name("sam", Findable::ByName))),
            written: Written {
                outcome: Ok(()),
                held: HeldNow::Read(Some(own_name("sam", Findable::ByName))),
            },
            paper: Ok(PaperCopy::Match),
            pasted_copy: PastedCopy::Tried,
            rule: None,
            change: Ok(PasswordChanged::Confirmed),
            contact_profile: Ok(None),
            person: Some(me("Sam Rivera", "sam")),
            names: None,
            stored_requests: StoredRequests::None,
            deletion: Ok(()),
        }
    }
}

/// One call a [`ChatDouble`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChatCall {
    /// `start`.
    Start,
    /// `next_event`.
    NextEvent,
    /// `contacts`, with the cursor and the rows asked for.
    Contacts(Option<ContactsCursor>, usize),
    /// `chats`, with the cursor and the rows asked for.
    Chats(Option<ContactsCursor>, usize),
    /// `own_card`.
    OwnCard,
    /// `search`, with the name.
    Search(SearchText),
    /// `add_found`, with the account.
    AddFound(AccountKey),
    /// `read_card`, with the pasted text.
    ReadCard(PastedCard),
    /// `add_card`, with the account.
    AddCard(AccountKey),
    /// `leave_add`.
    LeaveAdd,
    /// `safety_number`, with the account.
    SafetyNumber(AccountKey),
    /// `verify`, with the account and the typed number.
    Verify(AccountKey, TypedNumber),
    /// `page`.
    Page(AccountKey, Option<HistoryPosition>),
    /// `send`, with the message that was not sent and that the text replaces.
    Send(AccountKey, MessageText, Option<RowKey>),
    /// `send_unsent`.
    SendUnsent(AccountKey, RowKey),
    /// `send_again`.
    SendAgain(AccountKey, MessageText),
    /// `delete_unsent`.
    DeleteUnsent(RowKey),
    /// `delivery`, with the account and the messages.
    Delivery(AccountKey, Vec<RowKey>),
    /// `mark_shown`, with the account and the message.
    MarkShown(AccountKey, RowKey),
    /// `pause`, with the time.
    Pause(Duration),
    /// `delete_history`, with the account.
    DeleteHistory(AccountKey),
    /// `delete_contact`, with the account.
    DeleteContact(AccountKey),
    /// `contact_devices`, with the account.
    ContactDevices(AccountKey),
    /// `end_contact_devices`, with the number of the change.
    EndContactDevices(DeviceLineId),
    /// `requests`.
    Requests,
    /// `accept_request`, with the request.
    AcceptRequest(RequestKey),
    /// `delete_request`, with the request.
    DeleteRequest(RequestKey),
    /// `delete_requests`, with the requests.
    DeleteRequests(RequestSet),
    /// `request_texts`, with the request.
    RequestTexts(RequestKey),
    /// `refuses_strangers`.
    RefusesStrangers,
    /// `set_refuse_strangers`, with the setting.
    SetRefuseStrangers(bool),
    /// `set_alias`, with the account and the name.
    SetAlias(AccountKey, LocalNameText),
    /// `clear_alias`, with the account.
    ClearAlias(AccountKey),
    /// `history_space`.
    HistorySpace,
    /// `set_keep`, with the setting.
    SetKeep(Option<KeepNewest>),
    /// `own_devices`.
    OwnDevices,
    /// `name_own_device`, with the device and the name; `None` removes it.
    NameOwnDevice(OwnDeviceId, Option<LocalNameText>),
    /// `kept_node`.
    KeptNode,
    /// `keep_node`, with the node.
    KeepNode(ReachedNode),
    /// `account_at`, with the node.
    AccountAt(ReachedNode),
    /// `own_profile`.
    OwnProfile,
    /// `publish_profile`, with what was typed.
    PublishProfile(ProfileEntry),
    /// `own_username`.
    OwnUsername,
    /// `write_username`, with the change.
    WriteUsername(UsernameWrite),
    /// `check_paper_copy`. What it was handed is in
    /// [`ChatDouble::typed_seeds`], so no printed call holds it.
    CheckPaperCopy,
    /// `change_password`. What it was handed is in
    /// [`ChatDouble::typed_passwords`], so no printed call holds it.
    ChangePassword,
    /// `contact_profile`, with the account.
    ContactProfile(AccountKey),
    /// `own_person`.
    OwnPerson,
    /// `known_names`.
    KnownNames,
    /// `stored_requests`.
    StoredRequests,
    /// `delete_profile`. What it was handed is in
    /// [`ChatDouble::deletion_passwords`], so no printed call holds it.
    DeleteProfile,
    /// `lock`.
    Lock,
}

/// What a dropped [`ChatDouble`] leaves: that it was dropped, and how many
/// calls it had seen by then.
#[derive(Debug, Default)]
pub(crate) struct DropRecord {
    /// The double was dropped.
    pub(crate) dropped: Cell<bool>,
    /// The number of calls at the drop.
    pub(crate) calls_at_drop: Cell<usize>,
}

/// A chat backend that answers from a script and records its calls.
pub(crate) struct ChatDouble {
    /// What it answers.
    script: RefCell<ChatScript>,
    /// What it saw, in order.
    calls: Rc<RefCell<Vec<ChatCall>>>,
    /// Where the drop is recorded.
    record: Rc<DropRecord>,
    /// The chats it keeps, when it has a bound. They answer the reads, the
    /// sends, the deletions of the history and the space it takes in the place
    /// of the script.
    kept: Option<KeptChats>,
    /// The answer of a `lock` that waits.
    locked: Later<()>,
    /// The answer of the question to a node that waits for it.
    asked: Later<AccountAt>,
    /// The seeds `check_paper_copy` was handed, in order.
    typed: RefCell<Vec<SecretText>>,
    /// The answer of a `check_paper_copy` that waits.
    checked: Later<Result<PaperCopy, PaperFault>>,
    /// The passwords `change_password` was handed, in order.
    entries: RefCell<Vec<ChangeEntry>>,
    /// The answer of a `change_password` that waits.
    changed: Later<Result<PasswordChanged, ChangeFault>>,
    /// The answer of a `mark_shown` that waits.
    marked: Later<Result<(), ShownFault>>,
    /// The end of a `pause`.
    paused: Later<()>,
    /// The passwords `delete_profile` was handed, in order.
    confirmed: RefCell<Vec<SecretText>>,
    /// The answer of a `delete_profile` that waits.
    deleted: Later<Result<(), DeletionFault>>,
    /// The answer of a store that waits.
    stored: Later<Result<RowKey, StoreFault>>,
    /// The answer of a send that waits.
    sent: Later<Result<SendOutcome, SendFault>>,
}

impl ChatDouble {
    /// The store that waits ([`Waits::Storing`]) answers `answer` now.
    pub(crate) fn end_the_store(&self, answer: Result<RowKey, StoreFault>) {
        self.stored.give(answer);
    }

    /// The send that waits ([`Waits::Sent`]) answers `answer` now.
    pub(crate) fn end_the_send(&self, answer: Result<SendOutcome, SendFault>) {
        self.sent.give(answer);
    }

    /// The mark that waits ([`Waits::Shown`]) answers `answer` now.
    pub(crate) fn end_the_mark(&self, answer: Result<(), ShownFault>) {
        self.marked.give(answer);
    }

    /// The time of the `pause` that runs is over: none ends by itself.
    pub(crate) fn end_the_pause(&self) {
        self.paused.give(());
    }

    /// The account whose `lock` waits ([`Waits::Lock`]) is closed now.
    pub(crate) fn end_the_lock(&self) {
        self.locked.give(());
    }

    /// The node that is still asked ([`Waits::Ask`]) answers `answer` now.
    pub(crate) fn end_the_ask(&self, answer: AccountAt) {
        self.asked.give(answer);
    }

    /// The check that waits ([`Waits::Paper`]) answers `answer` now.
    pub(crate) fn end_the_check(&self, answer: Result<PaperCopy, PaperFault>) {
        self.checked.give(answer);
    }

    /// The planted seeds that arrived at `check_paper_copy`, in order.
    pub(crate) fn typed_seeds(&self) -> Vec<String> {
        self.typed
            .borrow()
            .iter()
            .map(SecretText::planted)
            .collect()
    }

    /// The change that waits ([`Waits::Change`]) answers `answer` now.
    pub(crate) fn end_the_change(&self, answer: Result<PasswordChanged, ChangeFault>) {
        self.changed.give(answer);
    }

    /// The planted passwords that arrived at `change_password`, in order: the
    /// current one and the new one of each call.
    pub(crate) fn typed_passwords(&self) -> Vec<[String; 2]> {
        self.entries
            .borrow()
            .iter()
            .map(|entry| [entry.current.planted(), entry.new.planted()])
            .collect()
    }

    /// The deletion that waits ([`Waits::Deletion`]) answers `answer` now.
    pub(crate) fn end_the_deletion(&self, answer: Result<(), DeletionFault>) {
        self.deleted.give(answer);
    }

    /// The planted passwords that arrived at `delete_profile`, in order.
    pub(crate) fn deletion_passwords(&self) -> Vec<String> {
        self.confirmed
            .borrow()
            .iter()
            .map(SecretText::planted)
            .collect()
    }

    /// A double that answers from `script`.
    pub(crate) fn new(script: ChatScript) -> Self {
        Self {
            script: RefCell::new(script),
            calls: Rc::new(RefCell::new(Vec::new())),
            record: Rc::new(DropRecord::default()),
            kept: None,
            locked: Later::default(),
            asked: Later::default(),
            typed: RefCell::new(Vec::new()),
            checked: Later::default(),
            entries: RefCell::new(Vec::new()),
            changed: Later::default(),
            marked: Later::default(),
            paused: Later::default(),
            confirmed: RefCell::new(Vec::new()),
            deleted: Later::default(),
            stored: Later::default(),
            sent: Later::default(),
        }
    }

    /// A double whose runtime opens with no contact.
    pub(crate) fn opened() -> Self {
        Self::new(ChatScript::opened())
    }

    /// A double whose runtime opens with no contact and whose chats hold at
    /// most `bound` messages each; the chat with `account` holds `held`.
    pub(crate) fn bounded(bound: usize, account: AccountKey, held: usize) -> Self {
        let mut double = Self::opened();
        double.kept = Some(KeptChats::with(bound, account, held));
        double
    }

    /// How many messages the chat with `account` holds: none without a bound.
    pub(crate) fn held(&self, account: AccountKey) -> usize {
        self.kept.as_ref().map_or(0, |kept| kept.held(account))
    }

    /// The event of the message `text`, just received from `account`: stored in
    /// its chat, or not when a double with a bound has no room for it.
    pub(crate) fn receives(&self, account: AccountKey, text: &str) -> ChatEvent {
        let stored = self.kept.as_ref().map(|kept| kept.receive(account, text));
        match stored {
            Some(Err(why)) => ChatEvent::ReceivedNotSaved {
                from: account,
                why,
                text: MessageText::new(text.to_owned()),
            },
            Some(Ok(())) | None => ChatEvent::Received { from: account },
        }
    }

    /// Changes the script.
    pub(crate) fn rewrite(&self, change: impl FnOnce(&mut ChatScript)) {
        change(&mut self.script.borrow_mut());
    }

    /// The calls seen so far, in order.
    pub(crate) fn calls(&self) -> Vec<ChatCall> {
        self.calls.borrow().clone()
    }

    /// The list of calls, shared: it stays readable after the double is gone.
    pub(crate) fn call_log(&self) -> Rc<RefCell<Vec<ChatCall>>> {
        Rc::clone(&self.calls)
    }

    /// Where the drop of this double is recorded.
    pub(crate) fn drop_record(&self) -> Rc<DropRecord> {
        Rc::clone(&self.record)
    }

    fn record(&self, call: ChatCall) {
        self.calls.borrow_mut().push(call);
    }
}

impl Drop for ChatDouble {
    fn drop(&mut self) {
        self.record.dropped.set(true);
        self.record.calls_at_drop.set(self.calls.borrow().len());
    }
}
