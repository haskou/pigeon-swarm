// SPDX-License-Identifier: AGPL-3.0-only
//! The test double of the chat port. It exists in test builds only: no window
//! and no product code runs on it.
//!
//! [`ChatDouble`] answers every call from a [`ChatScript`] the test wrote,
//! hands out the events of its queue one by one and keeps the list of the
//! calls it saw. When it is dropped it says so in a [`DropRecord`], with the
//! number of calls it had seen by then, so a test can prove that no call came
//! after the drop.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use crate::port::chat::{
    AccountHex, AccountKey, AddFault, Added, AliasFault, CardFault, CardFound, CardText,
    ChatBackend, ChatEvent, ContactLine, ContactName, ContactPage, ContactsCursor, DeleteFault,
    FindFault, Findable, Found, ListFault, LocalNameText, Me, NumberFault, PasteFault, PastedCard,
    PortFuture, SafetyNumber, SearchText, StartFault, StartReport, Trust, TypedNumber,
};
use crate::port::chat::{
    Delivery, Direction, HistoryFault, HistoryPosition, HistorySlice, Line, MessageText, Route,
    SendFault, SendOutcome, SendRef,
};
use crate::port::devices::{DeviceFingerprintText, DeviceRow, DeviceState, DevicesFault};
use crate::port::space::{ClearFault, Fullness, KeepFault, KeepNewest, Space, SpaceFault};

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
        trust: Trust::NotVerified,
        route: Route::PeerCard,
        chosen: None,
    }
}

/// The contact `byte` named `name`, held with no card it issued.
pub(crate) fn held_only(byte: u8, name: &str) -> ContactLine {
    ContactLine {
        route: Route::HeldOnly,
        ..contact(byte, name)
    }
}

/// The position `place` of a history.
pub(crate) const fn at(place: u64) -> HistoryPosition {
    HistoryPosition::new(place)
}

/// The send numbered `number`.
pub(crate) const fn send_ref(number: u64) -> SendRef {
    SendRef::new(number)
}

/// The message at `place`, written by `direction`, with `text`, stored at
/// `time_ms`.
pub(crate) fn line(place: u64, direction: Direction, text: &str, time_ms: u64) -> Line {
    Line {
        at: at(place),
        direction,
        time_ms,
        text: MessageText::new(text.to_owned()),
    }
}

/// A page with `lines`.
pub(crate) fn slice(lines: Vec<Line>) -> HistorySlice {
    HistorySlice {
        lines,
        reset: false,
    }
}

/// A send numbered `number` stored at `place`, taken by a node.
pub(crate) fn sent_at(number: u64, place: u64, text: &str) -> SendOutcome {
    SendOutcome {
        send: send_ref(number),
        row: Some(at(place)),
        delivery: Delivery::Sent,
        warned: false,
        saved: true,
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
        name: Some(ContactName::chosen(name.to_owned())),
        username: Some(username.to_owned()),
        findable: Findable::ByName,
    }
}

/// A result of a search: the key of `byte`, the username `username`.
pub(crate) fn found(byte: u8, username: &str) -> Found {
    Found {
        account: key(byte),
        username: ContactName::chosen(username.to_owned()),
        hex: hex(byte),
    }
}

/// A card read for the key of `byte`.
pub(crate) fn card_found(byte: u8) -> CardFound {
    CardFound {
        account: key(byte),
        hex: hex(byte),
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
    }
}

/// The fingerprint of the tests whose four groups are `digit` written four
/// times: `1111-1111-1111-1111` for 1.
pub(crate) fn fingerprint(digit: u8) -> DeviceFingerprintText {
    let group = digit.to_string().repeat(4);
    DeviceFingerprintText::new(format!("{group}-{group}-{group}-{group}"))
}

/// A device row with the fingerprint of `digit` in `state`, `this_device` or
/// not.
pub(crate) fn device(digit: u8, state: DeviceState, this_device: bool) -> DeviceRow {
    DeviceRow {
        fingerprint: fingerprint(digit),
        state,
        this_device,
    }
}

/// What a [`ChatDouble`] answers.
#[derive(Debug, Clone)]
pub(crate) struct ChatScript {
    /// The answer of `start`.
    pub(crate) start: Result<StartReport, StartFault>,
    /// The answer of `contacts`.
    pub(crate) contacts: Result<ContactPage, ListFault>,
    /// The events `next_event` hands out, in order. When it is empty,
    /// `next_event` answers `None` (the runtime ended), or never answers when
    /// `hold` is set (a runtime that is still running).
    pub(crate) events: VecDeque<ChatEvent>,
    /// `next_event` waits forever once the queue is empty.
    pub(crate) hold: bool,
    /// `start` never answers: an open that is still running.
    pub(crate) hold_start: bool,
    /// The answer of `own_card`.
    pub(crate) card: Result<CardText, CardFault>,
    /// The answer of `search`.
    pub(crate) search: Result<Vec<Found>, FindFault>,
    /// The answer of `read_card`.
    pub(crate) read: Result<CardFound, PasteFault>,
    /// The answer of `add_found` and `add_card`.
    pub(crate) add: Result<Added, AddFault>,
    /// The answer of `safety_number`.
    pub(crate) number: Result<SafetyNumber, NumberFault>,
    /// The answer of `verify`.
    pub(crate) verify: Result<Trust, NumberFault>,
    /// The answer of `page`.
    pub(crate) page: Result<HistorySlice, HistoryFault>,
    /// The answer of `send`.
    pub(crate) send: Result<SendOutcome, SendFault>,
    /// The answer of `delivery`.
    pub(crate) delivery: Option<Delivery>,
    /// The answer of `delete_history`.
    pub(crate) delete: Result<(), ClearFault>,
    /// The answer of `delete_contact`.
    pub(crate) delete_contact: Result<(), DeleteFault>,
    /// The answer of `set_alias`.
    pub(crate) alias: Result<(), AliasFault>,
    /// The answer of `clear_alias`.
    pub(crate) unalias: Result<(), AliasFault>,
    /// The answer of `history_space`.
    pub(crate) space: Result<Space, SpaceFault>,
    /// The answer of `set_keep`.
    pub(crate) keep: Result<(), KeepFault>,
    /// The answer of `own_devices`.
    pub(crate) devices: Result<Vec<DeviceRow>, DevicesFault>,
}

impl ChatScript {
    /// A runtime that opens for "Sam Rivera" with no contact and no event.
    pub(crate) fn opened() -> Self {
        Self {
            start: Ok(StartReport {
                me: me("Sam Rivera", "sam"),
                contacts: ContactPage::default(),
            }),
            contacts: Ok(ContactPage::default()),
            events: VecDeque::new(),
            hold: false,
            hold_start: false,
            card: Ok(CardText::new("02ab".to_owned())),
            search: Ok(vec![found(5, "ana")]),
            read: Ok(card_found(7)),
            add: Ok(added(5, "Ana")),
            number: Ok(number()),
            verify: Ok(Trust::Verified),
            page: Ok(HistorySlice::default()),
            send: Ok(sent_at(1, 0, "hola")),
            delivery: None,
            delete: Ok(()),
            delete_contact: Ok(()),
            alias: Ok(()),
            unalias: Ok(()),
            space: Ok(Space {
                fullness: Fullness::of(0, 100),
                keep: None,
            }),
            keep: Ok(()),
            devices: Ok(vec![device(1, DeviceState::Active, true)]),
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
    /// `safety_number`, with the account.
    SafetyNumber(AccountKey),
    /// `verify`, with the account and the typed number.
    Verify(AccountKey, TypedNumber),
    /// `page`.
    Page(AccountKey, Option<HistoryPosition>),
    /// `send`.
    Send(AccountKey, MessageText),
    /// `delivery`.
    Delivery(SendRef),
    /// `delete_history`, with the account.
    DeleteHistory(AccountKey),
    /// `delete_contact`, with the account.
    DeleteContact(AccountKey),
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
}

impl ChatDouble {
    /// A double that answers from `script`.
    pub(crate) fn new(script: ChatScript) -> Self {
        Self {
            script: RefCell::new(script),
            calls: Rc::new(RefCell::new(Vec::new())),
            record: Rc::new(DropRecord::default()),
        }
    }

    /// A double whose runtime opens with no contact.
    pub(crate) fn opened() -> Self {
        Self::new(ChatScript::opened())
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

impl ChatBackend for ChatDouble {
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>> {
        self.record(ChatCall::Start);
        let script = self.script.borrow();
        if script.hold_start {
            return Box::pin(std::future::pending());
        }
        Box::pin(std::future::ready(script.start.clone()))
    }

    fn next_event(&self) -> PortFuture<Option<ChatEvent>> {
        self.record(ChatCall::NextEvent);
        let mut script = self.script.borrow_mut();
        match script.events.pop_front() {
            Some(event) => Box::pin(std::future::ready(Some(event))),
            None if script.hold => Box::pin(std::future::pending()),
            None => Box::pin(std::future::ready(None)),
        }
    }

    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>> {
        self.record(ChatCall::Contacts(after, at_least));
        let answer = self.script.borrow().contacts.clone();
        Box::pin(std::future::ready(answer))
    }

    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>> {
        self.record(ChatCall::OwnCard);
        let answer = self.script.borrow().card.clone();
        Box::pin(std::future::ready(answer))
    }

    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>> {
        self.record(ChatCall::Search(typed.clone()));
        let answer = self.script.borrow().search.clone();
        Box::pin(std::future::ready(answer))
    }

    fn add_found(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.record(ChatCall::AddFound(account));
        let answer = self.script.borrow().add.clone();
        Box::pin(std::future::ready(answer))
    }

    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>> {
        self.record(ChatCall::ReadCard(pasted.clone()));
        let answer = self.script.borrow().read.clone();
        Box::pin(std::future::ready(answer))
    }

    fn add_card(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.record(ChatCall::AddCard(account));
        let answer = self.script.borrow().add.clone();
        Box::pin(std::future::ready(answer))
    }

    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>> {
        self.record(ChatCall::SafetyNumber(account));
        let answer = self.script.borrow().number.clone();
        Box::pin(std::future::ready(answer))
    }

    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>> {
        self.record(ChatCall::Verify(account, typed.clone()));
        let answer = self.script.borrow().verify;
        Box::pin(std::future::ready(answer))
    }

    fn page(
        &self,
        account: AccountKey,
        older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>> {
        self.record(ChatCall::Page(account, older));
        let answer = self.script.borrow().page.clone();
        Box::pin(std::future::ready(answer))
    }

    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        self.record(ChatCall::Send(account, text));
        let answer = self.script.borrow().send.clone();
        Box::pin(std::future::ready(answer))
    }

    fn delivery(&self, send: SendRef) -> PortFuture<Option<Delivery>> {
        self.record(ChatCall::Delivery(send));
        let answer = self.script.borrow().delivery;
        Box::pin(std::future::ready(answer))
    }

    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>> {
        self.record(ChatCall::DeleteHistory(account));
        let answer = self.script.borrow().delete;
        Box::pin(std::future::ready(answer))
    }

    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>> {
        self.record(ChatCall::DeleteContact(account));
        let answer = self.script.borrow().delete_contact;
        Box::pin(std::future::ready(answer))
    }

    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>> {
        self.record(ChatCall::SetAlias(account, name.clone()));
        let answer = self.script.borrow().alias;
        Box::pin(std::future::ready(answer))
    }

    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>> {
        self.record(ChatCall::ClearAlias(account));
        let answer = self.script.borrow().unalias;
        Box::pin(std::future::ready(answer))
    }

    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>> {
        self.record(ChatCall::HistorySpace);
        let answer = self.script.borrow().space;
        Box::pin(std::future::ready(answer))
    }

    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>> {
        self.record(ChatCall::SetKeep(keep));
        let answer = self.script.borrow().keep;
        Box::pin(std::future::ready(answer))
    }

    fn own_devices(&self) -> PortFuture<Result<Vec<DeviceRow>, DevicesFault>> {
        self.record(ChatCall::OwnDevices);
        let answer = self.script.borrow().devices.clone();
        Box::pin(std::future::ready(answer))
    }

    fn lock(&self) -> PortFuture<()> {
        self.record(ChatCall::Lock);
        Box::pin(std::future::ready(()))
    }
}
