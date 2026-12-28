// SPDX-License-Identifier: AGPL-3.0-only
//! Test doubles of the first-run port. They exist in test builds only: no
//! window and no product code runs on one.
//!
//! [`ScriptedBackend`] answers every call from a [`Script`] the test wrote and
//! keeps the list of the calls it saw, with the text of a planted secret, so a
//! test can prove where a secret went. The seed text it hands out is made by
//! the test, from no key.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use crate::port::account_at::AccountAt;
use crate::port::chat::Findable;
use crate::port::deletion::RemainsFault;
use crate::port::devices::DeviceFingerprintText;
use crate::port::first_run::{
    AccountNode, AccountNumber, CharacterPlace, CreateFault, DifferentNode, DisplayName, FindFault,
    FirstRunBackend, GiveUp, GiveUpCause, GiveUpFault, GroupAsked, GroupCheck, HeldAccount,
    IdOrigin, Leftover, Lookup, LowerTierChoice, NamesFault, NodeAddress, NodeBackend, NodeEntry,
    NodeId, NodeRefusal, NotRemoved, OpenAppFault, PortFuture, ProfileStart, ProtectRefusal,
    PublishFailure, ReachedNode, RemovedBecause, RestoreEnd, RestoreFailure, RestoreNodeFault,
    SavedNode, SeedFault, SeedProblem, SeedSheet, SendAgainFault, SessionFault, Tier, UnlockAnswer,
    UnlockFault, UnlockPolicy, Unlocked, UsernameText,
};
use crate::port::notices::{
    AnswerFault, ChangePart, NoticesBackend, OwnAnswer, OwnChange, OwnChangeId, OwnChangeKind,
    OwnChanges, ThisDevice,
};
use crate::port::password::{BrokenRule, PasswordRules};
use crate::port::pasted_seed::PastedCopy;
use crate::port::username::{NameRefused, OwnName};
use crate::secret::SecretText;

/// The list `$list` of every variant of `$ty`, and a `match` over `$ty` that
/// names only those variants, so the list cannot fall behind the enum.
macro_rules! every_variant {
    ($seen:vis $list:ident: $ty:ty = [$($variant:path),+ $(,)?]) => {
        $seen const $list: &[$ty] = &[$($variant),+];
        const _: fn($ty) = |value| match value {
            $($variant => {}),+
        };
    };
}
pub(crate) use every_variant;

pub(crate) mod chat;
mod later;
pub(crate) mod pasteboard;

/// The group asked back at place `number`, from 1 to 16.
pub(crate) fn group(number: u8) -> GroupAsked {
    GroupAsked::new(usize::from(number) - 1).expect("a test names a group from 1 to 16")
}

/// The account number `text`, as a backend would give it.
pub(crate) fn account_number(text: &str) -> AccountNumber {
    AccountNumber::new(text.to_owned())
}

/// The account an unlock of a test opens: it keeps no node, and the settings
/// file lists none.
pub(crate) fn unlocked() -> Unlocked {
    Unlocked {
        account_number: account_number("0000 0000 0000 0000"),
        tier: Tier::PasswordOnly,
        changes: Vec::new(),
        node: AccountNode::None { listed: None },
    }
}

/// The account an unlock of a test holds and does not open as a normal one.
pub(crate) fn held() -> HeldAccount {
    HeldAccount {
        account_number: account_number("0000 0000 0000 0000"),
        tier: Tier::PasswordOnly,
    }
}

/// The fingerprint the double gives every device it names.
pub(crate) const PLANTED_FINGERPRINT: &str = "abcd-efgh-2345-6789";

/// The part of a change of the kind `kind`, seen at `seen_unix_s`, with the
/// planted fingerprint where a part of its kind has one.
pub(crate) fn change_part(kind: OwnChangeKind, seen_unix_s: u64) -> ChangePart {
    let fingerprint = match kind {
        OwnChangeKind::ObservationFull => None,
        OwnChangeKind::ThisDeviceRemoved
        | OwnChangeKind::ThisDeviceDisplaced
        | OwnChangeKind::DeviceAdded
        | OwnChangeKind::DeviceAddedAndRemoved
        | OwnChangeKind::SiblingRemoved => {
            Some(DeviceFingerprintText::new(PLANTED_FINGERPRINT.to_owned()))
        }
    };
    ChangePart {
        kind,
        fingerprint,
        count: None,
        seen_unix_s,
    }
}

/// The change `number` with one part for each of `kinds`.
pub(crate) fn own_change(number: u64, kinds: &[OwnChangeKind]) -> OwnChange {
    let parts = kinds.iter().map(|kind| change_part(*kind, 60)).collect();
    OwnChange::new(OwnChangeId::new(number), parts).expect("a test names a kind")
}

/// What a read of the changes `changes` says on a device of the account.
pub(crate) const fn in_account(changes: Vec<OwnChange>) -> OwnChanges {
    OwnChanges {
        this_device: Ok(ThisDevice::InAccount),
        changes: Ok(changes),
    }
}

/// The accepted node address `text`.
pub(crate) fn node_address(text: &str) -> NodeAddress {
    NodeAddress::checked(text.to_owned())
}

/// The node id a double proves: made for tests, the id of no node.
pub(crate) const PLANTED_NODE_ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// A node that answered with the id `answered` where the id `named` was named,
/// for a test of a refusal that carries both.
pub(crate) fn different_node(named: &str, answered: &str) -> DifferentNode {
    DifferentNode::new(
        NodeId::new(named.to_owned()),
        ReachedNode::new(
            node_address(&format!(
                "/dns/{NODE_ANSWERED_NAME_HOST}/tcp/2049/p2p/{answered}"
            )),
            NODE_ANSWERED_NAME.to_owned(),
            NodeId::new(answered.to_owned()),
            IdOrigin::Learned,
            true,
        ),
    )
}

/// The name and port the node of [`different_node`] answers at.
pub(crate) const NODE_ANSWERED_NAME: &str = "node.example.org:2049";

/// The host the node of [`different_node`] answers at.
const NODE_ANSWERED_NAME_HOST: &str = "node.example.org";

/// The node at `text` as a backend would give it after a handshake that proved
/// [`PLANTED_NODE_ID`] and that no id named before.
pub(crate) fn reached_node(text: &str) -> ReachedNode {
    ReachedNode::new(
        node_address(text),
        text.to_owned(),
        NodeId::new(PLANTED_NODE_ID.to_owned()),
        IdOrigin::Learned,
        true,
    )
}

/// The node of [`reached_node`] as an account or a settings file holds it.
pub(crate) fn saved_node(text: &str) -> SavedNode {
    let node = reached_node(text);
    SavedNode::new(
        node.address().clone(),
        node.name_and_port().to_owned(),
        node.id().clone(),
    )
}

/// A text with the form of a seed display, made for tests and derived from no
/// key: group `n` is the `n`-th letter of the alphabet four times, then its
/// check letter, the `n`-th of [`PLANTED_CHECK_LETTERS`].
pub(crate) fn planted_seed_text() -> String {
    let mut text = String::new();
    for (letter, check) in "abcdefghijklmnop"
        .chars()
        .zip(PLANTED_CHECK_LETTERS.chars())
    {
        text.extend([letter; 4]);
        text.push(check);
    }
    text
}

/// The check letters of the planted seed, all different, so that a letter drawn
/// at another group is seen. They are not those of the library: no code of the
/// client works a check letter out.
pub(crate) const PLANTED_CHECK_LETTERS: &str = "qrstuvwxyz012345";

/// The seventh character of a password, as a refusal names it.
pub(crate) const CHARACTER_SEVEN: CharacterPlace =
    CharacterPlace::new(NonZeroUsize::MIN.saturating_add(6));

/// What a [`ScriptedBackend`] answers. A test changes the fields it cares
/// about; the rest is the walk in which every call succeeds.
#[derive(Debug, Clone)]
pub(crate) struct Script {
    /// The answers of the first calls of `profile_start`, one for each; after
    /// them every call answers `start`.
    pub(crate) first_starts: VecDeque<ProfileStart>,
    /// The answer of `profile_start`.
    pub(crate) start: ProfileStart,
    /// The refusal of `reach_node`, or `None` to reach the node typed.
    pub(crate) node: Option<NodeRefusal>,
    /// The refusal of `save_node`, or `None` to save the node.
    pub(crate) node_save: Option<NodeRefusal>,
    /// The answer of `account_at`; none while the node is still asked.
    pub(crate) account_at: Option<AccountAt>,
    /// The nodes the settings file lists; a removal that is made takes one off.
    pub(crate) listed: Option<Vec<SavedNode>>,
    /// The answer of `remove_node`.
    pub(crate) node_removal: Result<(), NotRemoved>,
    /// The answer of `protection_offer`.
    pub(crate) offer: Result<Tier, ProtectRefusal>,
    /// The answer of `broken_rule`.
    pub(crate) rule: Option<BrokenRule>,
    /// The answer of `set_password`.
    pub(crate) password: Result<(), ProtectRefusal>,
    /// The answer of `reveal_seed`: the group asked back, or a fault.
    pub(crate) reveal: Result<GroupAsked, SeedFault>,
    /// The seed text `reveal_seed` shows.
    pub(crate) seed_text: String,
    /// The answer of `confirm_group`.
    pub(crate) confirm: Result<GroupCheck, SeedFault>,
    /// The answer of `create_profile`.
    pub(crate) create: Result<Tier, CreateFault>,
    /// The answer of `publish`.
    pub(crate) publish: Result<(), PublishFailure>,
    /// The answer of `send_again`.
    pub(crate) send_again: Result<Tier, SendAgainFault>,
    /// The answer of `remove_unfinished`.
    pub(crate) remove_unfinished: Result<(), Leftover>,
    /// The answer of `delete_remains`.
    pub(crate) delete_remains: Result<(), RemainsFault>,
    /// The answer of `open_session`.
    pub(crate) open: Result<AccountNumber, SessionFault>,
    /// The answer of `publish_display_name`.
    pub(crate) display_name: Result<(), NamesFault>,
    /// The answer of `publish_username`.
    pub(crate) username: Result<(), NamesFault>,
    /// The answer of `open_app`.
    pub(crate) open_app: Result<(), OpenAppFault>,
    /// The answer of an unlock.
    pub(crate) unlock: Result<UnlockAnswer, UnlockFault>,
    /// The answer of the second read of the state of this device.
    pub(crate) state_again: Result<UnlockAnswer, UnlockFault>,
    /// The answer of the hand-over of a removed device.
    pub(crate) open_to_read: Result<(), OpenAppFault>,
    /// The answer of the hand-over after an unlock.
    pub(crate) open_unlocked: Result<(), OpenAppFault>,
    /// The unlock begins to improve the protection before it answers.
    pub(crate) raises: bool,
    /// The answer of `own_changes`, or `None` while there is none.
    pub(crate) own_changes: Option<OwnChanges>,
    /// The answers of `next_changes`, one for each call; after them a call
    /// waits for the next one.
    pub(crate) next_changes: VecDeque<Option<OwnChanges>>,
    /// The answer of `answer_change`, or `None` while there is none.
    pub(crate) answer_change: Option<Result<(), AnswerFault>>,
    /// The wait before a notice takes an answer is over.
    pub(crate) pause_ends: bool,
    /// What the app does with a pasted copy of a seed.
    pub(crate) pasted_copy: PastedCopy,
    /// The answer of `read_seed`.
    pub(crate) read_seed: Result<AccountNumber, SeedProblem>,
    /// The answer of `find_account`.
    pub(crate) find: Result<Lookup, FindFault>,
    /// The answer of `restore`.
    pub(crate) restore: Result<RestoreEnd, RestoreFailure>,
    /// The answer of `ask_to_give_up`.
    pub(crate) can_give_up: Result<RestoreEnd, RestoreFailure>,
    /// The answer of `give_up`.
    pub(crate) give_up: Result<RestoreEnd, GiveUpFault>,
}

impl Script {
    /// The script in which every call succeeds.
    pub(crate) fn all_good() -> Self {
        Self {
            first_starts: VecDeque::new(),
            start: ProfileStart::Fresh,
            node: None,
            node_save: None,
            account_at: Some(AccountAt::Held),
            listed: None,
            node_removal: Ok(()),
            offer: Ok(Tier::PasswordOnly),
            rule: None,
            password: Ok(()),
            reveal: Ok(group(7)),
            seed_text: planted_seed_text(),
            confirm: Ok(GroupCheck::Matched),
            create: Ok(Tier::PasswordOnly),
            publish: Ok(()),
            send_again: Ok(Tier::PasswordOnly),
            remove_unfinished: Ok(()),
            delete_remains: Ok(()),
            open: Ok(account_number("0000 0000 0000 0000")),
            display_name: Ok(()),
            username: Ok(()),
            open_app: Ok(()),
            unlock: Ok(UnlockAnswer::Opened(unlocked())),
            state_again: Ok(UnlockAnswer::Opened(unlocked())),
            open_to_read: Ok(()),
            open_unlocked: Ok(()),
            raises: false,
            own_changes: Some(in_account(Vec::new())),
            next_changes: VecDeque::new(),
            answer_change: Some(Ok(())),
            pause_ends: true,
            pasted_copy: PastedCopy::Tried,
            read_seed: Ok(account_number("0000 0000 0000 0000")),
            find: Ok(Lookup::Found),
            restore: Ok(RestoreEnd::Restored(Tier::PasswordOnly)),
            can_give_up: Ok(RestoreEnd::CanGiveUp(GiveUp {
                cause: GiveUpCause::Stuck,
                contacts: 0,
            })),
            give_up: Ok(RestoreEnd::Removed(RemovedBecause::GivenUp)),
        }
    }
}

impl Script {
    /// The answer of a save of a node.
    fn save(&self) -> Result<(), NodeRefusal> {
        self.node_save
            .as_ref()
            .map_or(Ok(()), |refusal| Err(refusal.clone()))
    }
}

/// One call a [`ScriptedBackend`] saw, with its arguments. A secret argument
/// is kept as text: the double is how a test finds a planted secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Call {
    /// `profile_start`.
    ProfileStart,
    /// `reach_node` with the typed text, for an account with no node.
    ReachNode(String),
    /// `reach_node` with the typed text and the address of the node of the
    /// account.
    ReachNodeKeeping(String, String),
    /// `save_node` with the stored address of the node.
    SaveNode(String),
    /// `account_at` with the node address.
    AccountAt(String),
    /// `remove_node` with the stored address of the node and the one of the
    /// account.
    RemoveNode(String, String),
    /// `protection_offer`.
    ProtectionOffer,
    /// `set_password` with the password and the choice.
    SetPassword(String, LowerTierChoice),
    /// `reveal_seed`.
    RevealSeed,
    /// `confirm_group` with the typed group.
    ConfirmGroup(String),
    /// `discard_seed`.
    DiscardSeed,
    /// `create_profile` with the choice.
    CreateProfile(LowerTierChoice),
    /// `publish` with the node address.
    Publish(String),
    /// `send_again` with the node address.
    SendAgain(String),
    /// `remove_unfinished`.
    RemoveUnfinished,
    /// `delete_remains`.
    DeleteRemains,
    /// `open_session`.
    OpenSession,
    /// `publish_display_name` with the name.
    PublishDisplayName(String),
    /// `publish_username` with the name and the choice.
    PublishUsername(String, Findable),
    /// `close_session`.
    CloseSession,
    /// `open_app`.
    OpenApp,
    /// `cancel`.
    Cancel,
    /// `unlock`, with the planted text of its password.
    Unlock(String, UnlockPolicy),
    /// `open_unlocked` with the node address.
    OpenUnlocked(String),
    /// `read_state_again`.
    ReadStateAgain,
    /// `open_to_read`.
    OpenToRead,
    /// `close_unlocked`.
    CloseUnlocked,
    /// `own_changes`.
    OwnChanges,
    /// `answer_change` with the change and the answer.
    AnswerChange(OwnChangeId, OwnAnswer),
    /// `read_seed`, with the planted text of the seed.
    ReadSeed(String),
    /// `find_account` with the node address and the choice.
    FindAccount(String, LowerTierChoice),
    /// `restore`.
    Restore,
    /// `ask_to_give_up` with the cause.
    AskToGiveUp(GiveUpCause),
    /// `give_up`, with the planted text of its password.
    GiveUp(String),
    /// `discard_restore_seed`.
    DiscardRestoreSeed,
}

/// A backend that answers from a script and records its calls.
pub(crate) struct ScriptedBackend {
    /// What it answers.
    script: Rc<RefCell<Script>>,
    /// The calls that wait for a change of the script.
    waiting: Rc<RefCell<Vec<Waker>>>,
    /// What it saw, in order.
    calls: RefCell<Vec<Call>>,
    /// The time each `pause` was asked for, in order. A pause is no call to the
    /// account, so it is not one of `calls`.
    pauses: RefCell<Vec<Duration>>,
}

/// The same double, under the name a test uses when it reads the calls.
pub(crate) type RecordingBackend = ScriptedBackend;

impl ScriptedBackend {
    /// A backend that answers from `script`.
    pub(crate) fn new(script: Script) -> Self {
        Self {
            script: Rc::new(RefCell::new(script)),
            waiting: Rc::default(),
            calls: RefCell::new(Vec::new()),
            pauses: RefCell::new(Vec::new()),
        }
    }

    /// A backend for which every call succeeds.
    pub(crate) fn all_good() -> Self {
        Self::new(Script::all_good())
    }

    /// Changes the script, for a walk whose later calls answer differently.
    /// The calls that wait look at it again.
    pub(crate) fn rewrite(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.script.borrow_mut());
        for waker in self.waiting.borrow_mut().drain(..) {
            waker.wake();
        }
    }

    /// An answer that comes once `ready` finds it in the script.
    fn once<T: 'static>(
        &self,
        ready: impl Fn(&mut Script) -> Option<T> + 'static,
    ) -> PortFuture<T> {
        let (script, waiting) = (Rc::clone(&self.script), Rc::clone(&self.waiting));
        Box::pin(std::future::poll_fn(move |cx| {
            ready(&mut script.borrow_mut()).map_or_else(
                || {
                    waiting.borrow_mut().push(cx.waker().clone());
                    Poll::Pending
                },
                Poll::Ready,
            )
        }))
    }

    /// The calls seen so far, in order.
    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    /// The time each pause was asked for, in order.
    pub(crate) fn pauses(&self) -> Vec<Duration> {
        self.pauses.borrow().clone()
    }

    /// How many of the calls seen so far satisfy `wanted`.
    pub(crate) fn count(&self, wanted: impl Fn(&Call) -> bool) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|call| wanted(call))
            .count()
    }

    fn record(&self, call: Call) {
        self.calls.borrow_mut().push(call);
    }

    /// The answer `pick` reads from the script, as a future that is ready.
    fn answer<T: 'static>(&self, pick: impl FnOnce(&Script) -> T) -> PortFuture<T> {
        let value = pick(&self.script.borrow());
        Box::pin(std::future::ready(value))
    }
}

impl NodeBackend for ScriptedBackend {
    fn reach_node(
        &self,
        typed: &NodeEntry,
        kept: Option<&SavedNode>,
    ) -> PortFuture<Result<ReachedNode, NodeRefusal>> {
        let text = typed.text().to_owned();
        self.record(match kept {
            None => Call::ReachNode(text),
            Some(kept) => Call::ReachNodeKeeping(text, kept.address().text().to_owned()),
        });
        let typed = typed.text().to_owned();
        self.answer(move |script| match &script.node {
            Some(refusal) => Err(refusal.clone()),
            None => Ok(reached_node(&typed)),
        })
    }

    fn save_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>> {
        self.record(Call::SaveNode(node.address().text().to_owned()));
        self.answer(Script::save)
    }

    /// A read of the settings file asks no node and changes nothing, so it is
    /// not recorded.
    fn saved_nodes(&self) -> PortFuture<Option<Vec<SavedNode>>> {
        self.answer(|script| script.listed.clone())
    }

    fn remove_node(
        &self,
        node: &SavedNode,
        account: &SavedNode,
    ) -> PortFuture<Result<(), NotRemoved>> {
        self.record(Call::RemoveNode(
            node.address().text().to_owned(),
            account.address().text().to_owned(),
        ));
        let answer = self.script.borrow().node_removal;
        if let (Ok(()), Some(listed)) = (answer, self.script.borrow_mut().listed.as_mut()) {
            listed.retain(|other| other != node);
        }
        self.answer(|_| answer)
    }
}

/// The wait for the next change is a part of the open app and no call of a
/// control, so it is not recorded; nor is the wait before an answer.
impl NoticesBackend for ScriptedBackend {
    fn own_changes(&self) -> PortFuture<OwnChanges> {
        self.record(Call::OwnChanges);
        self.once(|script| script.own_changes.clone())
    }

    fn next_changes(&self) -> PortFuture<Option<OwnChanges>> {
        self.once(|script| script.next_changes.pop_front())
    }

    fn answer_change(
        &self,
        change: OwnChangeId,
        answer: OwnAnswer,
    ) -> PortFuture<Result<(), AnswerFault>> {
        self.record(Call::AnswerChange(change, answer));
        self.once(|script| script.answer_change)
    }

    fn pause(&self, time: Duration) -> PortFuture<()> {
        self.pauses.borrow_mut().push(time);
        self.once(|script| script.pause_ends.then_some(()))
    }
}

/// The check hands nothing on, so it is not one of the calls.
impl PasswordRules for ScriptedBackend {
    fn broken_rule(&self, _new: &SecretText) -> Option<BrokenRule> {
        self.script.borrow().rule
    }
}

impl FirstRunBackend for ScriptedBackend {
    fn account_at(&self, node: &ReachedNode) -> PortFuture<AccountAt> {
        self.record(Call::AccountAt(node.address().text().to_owned()));
        self.once(|script| script.account_at)
    }

    fn profile_start(&self) -> PortFuture<ProfileStart> {
        self.record(Call::ProfileStart);
        let first = self.script.borrow_mut().first_starts.pop_front();
        self.answer(|script| first.unwrap_or(script.start))
    }

    fn protection_offer(&self) -> PortFuture<Result<Tier, ProtectRefusal>> {
        self.record(Call::ProtectionOffer);
        self.answer(|script| script.offer)
    }

    fn set_password(
        &self,
        password: SecretText,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<(), ProtectRefusal>> {
        self.record(Call::SetPassword(password.planted(), choice));
        self.answer(|script| script.password)
    }

    fn reveal_seed(&self, show: &mut dyn FnMut(SeedSheet<'_>)) -> Result<GroupAsked, SeedFault> {
        self.record(Call::RevealSeed);
        let (answer, text) = {
            let script = self.script.borrow();
            (script.reveal, script.seed_text.clone())
        };
        let group = answer?;
        let sheet = SeedSheet::new(&text).ok_or(SeedFault::CouldNotMake)?;
        show(sheet);
        Ok(group)
    }

    fn confirm_group(&self, answer: SecretText) -> Result<GroupCheck, SeedFault> {
        self.record(Call::ConfirmGroup(answer.planted()));
        self.script.borrow().confirm
    }

    fn discard_seed(&self) {
        self.record(Call::DiscardSeed);
    }

    fn create_profile(&self, choice: LowerTierChoice) -> PortFuture<Result<Tier, CreateFault>> {
        self.record(Call::CreateProfile(choice));
        self.answer(|script| script.create)
    }

    fn publish(&self, node: &NodeAddress) -> PortFuture<Result<(), PublishFailure>> {
        self.record(Call::Publish(node.text().to_owned()));
        self.answer(|script| script.publish.clone())
    }

    fn send_again(&self, node: &NodeAddress) -> PortFuture<Result<Tier, SendAgainFault>> {
        self.record(Call::SendAgain(node.text().to_owned()));
        self.answer(|script| script.send_again)
    }

    fn remove_unfinished(&self) -> PortFuture<Result<(), Leftover>> {
        self.record(Call::RemoveUnfinished);
        self.answer(|script| script.remove_unfinished)
    }

    fn delete_remains(&self) -> PortFuture<Result<(), RemainsFault>> {
        self.record(Call::DeleteRemains);
        self.answer(|script| script.delete_remains)
    }

    fn open_session(&self) -> PortFuture<Result<AccountNumber, SessionFault>> {
        self.record(Call::OpenSession);
        self.answer(|script| script.open.clone())
    }

    fn publish_display_name(&self, name: &DisplayName) -> PortFuture<Result<(), NamesFault>> {
        self.record(Call::PublishDisplayName(name.text().to_owned()));
        self.answer(|script| script.display_name)
    }

    fn publish_username(
        &self,
        name: &UsernameText,
        findable: Findable,
    ) -> PortFuture<Result<Option<OwnName>, NameRefused<NamesFault>>> {
        self.record(Call::PublishUsername(name.text().to_owned(), findable));
        let held = chat::own_name(name.text(), findable);
        self.answer(|script| match script.username {
            Ok(()) => Ok(Some(held)),
            Err(fault) => Err(fault.into()),
        })
    }

    fn close_session(&self) -> PortFuture<()> {
        self.record(Call::CloseSession);
        self.answer(|_| ())
    }

    fn open_app(&self) -> PortFuture<Result<(), OpenAppFault>> {
        self.record(Call::OpenApp);
        self.answer(|script| script.open_app)
    }

    fn cancel(&self) -> PortFuture<()> {
        self.record(Call::Cancel);
        self.answer(|_| ())
    }

    fn unlock(
        &self,
        password: SecretText,
        policy: UnlockPolicy,
    ) -> PortFuture<Result<UnlockAnswer, UnlockFault>> {
        self.record(Call::Unlock(password.planted(), policy));
        let answer = self.script.borrow().unlock.clone();
        if self.script.borrow().raises {
            // An unlock that raises is not ready on its first poll, so the
            // notice of the raise comes before its answer.
            return Box::pin(async move {
                YieldOnce(false).await;
                answer
            });
        }
        Box::pin(std::future::ready(answer))
    }

    fn raise_started(&self) -> PortFuture<()> {
        if self.script.borrow().raises {
            Box::pin(std::future::ready(()))
        } else {
            Box::pin(std::future::pending())
        }
    }

    fn open_unlocked(&self, node: &NodeAddress) -> PortFuture<Result<(), OpenAppFault>> {
        self.record(Call::OpenUnlocked(node.text().to_owned()));
        self.answer(|script| script.open_unlocked)
    }

    fn read_state_again(&self) -> PortFuture<Result<UnlockAnswer, UnlockFault>> {
        self.record(Call::ReadStateAgain);
        self.answer(|script| script.state_again.clone())
    }

    fn open_to_read(&self) -> PortFuture<Result<(), OpenAppFault>> {
        self.record(Call::OpenToRead);
        self.answer(|script| script.open_to_read)
    }

    fn close_unlocked(&self) -> PortFuture<()> {
        self.record(Call::CloseUnlocked);
        self.answer(|_| ())
    }

    fn pasted_copy(&self) -> PastedCopy {
        self.script.borrow().pasted_copy
    }

    fn read_seed(&self, typed: SecretText) -> PortFuture<Result<AccountNumber, SeedProblem>> {
        self.record(Call::ReadSeed(typed.planted()));
        self.answer(|script| script.read_seed.clone())
    }

    fn find_account(
        &self,
        node: &NodeAddress,
        choice: LowerTierChoice,
    ) -> PortFuture<Result<Lookup, FindFault>> {
        self.record(Call::FindAccount(node.text().to_owned(), choice));
        self.answer(|script| script.find)
    }

    /// The look at the folder and the write are recorded as the two calls that do
    /// the same apart, so a test sees which of the two happened.
    fn save_node_of_a_restore(
        &self,
        node: &ReachedNode,
    ) -> PortFuture<Result<(), RestoreNodeFault>> {
        self.record(Call::ProfileStart);
        let first = self.script.borrow_mut().first_starts.pop_front();
        let start = first.unwrap_or(self.script.borrow().start);
        if start != ProfileStart::Fresh {
            return self.answer(|_| Err(RestoreNodeFault::Folder(start)));
        }
        self.record(Call::SaveNode(node.address().text().to_owned()));
        self.answer(|script| script.save().map_err(RestoreNodeFault::Node))
    }

    fn restore(&self) -> PortFuture<Result<RestoreEnd, RestoreFailure>> {
        self.record(Call::Restore);
        self.answer(|script| script.restore.clone())
    }

    fn ask_to_give_up(&self, cause: GiveUpCause) -> PortFuture<Result<RestoreEnd, RestoreFailure>> {
        self.record(Call::AskToGiveUp(cause));
        self.answer(|script| script.can_give_up.clone())
    }

    fn give_up(&self, password: SecretText) -> PortFuture<Result<RestoreEnd, GiveUpFault>> {
        self.record(Call::GiveUp(password.planted()));
        self.answer(|script| script.give_up.clone())
    }

    fn discard_restore_seed(&self) -> PortFuture<()> {
        self.record(Call::DiscardRestoreSeed);
        self.answer(|_| ())
    }
}

/// Runs `future` to its end on this thread. The futures of a double are ready
/// at once; one of the real backend wakes this thread when its worker answers.
pub(crate) fn block_on<T>(future: impl Future<Output = T>) -> T {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::Thread;

    /// Wakes the thread that waits for the future.
    struct Unpark(Thread);

    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::park();
    }
}

#[test]
fn a_group_asked_is_the_index_of_the_library_plus_one() {
    assert_eq!(GroupAsked::new(0).map(GroupAsked::number), Some(1));
    assert_eq!(GroupAsked::new(6).map(GroupAsked::number), Some(7));
    assert_eq!(GroupAsked::new(15).map(GroupAsked::number), Some(16));
}

#[test]
fn an_index_outside_the_sixteen_groups_is_no_group() {
    assert_eq!(GroupAsked::new(16), None);
    assert_eq!(GroupAsked::new(255), None);
    assert_eq!(GroupAsked::new(usize::MAX), None);
}

#[test]
fn the_double_records_its_calls_in_order_with_the_planted_secret() {
    let backend = ScriptedBackend::all_good();
    let password = SecretText::from_field("planted-password".to_owned());
    assert_eq!(
        block_on(backend.set_password(password, LowerTierChoice::FollowSelection)),
        Ok(())
    );
    block_on(backend.cancel());
    assert_eq!(
        backend.calls(),
        [
            Call::SetPassword(
                "planted-password".to_owned(),
                LowerTierChoice::FollowSelection
            ),
            Call::Cancel,
        ]
    );
}

#[test]
fn the_double_shows_the_seed_text_of_its_script_once_per_reveal() {
    let backend = ScriptedBackend::all_good();
    let mut shown = Vec::new();
    let asked = backend.reveal_seed(&mut |sheet| {
        shown.push(
            sheet
                .groups()
                .map(|group| group.data.to_owned())
                .collect::<Vec<_>>(),
        );
    });
    assert_eq!(asked, Ok(group(7)));
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].len(), 16);
    assert_eq!(shown[0][6], "gggg");
}

#[test]
fn the_double_shows_nothing_when_its_script_has_a_fault() {
    let backend = ScriptedBackend::all_good();
    backend.rewrite(|script| script.reveal = Err(SeedFault::CouldNotMake));
    let mut calls = 0;
    let asked = backend.reveal_seed(&mut |_| calls += 1);
    assert_eq!(asked, Err(SeedFault::CouldNotMake));
    assert_eq!(calls, 0);
}

/// A future that is pending once and ready at its second poll.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        context.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}
