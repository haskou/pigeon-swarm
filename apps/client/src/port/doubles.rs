// SPDX-License-Identifier: AGPL-3.0-only
//! Test doubles of the first-run port. They exist in test builds only: no
//! window and no product code runs on one.
//!
//! [`ScriptedBackend`] answers every call from a [`Script`] the test wrote and
//! keeps the list of the calls it saw, with the text of a planted secret, so a
//! test can prove where a secret went. The seed text it hands out is made by
//! the test, from no key.

use std::cell::RefCell;
use std::num::NonZeroUsize;

use crate::port::first_run::{
    AccountNode, AccountNumber, CharacterPlace, CreateFault, DifferentNode, DisplayName,
    Findability, FirstRunBackend, GroupAsked, GroupCheck, HeldAccount, IdOrigin, LowerTierChoice,
    NamesFault, NodeAddress, NodeBackend, NodeEntry, NodeId, NodeRefusal, OpenAppFault, PortFuture,
    ProfileStart, ProtectRefusal, PublishFailure, ReachedNode, SavedNode, SeedFault, SeedSheet,
    SendAgainFault, SessionFault, Tier, UnlockAnswer, UnlockFault, UnlockPolicy, Unlocked,
    UsernameText,
};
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
    /// The answer of `profile_start`.
    pub(crate) start: ProfileStart,
    /// The refusal of `reach_node`, or `None` to reach the node typed.
    pub(crate) node: Option<NodeRefusal>,
    /// The refusal of `save_node`, or `None` to save the node.
    pub(crate) node_save: Option<NodeRefusal>,
    /// The answer of `protection_offer`.
    pub(crate) offer: Result<Tier, ProtectRefusal>,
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
}

impl Script {
    /// The script in which every call succeeds.
    pub(crate) fn all_good() -> Self {
        Self {
            start: ProfileStart::Fresh,
            node: None,
            node_save: None,
            offer: Ok(Tier::PasswordOnly),
            password: Ok(()),
            reveal: Ok(group(7)),
            seed_text: planted_seed_text(),
            confirm: Ok(GroupCheck::Matched),
            create: Ok(Tier::PasswordOnly),
            publish: Ok(()),
            send_again: Ok(Tier::PasswordOnly),
            open: Ok(account_number("0000 0000 0000 0000")),
            display_name: Ok(()),
            username: Ok(()),
            open_app: Ok(()),
            unlock: Ok(UnlockAnswer::Opened(unlocked())),
            state_again: Ok(UnlockAnswer::Opened(unlocked())),
            open_to_read: Ok(()),
            open_unlocked: Ok(()),
            raises: false,
        }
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
    /// `open_session`.
    OpenSession,
    /// `publish_display_name` with the name.
    PublishDisplayName(String),
    /// `publish_username` with the name and the choice.
    PublishUsername(String, Findability),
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
}

/// A backend that answers from a script and records its calls.
pub(crate) struct ScriptedBackend {
    /// What it answers.
    script: RefCell<Script>,
    /// What it saw, in order.
    calls: RefCell<Vec<Call>>,
}

/// The same double, under the name a test uses when it reads the calls.
pub(crate) type RecordingBackend = ScriptedBackend;

impl ScriptedBackend {
    /// A backend that answers from `script`.
    pub(crate) fn new(script: Script) -> Self {
        Self {
            script: RefCell::new(script),
            calls: RefCell::new(Vec::new()),
        }
    }

    /// A backend for which every call succeeds.
    pub(crate) fn all_good() -> Self {
        Self::new(Script::all_good())
    }

    /// Changes the script, for a walk whose later calls answer differently.
    pub(crate) fn rewrite(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.script.borrow_mut());
    }

    /// The calls seen so far, in order.
    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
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
        self.answer(|script| match &script.node_save {
            Some(refusal) => Err(refusal.clone()),
            None => Ok(()),
        })
    }
}

impl FirstRunBackend for ScriptedBackend {
    fn profile_start(&self) -> PortFuture<ProfileStart> {
        self.record(Call::ProfileStart);
        self.answer(|script| script.start)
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
        findable: Findability,
    ) -> PortFuture<Result<(), NamesFault>> {
        self.record(Call::PublishUsername(name.text().to_owned(), findable));
        self.answer(|script| script.username)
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
