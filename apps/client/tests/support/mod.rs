// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests with a node share: two accounts made, published and opened
//! by the real backends, and the waiting for a message. The address of the
//! node comes from the file named by [`NODE_FILE`].

pub mod log;
pub mod relay;
pub mod switch;

use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;
use std::time::{Duration, Instant};

use pigeon_client::backend::sdk_first_run::SdkFirstRunBackend;
use pigeon_client::backend::{self, Backends};
use pigeon_client::port::chat::{
    AccountKey, ChatEvent, ContactsPort, PastedCard, RequestLine, RequestsPort, SessionPort,
};
use pigeon_client::port::first_run::{
    DisplayName, Findability, FirstRunBackend, GroupCheck, LowerTierChoice, NodeAddress, NodeEntry,
    ProfileStart, ProtectRefusal, UsernameText,
};
use pigeon_client::secret::SecretText;
use pigeon_client::start_folder::{self, StartFolder};
use pigeon_test_support::login_keychain;

/// The password of the profiles these tests make.
pub const PASSWORD: &str = "four random words typed here";

/// The variable that names the file with the address of the node.
pub const NODE_FILE: &str = "PIGEON_CLIENT_NODE_FILE";

/// Wakes the thread that waits for a future.
struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to its end on this thread, as the UI runtime does in the
/// window.
pub fn block_on<T>(future: impl Future<Output = T>) -> T {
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

/// Polls `future` on this thread until it answers or `wait` has passed;
/// `None` when it did not answer in time.
pub fn block_on_for<T>(future: impl Future<Output = T>, wait: Duration) -> Option<T> {
    let deadline = Instant::now() + wait;
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return Some(value);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::park_timeout(left);
    }
}

/// A new, empty folder that the start accepts and that is removed when the
/// test ends.
pub fn folder() -> tempfile::TempDir {
    match pigeon_platform::data_dir::private_tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("no temporary folder: {error}"),
    }
}

/// Both backends and the held folder they run on, as `main` keeps them. The
/// backends are the first field, so they end before the lock is free.
pub struct Running {
    backends: Backends,
    _folder: StartFolder,
}

impl Deref for Running {
    type Target = Backends;

    fn deref(&self) -> &Backends {
        &self.backends
    }
}

/// Both backends for the profile folder `dir`, judged and held as a start of
/// the app does it.
pub fn start(dir: &Path) -> Running {
    let folder = match start_folder::open(dir) {
        Ok(folder) => folder,
        Err(refusal) => panic!("the start was refused: {refusal:?}"),
    };
    match backend::start(&folder) {
        Ok(backends) => Running {
            backends,
            _folder: folder,
        },
        Err(error) => panic!("the backends do not start: {error}"),
    }
}

/// The address of the node, from the file named by [`NODE_FILE`].
pub fn node_address() -> String {
    let Some(file) = std::env::var_os(NODE_FILE) else {
        panic!("{NODE_FILE} is not set: the test needs the address of a node");
    };
    match pigeon_test_support::files::read_to_string(&file) {
        Ok(text) => text.trim().to_owned(),
        Err(error) => panic!("the node file cannot be read: {error}"),
    }
}

/// A username of 10 lowercase characters that no other run takes.
pub fn fresh_username() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let mut value = nanos ^ u128::from(std::process::id());
    let mut name = String::from("pc");
    for _ in 0..8 {
        let letter = u8::try_from(value % 26).unwrap_or(0);
        name.push(char::from(b'a' + letter));
        value /= 26;
    }
    name
}

/// Reaches the node at `typed` and saves it as the person does, and gives its
/// address.
pub fn use_node(first_run: &dyn FirstRunBackend, typed: &str) -> NodeAddress {
    let reached = match block_on(first_run.reach_node(&NodeEntry::typed(typed.to_owned()), None)) {
        Ok(reached) => reached,
        Err(refusal) => panic!("the node was not reached: {refusal:?}"),
    };
    assert_eq!(block_on(first_run.save_node(&reached)), Ok(()));
    reached.address().clone()
}

/// Makes and publishes an account with `first_run` on `node`, with the
/// display name `display` and the username `username`, findable by name, and
/// gives its seed.
fn create_and_publish_with_seed(
    first_run: &SdkFirstRunBackend,
    node: &str,
    display: &str,
    username: &str,
) -> SecretText {
    let (node, seed) = create_with_seed(first_run, node);
    assert_eq!(block_on(first_run.publish(&node)), Ok(()));
    open_and_name(first_run, display, username);
    seed
}

/// Makes an account with `first_run` up to its publication on `node`, and
/// gives the address of the node.
pub fn create(first_run: &SdkFirstRunBackend, node: &str) -> NodeAddress {
    create_with_seed(first_run, node).0
}

/// As [`create`], and gives the seed too, for a test that restores the
/// account. It is never printed.
fn create_with_seed(first_run: &SdkFirstRunBackend, node: &str) -> (NodeAddress, SecretText) {
    assert!(
        !login_keychain::is_the_key_store_of(std::env::consts::OS),
        "this test would make an item in the login keychain: run flow F34, which runs in a container"
    );
    assert_eq!(block_on(first_run.profile_start()), ProfileStart::Fresh);
    let node = use_node(first_run, node);
    let password = || SecretText::from_field(PASSWORD.to_owned());
    let mut choice = LowerTierChoice::FollowSelection;
    match block_on(first_run.set_password(password(), choice)) {
        Ok(()) => {}
        Err(ProtectRefusal::KeyStoreTemporary) => {
            choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
            assert_eq!(block_on(first_run.set_password(password(), choice)), Ok(()));
        }
        Err(refusal) => panic!("the password step answered {refusal:?}"),
    }
    let mut groups = Vec::new();
    let mut seed = String::new();
    let asked = match first_run.reveal_seed(&mut |sheet| {
        groups = sheet.groups().map(|group| group.data.to_owned()).collect();
        seed = sheet
            .groups()
            .flat_map(|group| [group.data, group.check])
            .collect();
    }) {
        Ok(asked) => asked,
        Err(fault) => panic!("no seed was shown: {fault:?}"),
    };
    let answer = SecretText::from_field(groups[usize::from(asked.number()) - 1].clone());
    assert_eq!(first_run.confirm_group(answer), Ok(GroupCheck::Matched));
    let created = block_on(first_run.create_profile(choice));
    assert!(created.is_ok(), "{created:?}");
    (node, SecretText::from_field(seed))
}

/// Opens the account that the node of `first_run` confirmed, and publishes
/// its display name `display` and its username `username`, findable by name.
pub fn open_and_name(first_run: &SdkFirstRunBackend, display: &str, username: &str) {
    let opened = block_on(first_run.open_session());
    assert!(opened.is_ok(), "{opened:?}");
    let name = DisplayName::typed(display.to_owned());
    assert_eq!(block_on(first_run.publish_display_name(&name)), Ok(()));
    let username = UsernameText::typed(username.to_owned());
    assert_eq!(
        block_on(first_run.publish_username(&username, Findability::ByName)),
        Ok(())
    );
}

/// An account of `display` made, published and opened by the chat runtime
/// on `node`: its folder, its backends and its username.
pub fn opened(node: &str, display: &str) -> (tempfile::TempDir, Running, String) {
    let (dir, backends, username, _) = opened_with_seed(node, display);
    (dir, backends, username)
}

/// As [`opened`], and the seed of the account.
pub fn opened_with_seed(
    node: &str,
    display: &str,
) -> (tempfile::TempDir, Running, String, SecretText) {
    let dir = folder();
    let backends = start(dir.path());
    let username = fresh_username();
    let seed = create_and_publish_with_seed(&backends.first_run, node, display, &username);
    assert_eq!(block_on(backends.first_run.open_app()), Ok(()));
    let started = block_on(backends.chat.start());
    assert!(started.is_ok(), "{started:?}");
    (dir, backends, username, seed)
}

/// The text of the own card of `backends`, as the person copies it.
pub fn card_of(backends: &Backends) -> String {
    match block_on(backends.chat.own_card()) {
        Ok(card) => card.as_text().to_owned(),
        Err(fault) => panic!("no own card: {fault:?}"),
    }
}

/// How long the profile of a new contact may take on the node of the tests.
const NAMED_WAIT: Duration = Duration::from_secs(60);

/// `backends` reads the pasted `card` and adds its account, and waits until the
/// list shows a name for it: the app asks for the profile after the answer. The
/// answer, as it came.
pub fn add_by_card(backends: &Backends, card: &str) -> pigeon_client::port::chat::Added {
    let pasted = PastedCard::new(format!("{card}\r\n"));
    let read = match block_on(backends.chat.read_card(&pasted)) {
        Ok(read) => read,
        Err(fault) => panic!("the card was not read: {fault:?}"),
    };
    match block_on(backends.chat.add_card(read.account)) {
        Ok(added) => {
            assert_eq!(added.contact.account, read.account);
            wait_for_a_name(backends, read.account);
            added
        }
        Err(fault) => panic!("the card was not added: {fault:?}"),
    }
}

/// Waits until the list of `backends` shows the contact `account` by a name. It
/// takes no event of the runtime from the test.
fn wait_for_a_name(backends: &Backends, account: AccountKey) {
    let deadline = Instant::now() + NAMED_WAIT;
    loop {
        let page = match block_on(backends.chat.contacts(None, 0)) {
            Ok(page) => page,
            Err(fault) => panic!("the contacts were not read: {fault:?}"),
        };
        let mut rows = page.rows.iter();
        if rows.any(|row| row.account == account && row.name.is_named()) {
            return;
        }
        assert!(Instant::now() < deadline, "no name in {NAMED_WAIT:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits up to `wait` until `backends` lists `count` message requests, and
/// gives them. The list is read each time the runtime says that it may have
/// changed; every other event is passed over.
pub fn wait_for_requests(backends: &Backends, count: usize, wait: Duration) -> Vec<RequestLine> {
    let deadline = Instant::now() + wait;
    loop {
        match block_on(backends.chat.requests()) {
            Ok(list) if list.rows.len() == count => {
                assert_eq!(list.unreadable, 0);
                return list.rows;
            }
            Ok(_) => {}
            Err(fault) => panic!("the requests were not read: {fault:?}"),
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "not {count} requests in {wait:?}");
            let mut next = backends.chat.next_event();
            match block_on_for(next.as_mut(), left) {
                Some(Some(ChatEvent::RequestsChanged { .. })) => break,
                Some(Some(_)) => {}
                Some(None) => panic!("the runtime ended while a request was awaited"),
                None => panic!("not {count} requests in {wait:?}"),
            }
        }
    }
}

/// Waits up to `wait` for the event that says a message of `from` was
/// stored; every other event is passed over, except a message the runtime
/// could not name or store, which fails the test with what it was.
pub fn wait_for_message(backends: &Backends, from: AccountKey, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "no message arrived in {wait:?}");
        let mut next = backends.chat.next_event();
        match block_on_for(next.as_mut(), left) {
            Some(Some(ChatEvent::Received { from: sender })) if sender == from => return,
            Some(Some(
                ChatEvent::Link(_)
                | ChatEvent::Opened(_)
                | ChatEvent::OwnNode { .. }
                | ChatEvent::UsernameChanged
                | ChatEvent::RemovalWaits(_)
                | ChatEvent::Delivery { .. }
                | ChatEvent::Received { .. }
                | ChatEvent::RequestsChanged { .. }
                | ChatEvent::ContactsChanged,
            )) => {}
            Some(Some(
                other @ (ChatEvent::Unnamed { .. } | ChatEvent::ReceivedNotSaved { .. }),
            )) => {
                panic!("the message arrived as {other:?}")
            }
            Some(None) => panic!("the runtime ended while a message was awaited"),
            None => panic!("no message arrived in {wait:?}"),
        }
    }
}
