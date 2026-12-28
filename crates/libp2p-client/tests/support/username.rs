// SPDX-License-Identifier: AGPL-3.0-only
//! The people and the checks the three handle flows (F29, F30, F31) share: an account published at a
//! real node and served by its owned `Handle`, the calls a flow repeats on a username outcome, and a
//! text scan with a planted control. Every call a flow makes on a username is the `Handle`'s own.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use pigeon_core::handle_publication::PublicationState;
use pigeon_crypto::handle::index_key::{HandleSuffix, IndexKind};
use pigeon_platform::clock::{Clock as _, ManualClock, SystemClock};
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_sdk::{
    AccountId, ContactCard, Handle, HandleError, HandleLimits, NodeRoles, OutgoingText, Profile,
    ProfileError, PublishRequest, ReceiverId,
    error::SdkError,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, SendReport},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::username::{AccountHandle, HandleLookup, LookedUp, UsernameOutcome, WithdrawnHandle},
};

use super::{displayed_seed::confirm_new_identity, networks::network, test_cost_environment};

/// The password of every profile of the flows; it appears in no log.
pub const PASSWORD: &[u8] = b"handle flows password";

/// How long a receive waits for a message.
pub const WAIT: Duration = Duration::from_secs(30);

/// The nodes a person reads and writes: the one node of the test.
pub fn roles_of(address: &str) -> NodeRoles {
    NodeRoles::choose(&[address.to_owned()]).unwrap()
}

/// The suffix of `name#suffix`, from the first bytes of the account, as a user reads it off a card.
pub fn suffix_of(account: &AccountId) -> HandleSuffix {
    let bytes = account.as_bytes()[..10].try_into().unwrap();
    HandleSuffix::from_bytes(bytes)
}

/// Seconds since the Unix epoch on the clock of this machine, which the real node also reads.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A manual clock that stands `behind` before the clock of this machine.
pub fn clock_behind(behind: Duration) -> Arc<ManualClock> {
    Arc::new(ManualClock::at_unix_secs(unix_now() - behind.as_secs()))
}

/// Moves `clock` forward to the clock of this machine. The node reads the real clock and refuses a
/// username dated after it, so a flow never sets a manual clock ahead of it.
pub fn catch_up(clock: &ManualClock) {
    let shown = clock
        .now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    clock.advance(Duration::from_secs(unix_now().saturating_sub(shown)));
}

/// An account published at a node, with its profile on disk and no profile open.
pub struct Account {
    _directory: tempfile::TempDir,
    path: PathBuf,
    /// The account id.
    pub id: AccountId,
}

impl Account {
    /// A new account whose identity records the node at `address` holds, in the network `public`.
    pub async fn published_at(address: &str) -> Self {
        let (account, answer) = Self::offered_to(address).await;
        answer.unwrap();
        account
    }

    /// A new account, and whether the node at `address` took its identity records, in the network
    /// `public`.
    pub async fn offered_to(address: &str) -> (Self, Result<(), SdkError>) {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(&path, PASSWORD, &test_cost_environment())
            .unwrap();
        let answer = identity
            .publish(
                &super::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![network().as_bytes().to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .map(drop);
        drop(identity);
        let id = Profile::open_existing_in(&path, PASSWORD, &test_cost_environment())
            .unwrap()
            .device_account()
            .unwrap()
            .account_id()
            .unwrap();
        let account = Self {
            _directory: directory,
            path,
            id,
        };
        (account, answer)
    }

    /// The owned handle of this account on the clock of this machine.
    pub async fn spawn_handle(&self) -> Handle {
        self.spawn_handle_timed_by(Arc::new(SystemClock)).await
    }

    /// The owned handle of this account whose messenger reads the time from `clock`: the delays of
    /// the outbox pass when a test moves it.
    pub async fn spawn_handle_timed_by(
        &self,
        clock: Arc<dyn pigeon_crypto::clock::Clock>,
    ) -> Handle {
        spawn(clock, super::connector(), self.opener()).await
    }

    /// The owned handle of this account on the clock of this machine, over `connector`.
    pub async fn spawn_handle_over<C>(&self, connector: C) -> Handle
    where
        C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
    {
        spawn(Arc::new(SystemClock), connector, self.opener()).await
    }

    /// What opens the profile of this account on the owner thread of a handle.
    fn opener(&self) -> impl FnOnce() -> Result<Profile, ProfileError> + Send + use<> {
        let path = self.path.clone();
        move || Profile::open_existing_in(&path, PASSWORD, &test_cost_environment())
    }

    /// The owned handle of this account whose profile reads `clock` as the wall clock: a username
    /// is dated by it, and a rename is allowed 24 hours after it.
    pub async fn spawn_handle_on(&self, clock: &Arc<ManualClock>) -> Handle {
        let (path, clock) = (self.path.clone(), Arc::clone(clock));
        let open = move || {
            let environment = test_cost_environment().with_wall_clock(clock.wall_clock());
            Profile::open_existing_in(&path, PASSWORD, &environment)
        };
        spawn(Arc::new(SystemClock), super::connector(), open).await
    }
}

async fn spawn<C, F>(clock: Arc<dyn pigeon_crypto::clock::Clock>, connector: C, open: F) -> Handle
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
    F: FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
{
    Handle::spawn(HandleLimits::default(), clock, connector, open)
        .await
        .unwrap()
}

/// One account served by its handle, with its inbox published at the node.
pub struct Person {
    _account: Account,
    /// The owned handle.
    pub handle: Handle,
    /// The account id.
    pub id: AccountId,
    /// The mailbox the handle reads.
    pub receiver: ReceiverId,
    /// The card another person adds this one by.
    pub card: ContactCard,
}

impl Drop for Person {
    /// Ends the owner thread before the test returns, and waits until it was joined (`close`
    /// completes only then): a process that exits while the thread still runs, even only its
    /// thread-local destructors, can fault inside the C libraries that finish with it. The wait
    /// runs on a thread of its own, as a drop may run inside the runtime of the test.
    fn drop(&mut self) {
        let ended = self.handle.close();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(ended)
            });
        });
    }
}

impl Person {
    /// A new account on the node at `address`, served by a handle on the clock of this machine.
    pub async fn start(address: &str) -> Self {
        let account = Account::published_at(address).await;
        let handle = account.spawn_handle().await;
        Self::over(account, handle, address).await
    }

    /// `account` served by `handle`, with its inbox published at the node at `address`.
    pub async fn over(account: Account, handle: Handle, address: &str) -> Self {
        let roles = roles_of(address);
        let receiver = handle.publish_inbox(&network(), &roles).await.unwrap();
        let card = handle
            .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
            .await
            .unwrap();
        Self {
            id: account.id,
            _account: account,
            handle,
            receiver,
            card,
        }
    }

    /// Sends `text` to the account of `to`.
    pub async fn send(&self, to: &ContactCard, text: &[u8]) -> SendReport {
        let text = OutgoingText::new(text.to_vec()).unwrap();
        self.handle
            .send(self.receiver, to, &network(), text)
            .await
            .unwrap()
    }

    /// The next message that is not a control message.
    pub async fn next_message(&self) -> Vec<u8> {
        loop {
            let outcome = self
                .handle
                .receive(self.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            match outcome {
                pigeon_sdk::InboxOutcome::Control => {}
                other => return super::message_through(&self.handle, other).await.to_vec(),
            }
        }
    }
}

/// What the node answered under each key of a publication, in the order sent.
///
/// # Panics
/// When nothing was sent (the outcome is `Unchanged`).
pub fn answers(outcome: &UsernameOutcome) -> Vec<(IndexKind, HandlePublishOutcome)> {
    match outcome {
        UsernameOutcome::Published { results } => results
            .iter()
            .map(|result| (result.kind, result.outcome))
            .collect(),
        UsernameOutcome::Unchanged => panic!("the publication sent nothing"),
        _ => panic!("an outcome this test does not know"),
    }
}

/// Asserts that the node stored the record under exactly `kinds`, in that order, and returns the
/// version it now holds under each.
pub fn assert_stored_under(outcome: &UsernameOutcome, kinds: &[IndexKind]) -> Vec<u64> {
    let answers = answers(outcome);
    assert_eq!(
        answers.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
        kinds
    );
    answers
        .iter()
        .map(|(_, answer)| match answer {
            HandlePublishOutcome::Stored { version } => *version,
            other => panic!("the node did not store the record: {other:?}"),
        })
        .collect()
}

/// The accounts a lookup of a full handle shows as published, and the ones it shows as withdrawn.
pub fn found_and_withdrawn(lookup: &HandleLookup) -> (Vec<&AccountHandle>, Vec<&WithdrawnHandle>) {
    let (mut found, mut withdrawn) = (Vec::new(), Vec::new());
    if let HandleLookup::Accounts(accounts) = lookup {
        for account in accounts {
            match account {
                LookedUp::Found(handle) => found.push(handle),
                LookedUp::Withdrawn(handle) => withdrawn.push(handle),
                _ => panic!("a lookup result this test does not know"),
            }
        }
    }
    (found, withdrawn)
}

/// A lookup result that names an account.
pub trait Named {
    /// The account id.
    fn account_id(&self) -> [u8; 32];
}

impl Named for AccountHandle {
    fn account_id(&self) -> [u8; 32] {
        self.account_id
    }
}

impl Named for WithdrawnHandle {
    fn account_id(&self) -> [u8; 32] {
        self.account_id
    }
}

/// The account ids of `handles`, in their order.
pub fn account_ids<'a, T: Named + 'a>(handles: impl IntoIterator<Item = &'a T>) -> Vec<[u8; 32]> {
    handles.into_iter().map(Named::account_id).collect()
}

/// Makes the network hold `name` in `state` for `person`, over the node at `address`.
pub async fn publish(
    person: &Person,
    address: &str,
    name: &str,
    state: PublicationState,
) -> Result<UsernameOutcome, HandleError> {
    person
        .handle
        .publish_username(&network(), &roles_of(address), name, state)
        .await
}

/// What `reader` finds under `name#suffix`.
pub async fn lookup_suffix(
    reader: &Person,
    address: &str,
    name: &str,
    suffix: HandleSuffix,
) -> HandleLookup {
    reader
        .handle
        .find_username(&network(), &roles_of(address), name, suffix)
        .await
        .unwrap()
}

/// What `reader` finds under the full handle of `publisher` with `name`.
pub async fn lookup(
    reader: &Person,
    address: &str,
    name: &str,
    publisher: &Person,
) -> HandleLookup {
    lookup_suffix(reader, address, name, suffix_of(&publisher.id)).await
}

/// The one entry of `publisher` that `reader` finds published under `name`.
///
/// # Panics
/// When the lookup shows no published account, more than one, or a withdrawn one.
pub async fn entry_of(
    reader: &Person,
    address: &str,
    name: &str,
    publisher: &Person,
) -> AccountHandle {
    let lookup = lookup(reader, address, name, publisher).await;
    let (found, withdrawn) = found_and_withdrawn(&lookup);
    assert_eq!(withdrawn.len(), 0, "the handle is withdrawn: {lookup:?}");
    let [entry] = found.as_slice() else {
        panic!("the lookup must show exactly one published account: {lookup:?}");
    };
    (*entry).clone()
}

/// The accounts a search of `name` lists, as `reader` sees them.
pub async fn search(reader: &Person, address: &str, name: &str) -> Vec<AccountHandle> {
    reader
        .handle
        .search_usernames(&network(), &roles_of(address), name)
        .await
        .unwrap()
}

/// The ids of the accounts a search of `name` lists.
pub async fn search_ids(reader: &Person, address: &str, name: &str) -> Vec<[u8; 32]> {
    account_ids(&search(reader, address, name).await)
}

/// The secrets of a flow that no log may show, scanned with a planted control: a scan that finds
/// nothing is evidence only when the same scan finds a copy that was put in on purpose.
pub struct Canary<'secrets> {
    secrets: &'secrets [&'secrets str],
}

impl<'secrets> Canary<'secrets> {
    /// A scan for `secrets` (each at least 8 bytes, so a short value cannot match by chance).
    pub fn new(secrets: &'secrets [&'secrets str]) -> Self {
        assert!(secrets.iter().all(|secret| secret.len() >= 8));
        Self { secrets }
    }

    /// The secrets that `text` shows.
    pub fn found_in(&self, text: &str) -> Vec<&'secrets str> {
        self.secrets
            .iter()
            .copied()
            .filter(|secret| text.contains(secret))
            .collect()
    }

    /// Asserts that the scan finds every secret planted in a copy of `text`, then that it finds
    /// none in `text` itself.
    pub fn assert_clean(&self, text: &str, place: &str) {
        for secret in self.secrets {
            let planted = format!("{text}\n{secret}");
            assert!(
                self.found_in(&planted).contains(secret),
                "the control: a planted copy of a secret must be found in {place}"
            );
        }
        assert!(
            self.found_in(text).is_empty(),
            "a secret is visible in {place}"
        );
    }
}
