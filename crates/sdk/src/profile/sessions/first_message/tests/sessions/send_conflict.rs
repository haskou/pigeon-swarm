// SPDX-License-Identifier: AGPL-3.0-only
//! The compare-and-swap of a send: another
//! handle of the same profile file writes the session record between the seal
//! and the commit of a send, the way a second process or a concurrent send and
//! receive would. A blob that left with its ratchet step lost would be followed
//! by another one under the same message key, so the send must either read the
//! record again and seal on the one that won, or give up without a blob.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::size_class::SizeClass as SdkSizeClass;
use std::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use pigeon_store::error::{SessionError, StoreError};

use crate::error::StoreCause;

use super::*;
use crate::profile::sessions::device_send::test_hook;

/// Polls `future` once and returns its output. A send over a stored `0x02`
/// session asks the directory for nothing, so it never waits, and a hook (which
/// is not async) can run it inside the gap of another send.
fn finished<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a send over a stored session waited for the directory"),
    }
}

/// Another handle of `from`'s profile file that seals `plaintext` for `to` the
/// way a second process would.
pub(super) struct OtherHandle {
    pub(super) profile: Profile,
    handle: crate::DeviceAccount,
    peer: AccountId,
    device_id: pigeon_crypto::device::DeviceId,
    row_name: String,
}

impl OtherHandle {
    pub(super) fn of(from: &Party, to: &Party) -> Self {
        let path = from.directory.path().join("profile.db");
        let profile = {
            Profile::sharing_the_file(|| {
                Profile::open_or_create(&path, PASSWORD.as_bytes(), &from.seed)
            })
            .unwrap()
        };
        let handle = profile.device_account().unwrap();
        // This handle is another open of the file: its first send per device
        // address would ask a node for the list (spec section 3.11.4, rule R4),
        // and the directory of `seal` serves nothing. The list was fetched in
        // the open of `from`; this handle takes that as given.
        if let Some(contact) = profile.contact_crypto(&to.account_id()).unwrap() {
            profile.note_lists_fetched_for_a_test(&contact);
        }
        Self {
            profile,
            handle,
            peer: to.account_id(),
            device_id: to.account.device_id(),
            row_name: row_name(&SessionRecordAddress::of(&to.remote()).unwrap()),
        }
    }

    /// The row this handle's profile file holds for the device, as stored.
    fn row(&self) -> Vec<u8> {
        self.profile
            .database
            .get(&self.row_name)
            .unwrap()
            .unwrap()
            .to_vec()
    }

    pub(super) fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut directory = DirectoryClient::new(MemoryDirectory::default());
        finished(self.profile.seal_for_device(
            &self.handle,
            &mut directory,
            &self.peer,
            SdkDeviceId::from_crypto(self.device_id),
            plaintext,
            crate::test_network::SENT_MS,
            &SdkNetworkId::from_proto(public()),
            SdkSizeClass::MailboxPut,
            clock(),
            None,
        ))
        .unwrap()
    }
}

#[tokio::test]
async fn a_send_that_loses_the_commit_reads_the_record_again_and_each_blob_opens_once() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let from_other = Rc::new(RefCell::new(None));
    let rounds = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let (from_other, rounds) = (Rc::clone(&from_other), Rc::clone(&rounds));
        move || {
            rounds.set(rounds.get() + 1);
            if rounds.get() == 1 {
                // The other handle sends between the seal and the commit of
                // this send: the record this send read is stale.
                *from_other.borrow_mut() = Some(other.seal(b"from the other handle"));
            }
        }
    });

    let from_this = send(&alice, &mut bob, b"from this handle").await.unwrap();

    assert_eq!(rounds.get(), 2, "one lost commit, one round that won");
    let from_other = from_other.take().unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    assert_eq!(
        open(&bob, &from_other).unwrap().as_slice(),
        b"from the other handle"
    );
    assert_eq!(
        open(&bob, &from_this).unwrap().as_slice(),
        b"from this handle",
        "a blob sealed on the stale record would reuse the other blob's message key"
    );
    for blob in [&first, &from_other, &from_this] {
        assert!(open(&bob, blob).is_err(), "each blob opens exactly once");
    }
    // The row holds both steps: the next send continues after them.
    let next = send(&alice, &mut bob, b"next").await.unwrap();
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"next");
}

#[tokio::test]
async fn a_send_whose_record_moves_before_every_attempt_fails_with_no_blob() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"first").await.unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let rounds = Rc::new(Cell::new(0_usize));
    let last_row = Rc::new(RefCell::new(Vec::new()));
    let hook = test_hook::set({
        let (rounds, last_row) = (Rc::clone(&rounds), Rc::clone(&last_row));
        move || {
            rounds.set(rounds.get() + 1);
            other.seal(b"the other handle always wins");
            *last_row.borrow_mut() = other.row();
        }
    });

    let refused = send(&alice, &mut bob, b"never leaves").await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Store(StoreCause(StoreError::Session(
                SessionError::SessionRecordChanged
            ))))
        ),
        "{refused:?}"
    );
    assert_eq!(rounds.get(), SWAP_ROUNDS);
    assert!(
        alice.row_for(&bob).unwrap() == *last_row.borrow(),
        "the row is the other handle's last step, untouched by the lost sends"
    );
    drop(hook);
    let next = send(&alice, &mut bob, b"after the contention")
        .await
        .unwrap();
    assert_eq!(
        open(&bob, &next).unwrap().as_slice(),
        b"after the contention"
    );
}
