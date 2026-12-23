// SPDX-License-Identifier: AGPL-3.0-only
//! The draft as the crate of the ports sees it: the device key and the erase
//! order reach the draft the drafter made.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::*;
use crate::new_device_draft::{MemoryDrafter, ProfileEnvironment};

/// A draft that counts the erase orders it gets and lends everything else of
/// the real draft under it.
struct CountsErases {
    inner: Box<dyn DeviceDraft>,
    erases: Arc<AtomicUsize>,
}

impl DeviceDraft for CountsErases {
    fn device_key(&self) -> DeviceAuthPublicKey {
        self.inner.device_key()
    }

    fn mailboxes(&self) -> &DraftMailboxes {
        self.inner.mailboxes()
    }

    fn erase(&mut self) {
        self.erases.fetch_add(1, Ordering::SeqCst);
        self.inner.erase();
    }
}

fn real_draft() -> Box<dyn DeviceDraft> {
    let seed =
        crate::test_support::seed::from_provisioning(&[b'a'; 64]).expect("a well-formed seed");
    MemoryDrafter::new(
        crate::test_support::seed::NEW_DEVICE_PASSWORD,
        ProfileEnvironment::for_open(),
    )
    .expect("a password that can be set")
    .draft(&ProvisionedSeed::new(&seed))
    .expect("a draft")
}

#[test]
fn the_erase_order_of_the_port_reaches_the_draft_once() {
    let erases = Arc::new(AtomicUsize::new(0));
    let mut draft = SdkDraft::new(Box::new(CountsErases {
        inner: real_draft(),
        erases: Arc::clone(&erases),
    }));

    NewDeviceDraft::erase(&mut draft);

    assert_eq!(erases.load(Ordering::SeqCst), 1);
}

#[test]
fn the_port_shows_the_device_key_of_the_draft() {
    let inner = real_draft();
    let expected = inner.device_key().to_crypto();
    let draft = SdkDraft::new(inner);

    assert_eq!(*NewDeviceDraft::device_key(&draft), expected);
}
