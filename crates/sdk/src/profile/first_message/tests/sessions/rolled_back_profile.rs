// SPDX-License-Identifier: AGPL-3.0-only
//! A profile put back to an older copy (ADR 0002 section 2.10, accepted risk
//! R7). The profile file also holds the session records, so restoring a copy
//! rolls the ratchet of every device back to the copy: the next send encrypts
//! under a message key that an earlier send already used. Two real profiles
//! (`SQLCipher` files, Argon2id at its production cost), real libsignal
//! sessions; nothing is faked. The copy is the bytes of every file of the
//! profile folder, put back the way a backup restore does.
//!
//! What the pinned libsignal does on a send (`rust/protocol/src/triple_ratchet.rs`
//! and `ratchet/keys.rs`): the message keys come from the sender chain key
//! (`MessageKeys::derive_keys`, an HKDF over a seed with an optional
//! post-quantum salt; the seed comes from the chain key, which advances with
//! every message, and the counter is not an input of the HKDF), and the body is encrypted with
//! `aes_256_cbc_encrypt` under that cipher key and the IV derived with it; no
//! IV is drawn per message. CBC maps equal leading plaintext blocks to equal
//! ciphertext blocks under one key and IV. Every plain ratchet padded
//! plaintext therefore carries fresh bytes in its first block (padding version
//! 2, ADR 0011 section 2.6; ADR 0013 row 31): the first test sends one payload
//! twice under one reused key in a two-way session and sees no shared block
//! beyond the header. A session-starting message binds the device with a
//! signature made again for every message, so its first block differs too and
//! the second test sees no shared block beyond the header either. The third
//! test is the receiver side: a profile restored to before a read opens the
//! blob again.

use crate::test_files;
use std::{fs, path::PathBuf};

use pigeon_core::{error::CoreError, padding::PADDED_PLAINTEXT_BYTES};
use pigeon_crypto::error::CryptoError;

use super::*;

/// The length of every plaintext in the test: one length for every send, so the
/// payload length in the first padded block is the same and the padding keeps
/// the ciphertext length in the same 1 KiB bucket.
const PLAINTEXT_LENGTH: usize = 54;
/// The bytes the plaintexts of the session-starting test share at their start:
/// three full 16-byte blocks of AES-256-CBC.
const SHARED_LEADING_LENGTH: usize = 48;

/// The length of one block of AES-256-CBC.
const BLOCK_LENGTH: usize = 16;

/// The length of the AES-256-CBC ciphertext of a padded plaintext of the
/// smallest size: PKCS#7 adds one whole block to a plaintext whose length is a
/// multiple of the block.
const CIPHERTEXT_LENGTH: usize = PADDED_PLAINTEXT_BYTES[0] + BLOCK_LENGTH;

/// Every file of the profile folder, as a copy of the profile.
struct ProfileCopy(Vec<(PathBuf, Vec<u8>)>);

impl Party {
    /// A copy of the profile: every file of its folder, read between sends
    /// (the journal mode is `DELETE`, so the file is whole then).
    fn copy_profile(&self) -> ProfileCopy {
        let files = fs::read_dir(self.directory.path())
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        ProfileCopy(files)
    }

    /// Closes the profile, puts the copy back over the files and opens the
    /// profile again, the way a restored backup is used by the next run: the
    /// file is closed while it is overwritten and the open takes the single-open
    /// lock like any other.
    fn restored(self, copy: &ProfileCopy) -> Self {
        let Self {
            directory,
            seed,
            profile,
            account,
            identity_doc,
            device_list,
            served,
        } = self;
        drop(profile);
        for (path, bytes) in &copy.0 {
            test_files::write(path, bytes).unwrap();
        }
        let profile = {
            Profile::open_or_create(
                &directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                &seed,
            )
            .unwrap()
        };
        Self {
            directory,
            seed,
            profile,
            account,
            identity_doc,
            device_list,
            served,
        }
    }
}

/// How many leading bytes the two blobs have in common.
fn common_prefix_length(first: &[u8], second: &[u8]) -> usize {
    first
        .iter()
        .zip(second)
        .take_while(|(left, right)| left == right)
        .count()
}

/// Whether `first` and `second` hold the same run of [`BLOCK_LENGTH`] bytes at
/// the same position, at or after `from` and within `length` bytes of it. The
/// test does not parse the libsignal message, so it does not know where the
/// AES blocks start: it checks every position, which also covers every block.
fn share_a_block_at_one_position(first: &[u8], second: &[u8], from: usize, length: usize) -> bool {
    let end = (from + length).min(first.len()).min(second.len());
    (from..end.saturating_sub(BLOCK_LENGTH - 1)).any(|position| {
        first[position..position + BLOCK_LENGTH] == second[position..position + BLOCK_LENGTH]
    })
}

/// A plaintext of [`PLAINTEXT_LENGTH`] bytes: `leading` repeated for the first
/// [`SHARED_LEADING_LENGTH`] bytes, then `tail`.
fn plaintext(leading: u8, tail: u8) -> Vec<u8> {
    let mut bytes = vec![leading; SHARED_LEADING_LENGTH];
    bytes.resize(PLAINTEXT_LENGTH, tail);
    bytes
}

/// Alice and Bob in a two-way session: Bob answered her first message, so
/// Alice's next sends are plain ratchet messages (the state in which the leak of
/// R7 is stated).
async fn two_way_session() -> (Party, Party) {
    let (mut alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    let reply = send(&bob, &mut alice, b"reply").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"reply");
    let second = send(&alice, &mut bob, b"second").await.unwrap();
    assert!(!starts_session(&second), "Alice's session is two-way now");
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"second");
    alice.restart();
    (alice, bob)
}

#[tokio::test]
async fn a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat()
 {
    let (mut alice, mut bob) = two_way_session().await;
    let copy = alice.copy_profile();
    let row_of_the_copy = alice.row_for(&bob).unwrap();
    let payload = plaintext(b'S', b'1');

    // Send after the copy: Bob receives the message at its counter.
    let before_the_restore = send(&alice, &mut bob, &payload).await.unwrap();
    assert!(
        !starts_session(&before_the_restore),
        "a plain ratchet message"
    );
    assert_eq!(open(&bob, &before_the_restore).unwrap().as_slice(), payload);
    assert!(
        alice.row_for(&bob).unwrap() != row_of_the_copy,
        "the send advanced the stored ratchet, so there is something to roll back"
    );

    // Restore the copy and send the same payload again: the same message key
    // and IV, and the same counter, which Bob already received. The next send
    // of the restored profile is a counter Bob never received.
    alice = alice.restored(&copy);
    assert!(
        alice.row_for(&bob).unwrap() == row_of_the_copy,
        "the restore put the stored ratchet back to the copy"
    );
    let after_the_restore = send(&alice, &mut bob, &payload).await.unwrap();
    let next_counter = send(&alice, &mut bob, &plaintext(b'S', b'3'))
        .await
        .unwrap();

    // A control from the same copy, with another payload: what it shares with
    // the first blob is the header, up to the ciphertext.
    alice = alice.restored(&copy);
    let control = send(&alice, &mut bob, &plaintext(b'Z', b'4'))
        .await
        .unwrap();
    let header_length = common_prefix_length(&before_the_restore, &control);

    // The witness of the reused key: the blob after the restore repeats the
    // header of the blob before it past the counter, where the blob of the
    // next counter already differs.
    assert_eq!(before_the_restore.len(), after_the_restore.len());
    let shared_length = common_prefix_length(&before_the_restore, &after_the_restore);
    assert!(
        shared_length > common_prefix_length(&before_the_restore, &next_counter),
        "the restored send repeats the counter of the send before the restore"
    );

    // The fresh bytes of the first block: one payload sent twice under one key
    // and IV shares no cipher block beyond the header.
    assert!(
        shared_length < header_length + BLOCK_LENGTH,
        "no whole block is shared beyond the header: {shared_length} bytes against {header_length} of header"
    );
    assert!(
        !share_a_block_at_one_position(
            &before_the_restore,
            &after_the_restore,
            header_length,
            CIPHERTEXT_LENGTH
        ),
        "no 16 bytes of the ciphertext repeat at the same position"
    );

    // The peer refuses the counter it already received, whatever its content,
    // and opens the counter it never received.
    assert!(
        matches!(
            open(&bob, &after_the_restore),
            Err(ReceiveError::Core(CoreError::Crypto(
                CryptoError::DuplicateMessage
            )))
        ),
        "the repeat of a received counter is refused as a duplicate"
    );
    assert_eq!(
        open(&bob, &next_counter).unwrap().as_slice(),
        plaintext(b'S', b'3')
    );
}

/// Alice's first message to Bob is opened, and nothing has been answered: both
/// sides hold a session that has not been acknowledged, and Alice's next sends
/// still start the session.
async fn session_starting_state() -> (Party, Party) {
    let (alice, mut bob) = (party("alice", 3).await, party("bob", 3).await);
    let first = send(&alice, &mut bob, b"first").await.unwrap();
    assert!(starts_session(&first));
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    (alice, bob)
}

#[tokio::test]
async fn a_restored_session_starting_copy_shares_nothing_beyond_the_header() {
    let (mut alice, mut bob) = session_starting_state().await;
    let copy = alice.copy_profile();
    let row_of_the_copy = alice.row_for(&bob).unwrap();

    let before_the_restore = send(&alice, &mut bob, &plaintext(b'S', b'1'))
        .await
        .unwrap();
    assert!(starts_session(&before_the_restore));
    assert_eq!(
        open(&bob, &before_the_restore).unwrap().as_slice(),
        plaintext(b'S', b'1')
    );

    alice = alice.restored(&copy);
    assert!(
        alice.row_for(&bob).unwrap() == row_of_the_copy,
        "the restore put the stored ratchet back to the copy"
    );
    let after_the_restore = send(&alice, &mut bob, &plaintext(b'S', b'2'))
        .await
        .unwrap();
    alice = alice.restored(&copy);
    let control = send(&alice, &mut bob, &plaintext(b'Z', b'4'))
        .await
        .unwrap();

    // The session-starting message carries a binding that is signed again for
    // every message, so its first block differs between two sends of one copy
    // and so does every block after it (CBC): only the header is shared.
    assert_eq!(before_the_restore.len(), after_the_restore.len());
    let header_length = common_prefix_length(&before_the_restore, &control);
    let shared_length = common_prefix_length(&before_the_restore, &after_the_restore);
    assert!(
        shared_length < header_length + BLOCK_LENGTH,
        "no whole block is shared beyond the header: {shared_length} bytes against {header_length} of header"
    );
    assert!(
        matches!(
            open(&bob, &after_the_restore),
            Err(ReceiveError::Core(CoreError::Crypto(
                CryptoError::DuplicateMessage
            )))
        ),
        "the repeat of a received counter is refused as a duplicate"
    );
}

#[tokio::test]
async fn a_restored_copy_opens_a_blob_it_had_already_read() {
    let (alice, mut bob) = two_way_session().await;
    let copy = bob.copy_profile();
    let read_twice = send(&alice, &mut bob, b"read twice").await.unwrap();
    assert_eq!(open(&bob, &read_twice).unwrap().as_slice(), b"read twice");
    assert!(
        matches!(
            open(&bob, &read_twice),
            Err(ReceiveError::Core(CoreError::Crypto(
                CryptoError::DuplicateMessage
            )))
        ),
        "without a restore the second read of the blob is refused"
    );

    bob = bob.restored(&copy);
    assert_eq!(
        open(&bob, &read_twice).unwrap().as_slice(),
        b"read twice",
        "the receiver rolled back to before the read opens the blob again"
    );
}
