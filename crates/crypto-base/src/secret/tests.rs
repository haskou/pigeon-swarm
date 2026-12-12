// SPDX-License-Identifier: AGPL-3.0-only
//! Storage tests of [`Secret`]: the binding of the hand-written
//! `ZeroizeOnDrop` marker to the platform's locked handle, whose `Drop` does
//! the wipe (`pigeon_platform::locked_memory` tests), and the use of the port
//! at run time. A marker impl proves nothing by itself; the bindings below
//! stop compiling if the field stops being a `LockedBytes<N>`.

use pigeon_platform::locked_memory::LockedBytes;

use super::Secret;
use crate::test_support::assert_zeroize_on_drop;

/// The field of every `Secret<[u8; N]>` is the platform handle of the same
/// `N`, for any `N`.
fn bind<const N: usize>(secret: Secret<[u8; N]>) -> LockedBytes<N> {
    let Secret(field) = secret;
    field
}

#[test]
fn zeroed_block_is_all_zero_and_writable_in_place() {
    let mut secret = Secret::<[u8; 8]>::zeroed();
    assert_eq!(secret.expose(), &[0_u8; 8]);
    secret.fill_in_place()[3] = 7;
    assert_eq!(secret.expose(), &[0, 0, 0, 7, 0, 0, 0, 0]);
}

#[test]
fn the_marker_is_backed_by_the_real_field_type() {
    const _: fn(Secret<[u8; 32]>) -> LockedBytes<32> = bind::<32>;
    const _: fn(Secret<[u8; 64]>) -> LockedBytes<64> = bind::<64>;
    assert_zeroize_on_drop::<LockedBytes<32>>();
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
}

/// The test hosts allow `mlock` for a few pages, so a secret there is in
/// locked memory: the crate really uses the port, not a heap block of its own.
#[test]
fn a_secret_lives_in_locked_memory() {
    let secret = Secret::<[u8; 32]>::zeroed();
    assert!(
        bind(secret).is_locked(),
        "the secret is not locked: RLIMIT_MEMLOCK is below the one page this \
         test locks: raise `ulimit -l`; the locked-memory tests never skip"
    );
}

#[test]
fn a_secret_is_one_pointer_wide_for_every_length() {
    // Moving a secret moves the handle, never the bytes (no stack copy).
    assert_eq!(size_of::<Secret<[u8; 1]>>(), size_of::<usize>());
    assert_eq!(size_of::<Secret<[u8; 4096]>>(), size_of::<usize>());
}
