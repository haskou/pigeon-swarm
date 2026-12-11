// SPDX-License-Identifier: AGPL-3.0-only
//! Storage tests of [`Secret`]: the wipe on drop, observed through a probe, and
//! the binding of the hand-written `ZeroizeOnDrop` marker to the real field
//! type. A marker impl proves nothing by itself; the bindings below stop
//! compiling if the field stops being a heap box of a `Zeroizing` block.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::Secret;

/// Compiles only for a type that implements `ZeroizeOnDrop`.
const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// A value whose `zeroize` is observable. A real wipe cannot be observed from
/// safe code (the memory is freed), so the tests observe the call.
struct Probe(Arc<AtomicUsize>);

impl Zeroize for Probe {
    fn zeroize(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn drop_zeroizes_the_stored_value_exactly_once() {
    let wiped = Arc::new(AtomicUsize::new(0));
    let secret = Secret::new(Probe(Arc::clone(&wiped)));
    assert_eq!(wiped.load(Ordering::SeqCst), 0, "not wiped while alive");
    drop(secret);
    assert_eq!(wiped.load(Ordering::SeqCst), 1, "wiped when dropped");
}

/// Negative control of the test above: a plain `Box<Probe>` (no `Zeroizing`)
/// is never wiped, so the probe measures the wrapper and nothing else.
#[test]
fn negative_control_a_plain_box_is_not_wiped() {
    let wiped = Arc::new(AtomicUsize::new(0));
    drop(Box::new(Probe(Arc::clone(&wiped))));
    assert_eq!(wiped.load(Ordering::SeqCst), 0);
}

#[test]
fn zeroed_block_is_all_zero_and_writable_in_place() {
    let mut secret = Secret::<[u8; 8]>::zeroed();
    assert_eq!(secret.expose(), &[0_u8; 8]);
    secret.fill_in_place()[3] = 7;
    assert_eq!(secret.expose(), &[0, 0, 0, 7, 0, 0, 0, 0]);
}

/// The field is `Box<Zeroizing<Z>>` for every `Z`, the byte blocks of the
/// secret types and the probe alike, and the marker rests on the real
/// `Zeroizing` type of the `zeroize` crate, whose `Drop` does the wipe.
#[test]
fn the_marker_is_backed_by_the_real_field_type() {
    type Field<Z> = Box<Zeroizing<Z>>;
    const _: fn(Secret<[u8; 32]>) -> Field<[u8; 32]> = |Secret(field)| field;
    const _: fn(Secret<Probe>) -> Field<Probe> = |Secret(field)| field;
    assert_zeroize_on_drop::<Zeroizing<[u8; 32]>>();
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
}

#[test]
fn a_secret_is_one_pointer_wide() {
    // Moving a secret moves a pointer, never the bytes (no stack copy).
    assert_eq!(size_of::<Secret<[u8; 64]>>(), size_of::<usize>());
}
