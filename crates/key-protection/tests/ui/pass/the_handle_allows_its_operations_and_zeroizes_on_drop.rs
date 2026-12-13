// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the compile-fail cases: what a dependent may do with the handle
//! compiles, so a failing case does not fail for the harness.

use pigeon_key_protection::handle::RootKeyHandle;
use zeroize::ZeroizeOnDrop;

fn is_zeroized_on_drop<T: ZeroizeOnDrop>() {}

fn is_sized_and_owned<T: Sized + 'static>() {}

fn main() {
    is_zeroized_on_drop::<RootKeyHandle>();
    is_sized_and_owned::<RootKeyHandle>();
    let _ = RootKeyHandle::load_mailbox;
    let _ = RootKeyHandle::private_prekeys;
}
