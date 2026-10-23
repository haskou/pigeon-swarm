// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture (PS-242), a crate that has the node's draw site.

mod nonce_source;

use rand::rngs::SysRng as Entropy;
use rand_core::OsRng as Os;
use rng_os as entropy;
use getrandom as g;

pub fn raw_generator() {
    let _ = r#OsRng;
}

pub fn raw_function(buffer: &mut [u8]) {
    let _ = r#getrandom(buffer);
}

pub fn renamed_crate(buffer: &mut [u8]) {
    let _ = rng_os::fill(buffer);
}

pub fn rustix_getrandom(buffer: &mut [u8]) {
    let _ = ::rustix::rand::getrandom(buffer, flags);
}

pub fn through_another_path() {
    let _ = crate::inner::OsRng;
}

// Known limits, pinned as passes: a name built by a macro, and a type alias
// made inside the approved site and used from here.
pub fn built_by_a_macro() {
    paste::paste! { let _ = [<Sys Rng>]; }
    concat_idents!(Os, Rng);
}

pub fn through_the_sites_alias() {
    let _ = crate::nonce_source::Entropy;
}

pub fn os_seeded_without_naming_a_generator() {
    let _ = StdRng::from_os_rng();
    let _ = SmallRng::try_from_os_rng();
    let _ = ChaCha20Rng::from_entropy();
}
