// SPDX-License-Identifier: AGPL-3.0-only
//! Expression, local, closure, async, pattern and call-argument shapes.

use crate::keys;
use libsignal_core::curve::PublicKey;

pub fn closure_upvar() -> usize {
    let f = { let key = keys::leak_public(); move || key.serialize().len() }; //~ KEY
    f() //~ KEY
}

pub async fn async_across_await() -> usize { //~ KEY
    let key = keys::leak_public(); //~ KEY
    std::future::ready(()).await;
    key.0.len() //~ KEY
}

pub fn turbofish_bool(bytes: &[u8]) -> bool { keys::check_generic::<libsignal_core::curve::PublicKey>(bytes) } //~ KEY

pub fn method_node_args(bytes: &[u8]) -> bool { keys::Checker.check::<libsignal_core::curve::PublicKey>(bytes) } //~ KEY

pub fn inferred_node_args() -> usize { keys::Checker.count_accepted() } //~ KEY

pub fn pattern_destructuring() { let keys::Holder { inner: _ } = keys::make_holder(); } //~ KEY

pub fn getter_result(bundle: &libsignal_protocol::PreKeyBundle) -> usize { bundle.identity_key().0.0.len() } //~ KEY

pub fn opaque_reveals_a_key() -> usize { format!("{:?}", keys::hidden_debug()).len() } //~ KEY

pub fn through_a_trait_path(bytes: &[u8]) -> bool { <&[u8] as TryInto<PublicKey>>::try_into(bytes).is_ok() } //~ KEY

#[cfg(test)]
mod tests {
    #[test]
    fn cfg_test_outside_the_adapter() {
        let _ = crate::keys::leak_public(); //~ KEY
    }
}

#[allow(clippy::disallowed_types, unused, warnings)]
pub fn allow_attribute_does_not_silence() { let _ = keys::leak_public(); } //~ KEY
