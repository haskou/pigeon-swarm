// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal decrypt entries (PS-757, ADR 0001 section 2.7 rule 5), one planted
//! use each, each in a different shape the old text scanner had to name by lexical
//! rule and clippy resolves by definition: a qualified path inside a local macro, a
//! renamed import in a multi-line group inside a module with visibility, a function
//! bound to a value and then called, and a `pub use` re-export.

use crate::libsignal_keys::PlantedRng;

/// `message_decrypt` by its qualified path in the body of a local macro.
macro_rules! qualified_in_a_macro {
    () => {
        libsignal_protocol::message_decrypt::<PlantedRng>
    };
}

pub fn message_decrypt_in_a_macro() {
    let _ = qualified_in_a_macro!();
}

pub(crate) mod renamed_in_a_group {
    // Kept on several lines on purpose: the shape is a rename inside a multi-line group.
    #[rustfmt::skip]
    use libsignal_protocol::{
        CiphertextMessage,
        message_decrypt_prekey as open_first_message,
    };

    pub(crate) fn message_decrypt_prekey_renamed(_unused: Option<CiphertextMessage>) {
        let _ = open_first_message::<crate::libsignal_keys::PlantedRng>;
    }
}

pub async fn message_decrypt_signal_bound_then_called(
    message: &libsignal_protocol::SignalMessage,
    remote: &libsignal_protocol::ProtocolAddress,
    local: &libsignal_protocol::ProtocolAddress,
    sessions: &mut dyn libsignal_protocol::SessionStore,
    identities: &mut dyn libsignal_protocol::IdentityKeyStore,
    rng: &mut PlantedRng,
) {
    let open = libsignal_protocol::message_decrypt_signal;
    let _ = open(message, remote, local, sessions, identities, rng).await;
}

pub use libsignal_protocol::group_decrypt as sender_key_open;

pub fn group_decrypt_through_the_re_export() {
    let _ = sender_key_open;
}
