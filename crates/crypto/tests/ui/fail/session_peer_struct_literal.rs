// SPDX-License-Identifier: AGPL-3.0-only
// PS-1178 (holder SL-HOLD-PS1178 section 3): the fields of a session peer are
// private, so no caller pairs a device with a classical identity key by a
// struct expression. Its own file: rustc reports a private field only when the
// file has no type error (`session_peer_from_parts.rs` holds the constructors).
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::session::peer::SessionPeer;

fn main() {
    fn literal(device: RemoteDevice, identity: IdentityPublicKey) -> SessionPeer {
        SessionPeer { device, identity }
    }
    let _ = literal;
}
