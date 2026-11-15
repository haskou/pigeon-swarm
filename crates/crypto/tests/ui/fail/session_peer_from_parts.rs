// SPDX-License-Identifier: AGPL-3.0-only
// PS-1178 (holder SL-HOLD-PS1178 section 3): a session peer pairs a device with
// its account's classical identity key only through the account's verified
// `AccountKeys`. Under `AccountId` v2 one classical key belongs to many
// accounts, so no caller pairs a key with a device: no public constructor from
// a key, and the constructor from a received claim is crate-private. The
// fields are private as well (`session_peer_struct_literal.rs`).
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::session::peer::SessionPeer;

fn main() {
    fn of_key(device: &RemoteDevice, identity: &IdentityPublicKey) -> SessionPeer {
        SessionPeer::new(identity, device).unwrap()
    }
    fn of_claim(
        device: &RemoteDevice,
        identity: &IdentityPublicKey,
        claim: &ClaimedPqKeyHash,
    ) -> SessionPeer {
        SessionPeer::of_claim(device, identity, claim).unwrap()
    }
    let _ = (of_key, of_claim);
}
