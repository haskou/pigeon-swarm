// SPDX-License-Identifier: AGPL-3.0-only
//! The one grant-only fan-out of a linked device (spec sections 3.8.10 and
//! 4.5.5), on real profiles with real keys, real signed records, real bundles
//! and real libsignal sessions. Only the nodes are scripted (`mesh`).

mod blob;
mod happy;
mod intro_path;
mod mesh;
mod refused;
mod resume;
mod scene;
mod size;

use crate::identifiers::NetworkId as SdkNetworkId;
use crate::linking::InboxOutcome;
use scene::{Correspondent, Scene, clock, two_node_roles};

/// The seeds of the correspondents: the test mothers B, C and D.
const SEED_B: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const SEED_C: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();
const SEED_D: &[u8; 64] = pigeon_crypto::mothers::provisioning_d();

/// Whether a stored blob is of the 16 KiB bucket: a session-starting message
/// never goes below it (spec section 3.11.1), and the blob is a little shorter
/// than its bucket (`pigeon_core::padding`).
fn in_16_kib_bucket(blob: &[u8]) -> bool {
    (12 * 1024..=16 * 1024).contains(&blob.len())
}

/// Whether a stored blob is of the 64 KiB bucket.
fn in_64_kib_bucket(blob: &[u8]) -> bool {
    (16 * 1024 + 1..=64 * 1024).contains(&blob.len())
}

/// How many grant-only messages the intro queue of device `device_id` of
/// `correspondent` took: where the fan-out delivers, since a carried grant is
/// never put (module documentation of `fanout.rs`).
fn intros_to(scene: &Scene, correspondent: &Correspondent, device_id: u8) -> usize {
    scene
        .mesh
        .intro_recipients()
        .iter()
        .filter(|stored| **stored == (correspondent.bytes(), device_id))
        .count()
}

/// Runs the fan-out of `scene` for `public` over two nodes, the own mailbox being registered at
/// the first one: the node the grants of the run name.
async fn run(scene: &Scene) -> crate::messenger::FanoutReport {
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    scene
        .messenger()
        .fan_out_grants(
            &SdkNetworkId::from_proto(scene.network.clone()),
            &two_node_roles(),
        )
        .await
        .unwrap()
}

/// Whether the first device of `correspondent` opens `blob` as a message with no text: a
/// message request that holds none, as the correspondent never accepted the account.
async fn opens_with_no_text(correspondent: &Correspondent, blob: &[u8]) -> bool {
    let handle = correspondent.profile.device_account().unwrap();
    let outcome = correspondent
        .profile
        .inbox(clock())
        .open_or_link(&handle, blob)
        .await
        .unwrap();
    let InboxOutcome::MessageRequest { account } = outcome else {
        return false;
    };
    let kept = correspondent
        .profile
        .message_request_texts(&account)
        .unwrap();
    kept.texts().is_empty() && !kept.text_not_kept()
}
