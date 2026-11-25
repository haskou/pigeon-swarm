// SPDX-License-Identifier: AGPL-3.0-only
// The raw account, device id and key call does not exist; nothing but a
// verified bundle opens a temporary queue.
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_node::intro::IntroService;

fn main() {
    fn bind(service: &IntroService, account: &[u8; 32], key: DeviceAuthPublicKey) {
        service.open_linking_queue(account, 1, key);
    }
    let _ = bind;
}
