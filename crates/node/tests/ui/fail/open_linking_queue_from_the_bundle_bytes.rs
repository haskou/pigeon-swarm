// SPDX-License-Identifier: AGPL-3.0-only
// SL-T610 E2: the 1 881 bytes of a bundle are not a witness either.
use pigeon_node::intro::IntroService;

fn main() {
    fn bind(service: &IntroService, bytes: &[u8; 1881]) {
        service.open_linking_queue(bytes);
    }
    let _ = bind;
}
