// SPDX-License-Identifier: AGPL-3.0-only
// SL-T610 E4: the close of a temporary queue takes raw ids and is crate
// private; only the `CloseLinking` handler (after its proof check) and the
// linking expiry call it.
use pigeon_node::intro::IntroService;

fn main() {
    fn close(service: &IntroService, account: &[u8; 32]) {
        let _ = service.close_linking_queue(account, 1);
    }
    let _ = close;
}
