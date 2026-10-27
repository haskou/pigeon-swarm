// SPDX-License-Identifier: AGPL-3.0-only
// SL-T610 E4: the path form of the same call, the function passed as a value.
use pigeon_node::intro::IntroService;

fn main() {
    let close = IntroService::close_linking_queue;
    let _ = close;
}
