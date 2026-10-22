// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: `#[path]` inside an inline module.

mod outer {
    #[path = "../../../apps/client/x.rs"]
    mod x;
}

#[path = "ghost.rs"]
mod ghost;

fn main() {}
