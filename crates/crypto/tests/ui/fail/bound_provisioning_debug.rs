// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::responder::BoundProvisioning;

fn main() {
    fn print(secret: &BoundProvisioning) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
