// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::responder::UnboundProvisioning;

fn main() {
    fn print(secret: &UnboundProvisioning<'_>) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
