// SPDX-License-Identifier: AGPL-3.0-only
// The one decrypt takes the floor-gated session stores of the adapter, never a
// bare session record.
fn bare(
    message: &pigeon_keys::message::SignalCiphertext,
    record: &mut pigeon_keys::session_record::SignalSessionRecord,
) {
    let _ = pigeon_keys::decrypt::decrypt(message, record);
}

fn main() {
    let _ = bare;
}
