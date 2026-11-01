// SPDX-License-Identifier: AGPL-3.0-only
// PS-741 (ADR 0013 rows 26 and 27, security-lead finding R1 on PS-743): a
// mailbox key or a write key is made only while a profile is unlocked, hedged
// with its `HK`. `generate` takes the root key itself, not an `Option`, so no
// spelling of the call (plain path, `<T>::`, the function as a value) can ask
// for an OS-only key.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn without_root_key(clock: &dyn Clock) {
    let _ = MailboxKey::generate(None, clock);
    let _ = MailboxWriteKey::generate(None, clock);
    let _ = <MailboxKey>::generate(None, clock);
    let as_value = MailboxWriteKey::generate;
    let _ = as_value(None, clock);
}

fn main() {
    let _ = without_root_key;
}
