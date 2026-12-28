// SPDX-License-Identifier: AGPL-3.0-only
//! The changes of the devices of a contact, on the real library and a node: a
//! change is listed with its count and its time, only its own number ends it, a
//! change that comes between the list and the ending stays, and a restart brings
//! back what was not ended.

use std::path::Path;

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{
    AccountKey, ContactDevicesPort as _, ContactsPort as _, DeviceLine, DeviceLineKind, NotEnded,
};
use pigeon_client::secret::SecretText;

use super::node_process::NodeProcess;
use super::support::{add_by_card, block_on, card_of, folder, opened, opened_with_seed};
use super::{PROFILE_DATABASE_FILE, acquainted, opened_again, removed_by_a_restored_device};

/// What `backends` lists about the devices of `with`.
fn listed(backends: &Backends, with: AccountKey) -> Vec<DeviceLine> {
    match block_on(backends.chat.contact_devices(with)) {
        Ok(lines) => lines,
        Err(fault) => panic!("the changes were not read: {fault:?}"),
    }
}

/// The kind, the count and the time of each of `lines`: what the person reads.
fn said(lines: &[DeviceLine]) -> Vec<(DeviceLineKind, u32, Option<u64>)> {
    lines
        .iter()
        .map(|line| (line.kind, line.count, line.seen_unix_s))
        .collect()
}

/// The kinds and the counts of `lines`.
fn counts(lines: &[DeviceLine]) -> Vec<(DeviceLineKind, u32)> {
    lines.iter().map(|line| (line.kind, line.count)).collect()
}

/// The line of `kind` in `lines`.
fn of(lines: &[DeviceLine], kind: DeviceLineKind) -> DeviceLine {
    match lines.iter().find(|line| line.kind == kind) {
        Some(line) => *line,
        None => panic!("no line of {kind:?}: {lines:?}"),
    }
}

/// Another device of the account of `seed` takes the place of the one it has, in
/// a new profile in `dir`, and `reader` reads the records of the account of
/// `card` again.
fn device_replaced(node: &str, seed: &SecretText, dir: &Path, reader: &Backends, card: &str) {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => panic!("no runtime for the other device: {error}"),
    };
    runtime.block_on(removed_by_a_restored_device(
        node,
        seed,
        &dir.join(PROFILE_DATABASE_FILE),
    ));
    let _ = add_by_card(reader, card);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_change_ends_by_its_own_number_and_one_that_came_after_the_list_stays_also_after_a_restart() {
    use DeviceLineKind::{Added, Removed};
    // A node of its own: it holds two accounts and four devices.
    let (_node, node) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir_a, ada, _, seed) = opened_with_seed(&node, "Ada Lovelace");
    let (dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (ada_key, _) = acquainted(&ada, &bruno);
    let card = card_of(&ada);
    let trust = |backends: &Backends| match block_on(backends.chat.contacts(None, 0)) {
        Ok(page) => page.rows.iter().map(|row| row.trust).collect::<Vec<_>>(),
        Err(fault) => panic!("the contacts were not read: {fault:?}"),
    };
    let before = trust(&bruno);
    assert_eq!(listed(&bruno, ada_key), []);

    let first = folder();
    device_replaced(&node, &seed, first.path(), &bruno, &card);
    let old = listed(&bruno, ada_key);
    assert_eq!(counts(&old), [(Removed, 1), (Added, 1)]);
    assert!(old.iter().all(|line| line.seen_unix_s.is_some()), "{old:?}");

    // A new list says the same and takes the numbers of the one before it.
    let again = listed(&bruno, ada_key);
    assert_eq!(said(&again), said(&old));
    let stale = bruno.chat.end_contact_devices(of(&old, Removed).id);
    assert_eq!(block_on(stale), Err(NotEnded));
    assert_eq!(said(&listed(&bruno, ada_key)), said(&old));

    // One more device is removed, and one added, after the list and before the
    // ending: it ends the removal that was listed and not the one that came.
    let drawn = listed(&bruno, ada_key);
    let second = folder();
    device_replaced(&node, &seed, second.path(), &bruno, &card);
    let ended = bruno.chat.end_contact_devices(of(&drawn, Removed).id);
    assert_eq!(block_on(ended), Ok(()));
    // The device that was added first is the one that was removed now, so it
    // counts as removed only.
    let left = listed(&bruno, ada_key);
    assert_eq!(counts(&left), [(Removed, 1), (Added, 1)]);

    // The list was used up by the ending: the other number of it ends nothing.
    let used = bruno.chat.end_contact_devices(of(&drawn, Added).id);
    assert_eq!(block_on(used), Err(NotEnded));
    let left = listed(&bruno, ada_key);
    assert_eq!(counts(&left), [(Removed, 1), (Added, 1)]);

    // A restart ends nothing, and what was ended does not come back.
    drop(bruno);
    let bruno = opened_again(dir_b.path(), &node);
    assert_eq!(said(&listed(&bruno, ada_key)), said(&left));
    let last = listed(&bruno, ada_key);
    let ended = bruno.chat.end_contact_devices(of(&last, Removed).id);
    assert_eq!(block_on(ended), Ok(()));
    drop(bruno);
    let bruno = opened_again(dir_b.path(), &node);
    assert_eq!(counts(&listed(&bruno, ada_key)), [(Added, 1)]);
    assert_eq!(trust(&bruno), before, "the trust in the contact moved");
}
