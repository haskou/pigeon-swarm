// SPDX-License-Identifier: AGPL-3.0-only
//! The names of the outbox: their layout, the ranges that hold exactly the
//! names under their prefix, and the strict reading of the identity in a name.

use pigeon_crypto::mothers;

use super::*;
use crate::outbox::test_support::{address_of, id};

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

#[test]
fn a_queued_name_is_the_prefix_the_address_the_sequence_and_the_id_in_lower_hex() {
    let address = address_of(1, mothers::device_auth_public_key());
    assert_eq!(
        queued_name(&address, 0xAB_CDEF, CopyKind::Control, &id(0xab)),
        format!(
            "outbox.q.v1.{}.0000000000abcdef.c.{}",
            address.as_str(),
            "ab".repeat(16)
        )
    );
    assert_eq!(
        queued_name(&address, u64::MAX, CopyKind::Control, &id(0xab)),
        format!(
            "outbox.q.v1.{}.ffffffffffffffff.c.{}",
            address.as_str(),
            "ab".repeat(16)
        )
    );
    assert_eq!(
        terminal_name(&address, &id(0xab)),
        format!("outbox.t.v1.{}.{}", address.as_str(), "ab".repeat(16))
    );
}

#[test]
fn a_queued_name_carries_the_kind_of_its_copy_and_no_other_letter_reads() {
    let address = address_of(1, mothers::device_auth_public_key());
    for (kind, letter) in [
        (CopyKind::Control, 'c'),
        (CopyKind::Message(Round::First), 'f'),
        (CopyKind::Message(Round::Reseal), 'r'),
    ] {
        let name = queued_name(&address, 7, kind, &id(3));

        assert!(
            name.ends_with(&format!(".{letter}.{}", "03".repeat(16))),
            "{name}"
        );
        let identity = queued_identity(&name).unwrap();
        assert_eq!(identity.kind, Some(kind));
        assert_eq!(identity.sequence, 7);
        assert_eq!(identity.id, id(3));
    }
    let good = queued_name(&address, 7, CopyKind::Control, &id(3));
    for letter in ["x", "C", "cc", ""] {
        let other = good.replace(".c.", &format!(".{letter}."));
        assert!(queued_identity(&other).is_none(), "{other}");
    }
    let without_kind = format!(
        "outbox.q.v1.{}.0000000000000007.{}",
        address.as_str(),
        "03".repeat(16)
    );
    assert!(queued_identity(&without_kind).is_none());
}

#[test]
fn the_key_hash_of_a_name_is_read_in_its_own_family_whatever_follows_the_key() {
    let key = mothers::device_auth_public_key();
    let address = address_of(1, key);
    let hash = Some(key.device_address_hash());
    let name = pending_name(&address, 7, &id(3));

    assert_eq!(key_hash(&name, PENDING_PREFIX), hash);
    assert_eq!(key_hash(&name, QUEUED_PREFIX), None, "another family");
    let address_key = StoredAddressKey::parse(address.as_str()).unwrap();
    let key_text = address_key.key_prefix();
    for tail in ["", "no device id"] {
        let damaged = format!("{PENDING_PREFIX}{key_text}{tail}");
        assert!(pending_identity(&damaged).is_none(), "{damaged}");
        assert_eq!(key_hash(&damaged, PENDING_PREFIX), hash, "{damaged}");
    }
    let without_its_dot = format!("{PENDING_PREFIX}{}", key_text.trim_end_matches('.'));
    assert_eq!(key_hash(&without_its_dot, PENDING_PREFIX), None);
}

#[test]
fn the_range_of_device_id_1_does_not_hold_the_names_of_device_id_12() {
    let key = mothers::device_auth_public_key();
    let one = address_of(1, key);
    let twelve = address_of(12, key);
    let range = NameRange::queued_address(&one);
    let name_of_twelve = queued_name(&twelve, 0, CopyKind::Control, &id(1));
    let name_of_one = queued_name(&one, 0, CopyKind::Control, &id(1));
    // The premise: the address of id 1 is a text prefix of the address of id 12.
    assert!(twelve.as_str().starts_with(one.as_str()));
    assert!(range.first <= name_of_one && name_of_one < range.end);
    assert!(!(range.first <= name_of_twelve && name_of_twelve < range.end));
}

#[test]
fn a_range_ends_at_the_byte_after_its_dot() {
    let range = NameRange::all_queued();
    assert_eq!(range.first, "outbox.q.v1.");
    assert_eq!(range.end, "outbox.q.v1/");
    let terminal = NameRange::all_terminal();
    assert_eq!(terminal.first, "outbox.t.v1.");
    assert_eq!(terminal.end, "outbox.t.v1/");
}

#[test]
fn a_range_through_a_name_holds_that_name_and_not_the_next_one() {
    let address = address_of(1, mothers::device_auth_public_key());
    let [before, first, last, after] = [1, 2, 3, 4].map(|byte| awaiting_name(&address, &id(byte)));
    let range = NameRange::through(&first, &last);
    assert!(before < range.first && range.first <= first);
    assert!(last < range.end && range.end <= after);
}

#[test]
fn the_key_and_account_ranges_hold_every_device_id_and_no_neighbour() {
    let key = mothers::device_auth_public_key();
    let first = address_of(1, key);
    let second = address_of(2, key);
    let seed = pigeon_crypto::seed::Seed::from_provisioning(SEED).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let account = *pigeon_crypto::identity_records::RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id();
    let prefix = SessionRecordKeyPrefix::of(&account, &key);
    let by_key = NameRange::queued_key(&prefix);
    let by_account = NameRange::queued_account(&account);
    for address in [&first, &second] {
        let name = queued_name(address, 0, CopyKind::Control, &id(7));
        assert!(by_key.first <= name && name < by_key.end, "{name}");
        assert!(by_account.first <= name && name < by_account.end, "{name}");
    }
    let other_key = address_of(1, mothers::device_auth_public_key());
    let name = queued_name(&other_key, 0, CopyKind::Control, &id(7));
    assert!(!(by_key.first <= name && name < by_key.end));
    assert!(by_account.first <= name && name < by_account.end);
}

#[test]
fn a_canonical_queued_name_gives_its_identity_and_its_finished_name() {
    let address = address_of(5, mothers::device_auth_public_key());
    let name = queued_name(
        &address,
        0x0102_0304_0506_0708,
        CopyKind::Control,
        &id(0x5a),
    );
    let identity = queued_identity(&name).expect("canonical");
    assert_eq!(identity.id, id(0x5a));
    assert_eq!(identity.sequence, 0x0102_0304_0506_0708);
    assert_eq!(identity.terminal_name, terminal_name(&address, &id(0x5a)));
}

#[test]
fn a_name_that_is_not_exactly_canonical_gives_no_identity() {
    let address = address_of(5, mothers::device_auth_public_key());
    let good = queued_name(&address, 3, CopyKind::Control, &id(0x5a));
    let (stem, _) = good.rsplit_once('.').unwrap();
    let address_stem = format!("outbox.q.v1.{}", address.as_str());
    let key_part = address.as_str().rsplit_once('.').unwrap().0;
    let sequence = "0000000000000003";
    // The premise: with a good value in every part, the templates below are the canonical name.
    assert_eq!(
        format!("{address_stem}.{sequence}.c.{}", "5a".repeat(16)),
        good
    );
    assert_eq!(
        format!("outbox.q.v1.{key_part}.5.{sequence}.c.{}", "5a".repeat(16)),
        good
    );
    let bad = [
        // Upper-case hex digits, a short id, a long id, no id.
        format!("{stem}.{}", "5A".repeat(16)),
        format!("{stem}.{}", "5a".repeat(15)),
        format!("{stem}.{}", "5a".repeat(17)),
        stem.to_owned(),
        // A sequence in upper case, short, long, a sign, not hex, missing.
        format!("{address_stem}.000000000000000A.c.{}", "5a".repeat(16)),
        format!("{address_stem}.000000000000003.c.{}", "5a".repeat(16)),
        format!("{address_stem}.00000000000000003.c.{}", "5a".repeat(16)),
        format!("{address_stem}.+000000000000003.c.{}", "5a".repeat(16)),
        format!("{address_stem}.000000000000000g.c.{}", "5a".repeat(16)),
        format!("{address_stem}.c.{}", "5a".repeat(16)),
        // A device id with a leading zero, zero, past the largest, not a number.
        format!("outbox.q.v1.{key_part}.05.{sequence}.c.{}", "5a".repeat(16)),
        format!("outbox.q.v1.{key_part}.0.{sequence}.c.{}", "5a".repeat(16)),
        format!(
            "outbox.q.v1.{key_part}.128.{sequence}.c.{}",
            "5a".repeat(16)
        ),
        format!("outbox.q.v1.{key_part}.x.{sequence}.c.{}", "5a".repeat(16)),
        // Another family, another prefix, a different version.
        good.replacen("outbox.q.v1.", "outbox.t.v1.", 1),
        good.replacen("outbox.q.v1.", "outbox.q.v2.", 1),
        good.replacen("outbox.", "OUTBOX.", 1),
        // Extra text after the id, a second separator.
        format!("{good}.x"),
        format!("{good}."),
    ];
    for name in &bad {
        assert!(queued_identity(name).is_none(), "{name}");
    }
}

#[test]
fn the_account_part_of_a_name_needs_a_canonical_start() {
    let address = address_of(5, mothers::device_auth_public_key());
    let name = queued_name(&address, 0, CopyKind::Control, &id(1));
    let account = queued_account_part(&name).expect("account");
    assert_eq!(account.len(), 64);
    assert!(name.starts_with(&format!("outbox.q.v1.{account}.")));
    assert_eq!(queued_account_part("outbox.q.v1.short.x"), None);
    assert_eq!(queued_account_part("outbox.t.v1.whatever"), None);
    assert_eq!(
        queued_account_part(&name.replacen(account, &account.to_uppercase(), 1)),
        None
    );
}

#[test]
fn a_finished_name_ends_with_the_dot_and_the_id_of_its_value() {
    let address = address_of(5, mothers::device_auth_public_key());
    let name = terminal_name(&address, &id(9));
    assert!(name_ends_with_id(&name, &id(9)));
    assert!(!name_ends_with_id(&name, &id(8)));
    let glued = format!("outbox.t.v1.x{}", "09".repeat(16));
    assert!(!name_ends_with_id(&glued, &id(9)));
}

#[test]
fn a_canonical_finished_name_gives_its_id_and_nothing_else_does() {
    let address = address_of(5, mothers::device_auth_public_key());
    let good = terminal_name(&address, &id(0x5a));
    assert_eq!(terminal_identity(&good), Some(id(0x5a)));
    let key_part = address.as_str().rsplit_once('.').unwrap().0;
    let bad = [
        good.replacen("outbox.t.v1.", "outbox.q.v1.", 1),
        good.replacen("outbox.t.v1.", "outbox.t.v2.", 1),
        format!("{good}.x"),
        format!("{good}."),
        format!("outbox.t.v1.{key_part}.05.{}", "5a".repeat(16)),
        format!("outbox.t.v1.{key_part}.0.{}", "5a".repeat(16)),
        format!("outbox.t.v1.{key_part}.128.{}", "5a".repeat(16)),
        format!("outbox.t.v1.{key_part}.5.{}", "5A".repeat(16)),
        format!("outbox.t.v1.{key_part}.5.{}", "5a".repeat(15)),
        format!("outbox.t.v1.{key_part}.5"),
    ];
    for name in &bad {
        assert!(terminal_identity(name).is_none(), "{name}");
    }
}

#[test]
fn a_canonical_awaiting_name_gives_its_id_and_the_name_of_its_finished_record() {
    let address = address_of(5, mothers::device_auth_public_key());
    let awaiting = awaiting_name(&address, &id(0x5a));

    assert_eq!(
        awaiting_identity(&awaiting).map(|identity| (identity.id, identity.terminal_name)),
        Some((id(0x5a), terminal_name(&address, &id(0x5a))))
    );
}

#[test]
fn an_awaiting_name_that_is_not_canonical_ends_in_no_finished_record() {
    let address = address_of(5, mothers::device_auth_public_key());
    let good = awaiting_name(&address, &id(0x5a));
    let id_text = "5a".repeat(16);
    let bad = [
        good.replacen("outbox.s.v1.", "outbox.q.v1.", 1),
        good.replacen("outbox.s.v1.", "outbox.t.v1.", 1),
        good.replacen("outbox.s.v1.", "outbox.s.v2.", 1),
        format!("{good}."),
        format!("{good}.x"),
        good.replacen(&id_text, &id_text.to_uppercase(), 1),
        good.replacen(&id_text, &"5a".repeat(15), 1),
    ];
    for name in &bad {
        assert!(awaiting_identity(name).is_none(), "{name}");
    }
}

#[test]
fn the_awaiting_range_of_an_account_holds_the_copies_of_every_device_of_it_and_no_other() {
    let key = mothers::device_auth_public_key();
    let range = NameRange::awaiting_of_account(&crate::outbox::test_support::account());

    for device in [1, 2, 12] {
        let name = awaiting_name(&address_of(device, key), &id(1));
        assert!(range.first <= name && name < range.end, "{name}");
    }
    let queued = queued_name(&address_of(1, key), 1, CopyKind::Control, &id(1));
    assert!(!(range.first <= queued && queued < range.end), "{queued}");
}

#[test]
fn a_pending_name_is_the_prefix_the_address_the_sequence_and_the_id_in_lower_hex() {
    let address = address_of(1, mothers::device_auth_public_key());
    let name = pending_name(&address, 0xAB_CDEF, &id(0xab));
    assert_eq!(
        name,
        format!(
            "outbox.p.v1.{}.0000000000abcdef.{}",
            address.as_str(),
            "ab".repeat(16)
        )
    );
    let identity = pending_identity(&name).expect("canonical");
    assert_eq!(
        (identity.id, identity.sequence, identity.address.as_str()),
        (id(0xab), 0xAB_CDEF, address.as_str())
    );
    assert_eq!(identity.terminal_name, terminal_name(&address, &id(0xab)));
    assert_eq!(pending_account_part(&name).map(str::len), Some(64));
}

#[test]
fn a_pending_name_and_a_queued_name_are_never_read_as_each_other() {
    let address = address_of(1, mothers::device_auth_public_key());
    let pending = pending_name(&address, 3, &id(0x5a));
    let queued = queued_name(&address, 3, CopyKind::Control, &id(0x5a));
    assert!(queued_identity(&pending).is_none());
    assert!(pending_identity(&queued).is_none());
    assert!(pending_account_part(&queued).is_none());
    assert!(queued_account_part(&pending).is_none());
    assert!(pending_identity(&format!("{pending}.x")).is_none());
}

#[test]
fn the_pending_ranges_hold_exactly_the_pending_names_of_their_address_key_and_account() {
    let key = mothers::device_auth_public_key();
    let (one, twelve) = (address_of(1, key), address_of(12, key));
    let name = pending_name(&one, 0, &id(1));
    let in_range =
        |range: &NameRange, name: &str| range.first.as_str() <= name && name < range.end.as_str();
    assert!(in_range(&NameRange::pending_address(&one), &name));
    assert!(
        !in_range(
            &NameRange::pending_address(&one),
            &pending_name(&twelve, 0, &id(1))
        ),
        "the address of device id 1 is a text prefix of the address of id 12"
    );
    assert!(in_range(&NameRange::all_pending(), &name));
    assert!(!in_range(
        &NameRange::all_pending(),
        &queued_name(&one, 0, CopyKind::Control, &id(1))
    ));
    assert!(in_range(
        &NameRange::pending_account(&super::super::test_support::account()),
        &name
    ));
}

#[test]
fn an_unsent_name_is_the_prefix_the_account_the_sequence_and_the_row_id_in_lower_hex() {
    let account = crate::outbox::test_support::account();
    let name = unsent_name(&account, 0xAB_CDEF, &RowId::from_bytes([0xAB; 16]));

    assert_eq!(
        name,
        format!(
            "outbox.u.v1.{}.0000000000abcdef.{}",
            hex::encode(account.as_bytes()),
            "ab".repeat(16)
        )
    );
    let identity = unsent_identity(&name).unwrap();
    assert_eq!(identity.id, RowId::from_bytes([0xAB; 16]));
    assert_eq!(identity.sequence, 0xAB_CDEF);
    let range = NameRange::unsent_account(&account);
    assert!(range.first <= name && name < range.end);
}

#[test]
fn a_name_that_is_not_exactly_an_unsent_name_has_no_identity() {
    let (account, sequence, id) = ("cd".repeat(32), "0".repeat(16), "ab".repeat(16));
    assert!(unsent_identity(&format!("outbox.u.v1.{account}.{sequence}.{id}")).is_some());
    for name in [
        format!("outbox.q.v1.{account}.{sequence}.{id}"),
        format!("outbox.u.v1.{}.{sequence}.{id}", "CD".repeat(32)),
        format!("outbox.u.v1.{}.{sequence}.{id}", "cd".repeat(31)),
        format!("outbox.u.v1.{}.{sequence}.{id}", "cd".repeat(33)),
        format!("outbox.u.v1.{account}.{}.{id}", "0".repeat(14)),
        format!("outbox.u.v1.{account}.{sequence}.{}", "ab".repeat(15)),
        format!("outbox.u.v1.{account}.{sequence}.{}", "AB".repeat(16)),
        format!("outbox.u.v1.{account}.{sequence}.{id}.x"),
        format!("outbox.u.v1.{account}.{id}"),
    ] {
        assert!(unsent_identity(&name).is_none(), "{name}");
    }
}
