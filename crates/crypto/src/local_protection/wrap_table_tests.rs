// SPDX-License-Identifier: AGPL-3.0-only
//! The rules every record wrap of `local_protection` shares, one table each
//! over the wraps (sealed seed, device key, private prekeys, mailbox key,
//! mailbox write key, received write key, database key): the version byte is
//! read before the length, an edit of any byte is refused, a generator stuck
//! on one `R` repeats a nonce only for the same input (ADR 0013 section 3.2),
//! and each hedged nonce matches its OpenSSL known answer (ADR 0013 rule
//! 3.8.2, `tests/vectors/hedge_kat_openssl.sh`). The database key has no row
//! in the two nonce tables: its writer draws the key it seals, so no caller
//! can give it the same input twice; `local_protection.rs` tests that
//! derivation. Real AES-256-GCM, real keys, the product readers and openers
//! of each wrap; seeds from `mothers`.

use std::rc::Rc;

use pigeon_proto::mailbox_id::MailboxId;

use super::RootKey;
use super::database_key::{WrappedDatabaseKey, create_database_key, open_database_key};
use super::device_key_wrap::WrappedDeviceAuthKey;
use super::format::NONCE_LEN;
use super::mailbox_key_wrap::received::WrappedReceivedWriteKey;
use super::mailbox_key_wrap::tests::{
    other_mailbox_id, received_key, received_key_as_own_kind, received_public,
};
use super::mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey};
use super::prekey_wrap::tests::{device, open_it, prekeys_holding, registration_id};
use super::seal::device_key_aad;
use super::seal::prekeys::prekeys_aad;
use super::seal::seed::seed_aad;
use super::seed_wrap::SealedSeed;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthKey;
use crate::error::LocalProtectionError;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::mothers;
use crate::prekeys::PrivatePrekeys;
use crate::random::tests::{counting, derive_pieces_with, derive_with, kat, with_planted_r};
use crate::random::{
    DEVICE_AUTH_KEY_NONCE_DOMAIN, PRIVATE_PREKEYS_NONCE_DOMAIN, SEED_NONCE_DOMAIN,
};
use crate::received_write_key::ReceivedWriteKey;
use crate::registration_id::RegistrationId;
use crate::seed::Seed;
use crate::test_support::nonce_context;

type Read = Box<dyn Fn(&RootKey, &[u8]) -> Result<(), LocalProtectionError>>;
type Seal = Box<dyn Fn(&RootKey) -> Vec<u8>>;

/// One wrap: a record it stored under a root key, its reader (`from_bytes`,
/// or the opener where the wrap has no separate reader) and its full opener.
struct Wrap {
    name: &'static str,
    record: Vec<u8>,
    read: Read,
    open: Read,
}

/// One wrap under a generator stuck on one `R`: the record of the base input
/// and the records of the inputs that must get another nonce.
struct Sealer {
    name: &'static str,
    base: Seal,
    others: Vec<(&'static str, Seal)>,
}

fn reader(read: impl Fn(&RootKey, &[u8]) -> Result<(), LocalProtectionError> + 'static) -> Read {
    Box::new(read)
}

fn sealing(seal: impl Fn(&RootKey) -> Vec<u8> + 'static) -> Seal {
    Box::new(seal)
}

fn open_prekeys(root_key: &RootKey, bytes: &[u8]) -> Result<(), LocalProtectionError> {
    open_it(root_key, bytes).map(drop)
}

fn nonce_of(record: &[u8]) -> [u8; NONCE_LEN] {
    record[1..=NONCE_LEN].try_into().expect("nonce")
}

fn seal_seed(seed: &Seed, root_key: &RootKey) -> Vec<u8> {
    SealedSeed::seal(seed, root_key)
        .expect("seal")
        .to_bytes()
        .to_vec()
}

fn wrap_device_key(key: &DeviceAuthKey, root_key: &RootKey, id: RegistrationId) -> Vec<u8> {
    key.wrap(root_key, id).expect("wrap").to_bytes().to_vec()
}

fn wrap_write_key(key: &MailboxWriteKey, root_key: &RootKey, mailbox_id: &MailboxId) -> Vec<u8> {
    key.wrap(root_key, mailbox_id)
        .expect("wrap")
        .to_bytes()
        .to_vec()
}

fn wrap_received_key(
    key: &ReceivedWriteKey,
    root_key: &RootKey,
    mailbox_id: &MailboxId,
) -> Vec<u8> {
    key.wrap(root_key, mailbox_id)
        .expect("wrap")
        .to_bytes()
        .to_vec()
}

fn wraps(root_key: &RootKey) -> Vec<Wrap> {
    let account = *mothers::account_keys_a().expect("keys").account_id();
    let device_key = DeviceAuthKey::generate_for_tests().expect("key");
    let mailbox_key = MailboxKey::generate_for_tests().expect("key");
    let mailbox_public = mailbox_key.public_key().expect("public");
    let write_key = MailboxWriteKey::generate_for_tests().expect("key");
    let write_public = write_key.public_key().expect("public");
    let (_, database_key) = create_database_key(root_key).expect("create");
    vec![
        Wrap {
            name: "sealed seed",
            record: seal_seed(&mothers::seed_a().expect("seed"), root_key),
            read: reader(|_, bytes| SealedSeed::from_bytes(bytes).map(drop)),
            open: reader(move |root_key, bytes| {
                SealedSeed::from_bytes(bytes)?
                    .open(root_key, account.as_bytes())
                    .map(drop)
            }),
        },
        Wrap {
            name: "device key",
            record: wrap_device_key(&device_key, root_key, registration_id()),
            read: reader(|_, bytes| WrappedDeviceAuthKey::from_bytes(bytes).map(drop)),
            open: reader(|root_key, bytes| {
                let wrapped = WrappedDeviceAuthKey::from_bytes(bytes)?;
                DeviceAuthKey::open_sealed(root_key, &wrapped, registration_id()).map(drop)
            }),
        },
        Wrap {
            name: "private prekeys",
            record: prekeys_holding(2).1.seal(root_key).expect("seal"),
            read: reader(open_prekeys),
            open: reader(open_prekeys),
        },
        Wrap {
            name: "mailbox key",
            record: mailbox_key
                .wrap(root_key)
                .expect("wrap")
                .to_bytes()
                .to_vec(),
            read: reader(|_, bytes| WrappedMailboxKey::from_bytes(bytes).map(drop)),
            open: reader(move |root_key, bytes| {
                let wrapped = WrappedMailboxKey::from_bytes(bytes)?;
                MailboxKey::open_sealed(root_key, &wrapped, &mailbox_public).map(drop)
            }),
        },
        Wrap {
            name: "mailbox write key",
            record: wrap_write_key(&write_key, root_key, &other_mailbox_id()),
            read: reader(|_, bytes| WrappedMailboxWriteKey::from_bytes(bytes).map(drop)),
            open: reader(move |root_key, bytes| {
                let wrapped = WrappedMailboxWriteKey::from_bytes(bytes)?;
                MailboxWriteKey::open_sealed(root_key, &wrapped, &other_mailbox_id(), &write_public)
                    .map(drop)
            }),
        },
        Wrap {
            name: "received write key",
            record: wrap_received_key(&received_key(), root_key, &other_mailbox_id()),
            read: reader(|_, bytes| WrappedReceivedWriteKey::from_bytes(bytes).map(drop)),
            open: reader(|root_key, bytes| {
                let wrapped = WrappedReceivedWriteKey::from_bytes(bytes)?;
                ReceivedWriteKey::open_sealed(
                    root_key,
                    &wrapped,
                    &other_mailbox_id(),
                    &received_public(),
                )
                .map(drop)
            }),
        },
        Wrap {
            name: "database key",
            record: database_key.to_bytes().to_vec(),
            read: reader(|_, bytes| WrappedDatabaseKey::from_bytes(bytes).map(drop)),
            open: reader(|root_key, bytes| {
                let wrapped = WrappedDatabaseKey::from_bytes(bytes)?;
                open_database_key(root_key, &wrapped).map(drop)
            }),
        },
    ]
}

/// ADR 0012 AG3 and AG4: the version byte is checked first, so a record of
/// another version is refused for its version whatever its length, and a
/// record of the right version but the wrong length is malformed.
#[test]
fn the_version_is_checked_before_the_length() {
    use LocalProtectionError::{FormatVersionBelowFloor, FormatVersionUnknown, Malformed};
    let root_key = RootKey::generate(None);
    for wrap in wraps(&root_key) {
        let with_version = |version: u8| {
            let mut edited = wrap.record.clone();
            edited[0] = version;
            edited
        };
        let shorter = wrap.record[..wrap.record.len() - 1].to_vec();
        let longer = [wrap.record.as_slice(), &[0]].concat();
        let cases: [(Vec<u8>, LocalProtectionError); 13] = [
            (vec![], Malformed),
            (vec![0, 1, 2], FormatVersionBelowFloor),
            (vec![0; 3], FormatVersionBelowFloor),
            (vec![2, 1, 2], FormatVersionUnknown),
            (vec![2; 3], FormatVersionUnknown),
            (vec![255, 1, 2], FormatVersionUnknown),
            (vec![1, 2, 3], Malformed),
            (vec![1; 3], Malformed),
            (with_version(0), FormatVersionBelowFloor),
            (with_version(2), FormatVersionUnknown),
            (with_version(255), FormatVersionUnknown),
            (shorter, Malformed),
            (longer, Malformed),
        ];
        for (bytes, expected) in cases {
            assert_eq!(
                (wrap.read)(&root_key, &bytes).err(),
                Some(expected),
                "{}: {} bytes, version {:?}",
                wrap.name,
                bytes.len(),
                bytes.first()
            );
        }
    }
}

/// Every byte of a stored record is covered by the tag or checked before it:
/// a flip of the version byte (1 to 0) is below the floor, and a flip in any
/// other byte fails the tag.
#[test]
fn an_edit_of_any_byte_is_refused() {
    let root_key = RootKey::generate(None);
    for wrap in wraps(&root_key) {
        assert_eq!(
            (wrap.open)(&root_key, &wrap.record),
            Ok(()),
            "{}",
            wrap.name
        );
        for index in 0..wrap.record.len() {
            let mut edited = wrap.record.clone();
            edited[index] ^= 0x01;
            let refusal = if index == 0 {
                LocalProtectionError::FormatVersionBelowFloor
            } else {
                LocalProtectionError::WrongPasswordOrFactor
            };
            assert_eq!(
                (wrap.open)(&root_key, &edited),
                Err(refusal),
                "{}: edit at byte {index}",
                wrap.name
            );
        }
    }
}

/// The same plaintext as `prekeys` for device 3: only the AAD differs.
fn on_another_device(prekeys: &PrivatePrekeys) -> PrivatePrekeys {
    let root_key = RootKey::generate(None);
    let sealed = prekeys.seal(&root_key).expect("seal");
    let mut on_other_device = open_it(&root_key, &sealed).expect("open");
    on_other_device.device_id = DeviceId::new(3).expect("valid");
    assert_eq!(
        on_other_device.encode().expect("encodes"),
        prekeys.encode().expect("encodes")
    );
    on_other_device
}

fn sealers() -> Vec<Sealer> {
    let key = Rc::new(DeviceAuthKey::generate_for_tests().expect("key"));
    let other_key = DeviceAuthKey::generate_for_tests().expect("key");
    let prekeys_base = Rc::new(prekeys_holding(1).1);
    let other_prekeys = prekeys_holding(1).1;
    let on_other_device = on_another_device(&prekeys_base);
    let key_for_id = Rc::clone(&key);
    vec![
        Sealer {
            name: "sealed seed",
            base: sealing(|root_key| seal_seed(&mothers::seed_a().expect("seed"), root_key)),
            others: vec![(
                "another seed",
                sealing(|root_key| seal_seed(&mothers::seed_b().expect("seed"), root_key)),
            )],
        },
        Sealer {
            name: "device key",
            base: sealing(move |root_key| wrap_device_key(&key, root_key, registration_id())),
            others: vec![
                (
                    "another key",
                    sealing(move |root_key| {
                        wrap_device_key(&other_key, root_key, registration_id())
                    }),
                ),
                (
                    "another id",
                    sealing(move |root_key| {
                        let other_id = RegistrationId::new(4243).expect("valid");
                        wrap_device_key(&key_for_id, root_key, other_id)
                    }),
                ),
            ],
        },
        Sealer {
            name: "private prekeys",
            base: sealing(move |root_key| prekeys_base.seal(root_key).expect("seal")),
            others: vec![
                (
                    "other prekeys",
                    sealing(move |root_key| other_prekeys.seal(root_key).expect("seal")),
                ),
                (
                    "another device",
                    sealing(move |root_key| on_other_device.seal(root_key).expect("seal")),
                ),
            ],
        },
    ]
}

/// The sealers of the mailbox scalars: the three kinds of one record layout.
fn mailbox_sealers() -> Vec<Sealer> {
    let mailbox_key = MailboxKey::generate_for_tests().expect("key");
    let other_mailbox_key = MailboxKey::generate_for_tests().expect("key");
    let write_key = Rc::new(MailboxWriteKey::generate_for_tests().expect("key"));
    let (write_key_for_kind, write_key_for_id) = (Rc::clone(&write_key), Rc::clone(&write_key));
    vec![
        Sealer {
            name: "mailbox key",
            base: sealing(move |root_key| {
                mailbox_key
                    .wrap(root_key)
                    .expect("wrap")
                    .to_bytes()
                    .to_vec()
            }),
            others: vec![
                (
                    "another scalar",
                    sealing(move |root_key| {
                        other_mailbox_key
                            .wrap(root_key)
                            .expect("wrap")
                            .to_bytes()
                            .to_vec()
                    }),
                ),
                (
                    "another kind",
                    sealing(move |root_key| {
                        wrap_write_key(&write_key_for_kind, root_key, &other_mailbox_id())
                    }),
                ),
            ],
        },
        Sealer {
            name: "mailbox write key",
            base: sealing(move |root_key| {
                wrap_write_key(&write_key, root_key, &other_mailbox_id())
            }),
            others: vec![(
                "another mailbox id",
                sealing(move |root_key| {
                    wrap_write_key(&write_key_for_id, root_key, &MailboxId::new([0x88; 32]))
                }),
            )],
        },
        Sealer {
            name: "received write key",
            base: sealing(|root_key| {
                wrap_received_key(&received_key(), root_key, &other_mailbox_id())
            }),
            others: vec![
                (
                    "another scalar",
                    sealing(|root_key| {
                        let other = ReceivedWriteKey::from_grant_bytes(&[0x43; 32]);
                        wrap_received_key(&other, root_key, &other_mailbox_id())
                    }),
                ),
                (
                    "another mailbox id",
                    sealing(|root_key| {
                        wrap_received_key(&received_key(), root_key, &MailboxId::new([0x88; 32]))
                    }),
                ),
                ("the other kind", sealing(received_key_as_own_kind)),
            ],
        },
    ]
}

/// ADR 0013 section 3.2 at the record level: a generator stuck on one `R`
/// repeats a nonce only for the same input and root key (then the whole
/// record is the same, which leaks nothing); any other input of the hedged
/// derivation, or another root key, gets another nonce.
#[test]
fn a_constant_generator_repeats_a_nonce_only_for_the_same_input() {
    let root_key = RootKey::generate(None);
    let other_root = RootKey::generate(None);
    for sealer in sealers().into_iter().chain(mailbox_sealers()) {
        let (same_1, same_2, others, under_other_root) = with_planted_r([0x77; 32], || {
            (
                (sealer.base)(&root_key),
                (sealer.base)(&root_key),
                sealer
                    .others
                    .iter()
                    .map(|(label, seal)| (*label, seal(&root_key)))
                    .collect::<Vec<_>>(),
                (sealer.base)(&other_root),
            )
        });
        assert_eq!(same_1, same_2, "{}: same input, same record", sealer.name);
        for (label, other) in others {
            assert_ne!(
                nonce_of(&same_1),
                nonce_of(&other),
                "{}: {label}",
                sealer.name
            );
        }
        assert_ne!(
            nonce_of(&same_1),
            nonce_of(&under_other_root),
            "{}: another root key",
            sealer.name
        );
    }
}

/// The plaintext length of the row 24 known answer (`hedge_kat_openssl.sh`).
const ORACLE_PLAINTEXT_LEN: usize = 4956;

/// ADR 0013 rule 3.8.2: each wrap's nonce derivation against its OpenSSL known
/// answer (`tests/vectors/hedge_kat_openssl.sh`, `R` = a0.., `HK` = 60..),
/// with the wrap's own AAD builder; rows 23 and 24 are also checked with
/// Python `hmac`.
#[test]
fn the_nonce_derivations_match_their_openssl_known_answers() {
    let r = counting::<32>(0xa0);
    let hedge_key = counting::<32>(0x60);
    // Row 29: `X` = the 64 seed bytes of `hedge_kat_openssl.sh`, AAD for the
    // account id e0..
    let seed: [u8; NONCE_LEN] = derive_with(
        &r,
        SEED_NONCE_DOMAIN,
        &hedge_key,
        b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr",
        &[&nonce_context(&seed_aad(1, &counting::<32>(0xe0)))],
    );
    // Row 23: `X` = the device key c0.., AAD for registration id 4242.
    let device_key: [u8; NONCE_LEN] = derive_with(
        &r,
        DEVICE_AUTH_KEY_NONCE_DOMAIN,
        &hedge_key,
        &counting::<32>(0xc0),
        &[&nonce_context(&device_key_aad(1, registration_id()))],
    );
    // Row 24: `X` = `u32` BE length ‖ the plaintext 00 01 .., AAD for
    // registration id 4242 and device 2.
    let plaintext: Vec<u8> = (0..ORACLE_PLAINTEXT_LEN)
        .map(|index| u8::try_from(index % 256).expect("byte"))
        .collect();
    let prekeys: [u8; NONCE_LEN] = derive_pieces_with(
        &r,
        PRIVATE_PREKEYS_NONCE_DOMAIN,
        &hedge_key,
        &[&plaintext],
        &[&nonce_context(&prekeys_aad(1, registration_id(), device()))],
    )
    .expect("short");
    for (nonce, answer) in [
        (seed, "seed-nonce"),
        (device_key, "device-auth-key-nonce"),
        (prekeys, "private-prekeys-nonce"),
    ] {
        assert_eq!(nonce, kat::<NONCE_LEN>(answer), "{answer}");
    }
}
